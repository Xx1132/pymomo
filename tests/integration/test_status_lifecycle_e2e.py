from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

import pytest
from pytest_httpx import HTTPXMock

from py_momo_sdk import (
    AirtelClient,
    AirtelConfig,
    AirtelMoneyProvider,
    AsyncAirtelClient,
    AsyncAirtelMoneyProvider,
    AsyncMpesaClient,
    AsyncMpesaProvider,
    AsyncMtnMomoProvider,
    AsyncPaymentRouter,
    AsyncPyMomoSDK,
    DisbursementRequest,
    FlutterwaveClient,
    FlutterwaveConfig,
    FlutterwaveProvider,
    MpesaClient,
    MpesaConfig,
    MpesaProvider,
    MtnMomoProvider,
    NormalizedStatus,
    ObservationSource,
    OrangeMoneyClient,
    OrangeMoneyConfig,
    OrangeMoneyProvider,
    PaymentRequest,
    PaymentRouter,
    PaystackClient,
    PaystackConfig,
    PaystackProvider,
    ProductConfig,
    PyMomoSDK,
    PyMomoSDKConfig,
    StatusFinality,
    TransitionKind,
    WaveClient,
    WaveConfig,
    WaveProvider,
    reconcile_multi_rail,
    reconcile_status,
    verify_raw_webhook_request,
    verify_static_token_webhook_request,
    wait_for_settlement,
)


def _mtn_config() -> PyMomoSDKConfig:
    return PyMomoSDKConfig(
        environment="sandbox",
        collection=ProductConfig(
            subscription_key="mtn-coll-sub",
            api_user="e4d6934c-6fa1-49b4-9c59-bf558661b17c",
            api_key="mtn-coll-key",
        ),
        disbursement=ProductConfig(
            subscription_key="mtn-disb-sub",
            api_user="e4d6934c-6fa1-49b4-9c59-bf558661b17c",
            api_key="mtn-disb-key",
        ),
    )


def _airtel_config() -> AirtelConfig:
    return AirtelConfig(
        client_id="airtel-id",
        client_secret="airtel-secret",
        country="UG",
        currency="UGX",
        pin="1234",
        environment="sandbox",
        webhook_secret="airtel-wh-secret",
    )


def _mpesa_config() -> MpesaConfig:
    return MpesaConfig(
        consumer_key="mpesa-ck",
        consumer_secret="mpesa-cs",
        short_code="174379",
        passkey="mpesa-passkey",
        initiator_name="apiop",
        security_credential="encrypted-cred",
        callback_url="https://merchant.example.com/mpesa/cb",
        queue_timeout_url="https://merchant.example.com/mpesa/timeout",
    )


def test_e2e_mpesa_stk_provisional_timeout_then_late_webhook_settlement(
    httpx_mock: HTTPXMock,
) -> None:
    """E2E: M-Pesa STK initiation -> 500.001.1001 pending -> 1037 provisional -> late webhook settles."""
    httpx_mock.add_response(
        method="GET",
        url="https://sandbox.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials",
        json={"access_token": "mpesa-tok", "expires_in": "3599"},
    )
    httpx_mock.add_response(
        method="POST",
        url="https://sandbox.safaricom.co.ke/mpesa/stkpush/v1/processrequest",
        json={
            "MerchantRequestID": "mr-e2e-1",
            "CheckoutRequestID": "ws_CO_e2e_1",
            "ResponseCode": "0",
            "ResponseDescription": "Success. Request accepted for processing",
        },
    )
    # Poll 1: Daraja HTTP 500 500.001.1001 ("being processed") -> PENDING NON_FINAL
    httpx_mock.add_response(
        method="POST",
        url="https://sandbox.safaricom.co.ke/mpesa/stkpushquery/v1/query",
        status_code=500,
        json={
            "requestId": "req-1",
            "errorCode": "500.001.1001",
            "errorMessage": "The transaction is being processed",
        },
    )
    # Poll 2: Daraja DS timeout 1037 -> FAILED PROVISIONAL (can still change)
    httpx_mock.add_response(
        method="POST",
        url="https://sandbox.safaricom.co.ke/mpesa/stkpushquery/v1/query",
        json={
            "CheckoutRequestID": "ws_CO_e2e_1",
            "ResultCode": "1037",
            "ResultDesc": "DS timeout user cannot be reached",
        },
    )

    with (
        MpesaClient(_mpesa_config()) as client,
        PaymentRouter([MpesaProvider(client)]) as router,
    ):
        init_res = router.collect(
            PaymentRequest(
                amount="250",
                currency="KES",
                payer_msisdn="0712345678",
                external_id="ord-ke-1",
            )
        )
        assert init_res.source == ObservationSource.INITIATION
        assert init_res.finality == StatusFinality.NON_FINAL
        assert init_res.supports_status_polling is True
        assert init_res.should_requery() is True

        poll_processing = router.get_status(init_res.reference_id, provider="mpesa")
        assert poll_processing.status == NormalizedStatus.PENDING
        assert poll_processing.raw_status == "500.001.1001"
        assert poll_processing.finality == StatusFinality.NON_FINAL
        assert poll_processing.should_requery() is True

        poll_timeout = router.get_status(init_res.reference_id, provider="mpesa")
        assert poll_timeout.status == NormalizedStatus.FAILED
        assert poll_timeout.raw_status == "1037"
        assert poll_timeout.finality == StatusFinality.PROVISIONAL
        assert poll_timeout.can_still_change() is True
        assert poll_timeout.should_requery() is True

        # Late STK webhook confirms customer actually completed payment
        webhook_res = router.parse_webhook(
            "mpesa",
            {
                "Body": {
                    "stkCallback": {
                        "MerchantRequestID": "mr-e2e-1",
                        "CheckoutRequestID": "ws_CO_e2e_1",
                        "ResultCode": 0,
                        "ResultDesc": "The service request is processed successfully.",
                        "CallbackMetadata": {
                            "Item": [
                                {"Name": "Amount", "Value": 250},
                                {"Name": "MpesaReceiptNumber", "Value": "RKT98765"},
                            ]
                        },
                    }
                }
            },
        )
        assert webhook_res.status == NormalizedStatus.SUCCEEDED
        assert webhook_res.source == ObservationSource.WEBHOOK
        assert webhook_res.is_final() is True

        transition = reconcile_status(poll_timeout, webhook_res)
        assert transition.transition == TransitionKind.LATE_SETTLEMENT
        assert transition.effective_status == NormalizedStatus.SUCCEEDED
        assert transition.requires_reconciliation is True


@pytest.mark.asyncio
async def test_e2e_mpesa_b2c_webhook_only_flow_async(httpx_mock: HTTPXMock) -> None:
    """E2E: M-Pesa B2C initiation marks supports_status_polling=False and resolves via webhook."""
    httpx_mock.add_response(
        method="GET",
        url="https://sandbox.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials",
        json={"access_token": "mpesa-tok", "expires_in": "3599"},
    )
    httpx_mock.add_response(
        method="POST",
        url="https://sandbox.safaricom.co.ke/mpesa/b2c/v3/paymentrequest",
        json={
            "ConversationID": "AG_B2C_1",
            "OriginatorConversationID": "orig-b2c-1",
            "ResponseCode": "0",
            "ResponseDescription": "Accept the service request successfully.",
        },
    )

    async with (
        AsyncMpesaClient(_mpesa_config()) as client,
        AsyncPaymentRouter([AsyncMpesaProvider(client)]) as router,
    ):
        init_res = await router.disburse(
            DisbursementRequest(
                amount="500",
                currency="KES",
                payee_msisdn="254712345678",
                external_id="payout-ke-1",
            )
        )
        assert init_res.status == NormalizedStatus.PENDING
        assert init_res.source == ObservationSource.INITIATION
        assert init_res.is_final() is False
        assert init_res.can_still_change() is True
        assert init_res.supports_status_polling is False
        assert init_res.should_requery() is False

        cb_res = router.parse_webhook(
            "mpesa",
            {
                "Result": {
                    "ResultCode": 0,
                    "ResultDesc": "The service request is processed successfully.",
                    "OriginatorConversationID": "orig-b2c-1",
                    "ConversationID": "AG_B2C_1",
                    "TransactionID": "B2CRCPT99",
                }
            },
        )
        assert cb_res.status == NormalizedStatus.SUCCEEDED
        assert cb_res.is_final() is True
        assert cb_res.supports_status_polling is False

        tr = reconcile_status(init_res, cb_res)
        assert tr.transition == TransitionKind.PROGRESSED
        assert tr.effective_status == NormalizedStatus.SUCCEEDED
        assert tr.requires_reconciliation is False


def test_e2e_paystack_abandoned_then_hmac_verified_late_settlement_and_refund(
    httpx_mock: HTTPXMock,
) -> None:
    """E2E: Paystack abandoned (provisional) -> verified charge.success -> refund.processed."""
    secret = "sk_test_paystack_e2e_secret"
    httpx_mock.add_response(
        method="POST",
        url="https://api.paystack.co/transaction/initialize",
        json={
            "status": True,
            "data": {
                "authorization_url": "https://checkout.paystack.com/abc",
                "reference": "ps-e2e-ref-1",
            },
        },
    )
    httpx_mock.add_response(
        method="GET",
        url="https://api.paystack.co/transaction/verify/ps-e2e-ref-1",
        json={
            "status": True,
            "data": {
                "id": 1001,
                "reference": "ps-e2e-ref-1",
                "status": "abandoned",
                "amount": 25000,
                "currency": "NGN",
            },
        },
    )

    with (
        PaystackClient(
            PaystackConfig(
                secret_key=secret,
                default_customer_email="buyer@example.com",
            )
        ) as client,
        PaymentRouter([PaystackProvider(client)]) as router,
    ):
        init_res = router.collect(
            PaymentRequest(
                amount="250.00",
                currency="NGN",
                payer_msisdn="2348012345678",
                reference_id="ps-e2e-ref-1",
            )
        )
        assert init_res.source == ObservationSource.INITIATION
        assert init_res.should_requery() is True

        abandoned_res = router.get_status("ps-e2e-ref-1", provider="paystack")
        assert abandoned_res.status == NormalizedStatus.EXPIRED
        assert abandoned_res.is_failed() is True
        assert abandoned_res.raw_status == "abandoned"
        assert abandoned_res.finality == StatusFinality.PROVISIONAL
        assert abandoned_res.can_still_change() is True
        assert abandoned_res.should_requery() is True

        # Verified HMAC-SHA512 late charge.success webhook arrives
        success_body = json.dumps(
            {
                "event": "charge.success",
                "data": {
                    "id": 1001,
                    "reference": "ps-e2e-ref-1",
                    "status": "success",
                    "amount": 25000,
                    "currency": "NGN",
                    "gateway_response": "Successful",
                },
            }
        ).encode("utf-8")
        sig = hmac.new(secret.encode("utf-8"), success_body, hashlib.sha512).hexdigest()
        verify_raw_webhook_request(
            raw_body=success_body,
            headers={"x-paystack-signature": sig},
            signature_header_name="x-paystack-signature",
            secret=secret,
            algorithm="sha512",
            provider="paystack",
        )
        settled_wh = router.parse_webhook("paystack", success_body)
        tr_late = reconcile_status(abandoned_res, settled_wh)
        assert tr_late.transition == TransitionKind.LATE_SETTLEMENT
        assert tr_late.effective_status == NormalizedStatus.SUCCEEDED
        assert tr_late.requires_reconciliation is True

        # Subsequent refund.processed webhook -> POST_SETTLEMENT_REVERSAL
        refund_wh = router.parse_webhook(
            "paystack",
            {
                "event": "refund.processed",
                "data": {
                    "status": "processed",
                    "transaction_reference": "ps-e2e-ref-1",
                    "amount": 25000,
                    "currency": "NGN",
                },
            },
        )
        tr_rev = reconcile_status(settled_wh, refund_wh)
        assert tr_rev.transition == TransitionKind.POST_SETTLEMENT_REVERSAL
        assert tr_rev.effective_status == NormalizedStatus.REVERSED
        assert tr_rev.requires_reconciliation is True


def test_e2e_airtel_ambiguous_unknown_and_base64_webhook(httpx_mock: HTTPXMock) -> None:
    """E2E: Airtel TA -> unknown carrier status (PROVISIONAL) -> Base64 HMAC TS webhook."""
    httpx_mock.add_response(
        method="POST",
        url="https://openapiuat.airtel.africa/auth/oauth2/token",
        json={"access_token": "airtel-tok", "expires_in": 3600},
    )
    httpx_mock.add_response(
        method="GET",
        url="https://openapiuat.airtel.africa/standard/v1/payments/air-e2e-1",
        json={
            "status": {"code": "200", "message": "Success", "result_code": "00"},
            "data": {"transaction": {"id": "air-e2e-1", "status": "TA"}},
        },
    )
    httpx_mock.add_response(
        method="GET",
        url="https://openapiuat.airtel.africa/standard/v1/payments/air-e2e-1",
        json={
            "status": {"code": "200", "message": "Success", "result_code": "00"},
            "data": {"transaction": {"id": "air-e2e-1", "status": "CARRIER_TEMP_ERR"}},
        },
    )
    httpx_mock.add_response(
        method="GET",
        url="https://openapiuat.airtel.africa/standard/v1/payments/air-e2e-1",
        json={
            "status": {"code": "200", "message": "Success", "result_code": "00"},
            "data": {"transaction": {"id": "air-e2e-1", "status": "TS"}},
        },
    )

    with (
        AirtelClient(_airtel_config()) as client,
        PaymentRouter([AirtelMoneyProvider(client)]) as router,
    ):
        # wait_for_final=True bridges TA (NON_FINAL) and CARRIER_TEMP_ERR (PROVISIONAL) to TS (FINAL)
        settled = wait_for_settlement(
            lambda: router.get_status("air-e2e-1", provider="airtel_money"),
            interval=0.01,
            sleep_fn=lambda _: None,
            wait_for_final=True,
        )
        assert settled.status == NormalizedStatus.SUCCEEDED
        assert settled.raw_status == "TS"
        assert settled.is_final() is True

        # Verify Base64 HMAC Airtel webhook
        wh_body = json.dumps(
            {
                "transaction": {
                    "id": "air-e2e-1",
                    "status_code": "TS",
                    "airtel_money_id": "MP26.AIRTEL.1",
                }
            }
        ).encode("utf-8")
        b64_sig = base64.b64encode(
            hmac.new(b"airtel-wh-secret", wh_body, hashlib.sha256).digest()
        ).decode("ascii")
        verify_raw_webhook_request(
            raw_body=wh_body,
            headers={"x-signature": b64_sig},
            signature_header_name="x-signature",
            secret="airtel-wh-secret",
            provider="airtel",
        )
        wh_res = router.parse_webhook("airtel_money", wh_body)
        assert wh_res.status == NormalizedStatus.SUCCEEDED
        assert wh_res.source == ObservationSource.WEBHOOK
        assert wh_res.is_final() is True


def test_e2e_wave_expired_poll_then_late_signed_webhook_and_stale_poll(
    httpx_mock: HTTPXMock,
) -> None:
    """E2E: Wave expired poll (provisional) -> late Wave-Signature webhook -> stale poll ignored."""
    wh_secret = "whsec_wave_e2e"
    httpx_mock.add_response(
        method="GET",
        url="https://api.wave.com/v1/checkout/sessions/cos-e2e-1",
        json={
            "id": "cos-e2e-1",
            "amount": "1500",
            "currency": "XOF",
            "checkout_status": "expired",
            "payment_status": "processing",
            "client_reference": "wave-ord-1",
        },
    )
    httpx_mock.add_response(
        method="GET",
        url="https://api.wave.com/v1/checkout/sessions/cos-e2e-1",
        json={
            "id": "cos-e2e-1",
            "amount": "1500",
            "currency": "XOF",
            "checkout_status": "expired",
            "payment_status": "processing",
            "client_reference": "wave-ord-1",
        },
    )

    with (
        WaveClient(
            WaveConfig(
                api_key="wave_sn_test_key",
                webhook_secret=wh_secret,
                success_url="https://merchant.example.com/ok",
                error_url="https://merchant.example.com/err",
            )
        ) as client,
        PaymentRouter([WaveProvider(client)]) as router,
    ):
        expired_poll = router.get_status("cos-e2e-1", provider="wave")
        assert expired_poll.status == NormalizedStatus.EXPIRED
        assert expired_poll.finality == StatusFinality.PROVISIONAL
        assert expired_poll.should_requery() is True

        wh_body = json.dumps(
            {
                "id": "AE_E2E_1",
                "type": "checkout.session.completed",
                "data": {
                    "id": "cos-e2e-1",
                    "amount": "1500",
                    "currency": "XOF",
                    "checkout_status": "expired",
                    "payment_status": "succeeded",
                    "client_reference": "wave-ord-1",
                    "transaction_id": "T_WAVE_99",
                },
            }
        ).encode("utf-8")
        ts = int(time.time())
        sig = hmac.new(
            wh_secret.encode("utf-8"),
            str(ts).encode("ascii") + wh_body,
            hashlib.sha256,
        ).hexdigest()
        client.verify_webhook(wh_body, f"t={ts},v1={sig}")

        wh_settled = router.parse_webhook("wave", wh_body)
        tr_late = reconcile_status(expired_poll, wh_settled)
        assert tr_late.transition == TransitionKind.LATE_SETTLEMENT
        assert tr_late.effective_status == NormalizedStatus.SUCCEEDED
        assert tr_late.requires_reconciliation is True

        # Stale poll arriving after final webhook must NOT regress SUCCEEDED
        stale_poll = router.get_status("cos-e2e-1", provider="wave")
        tr_stale = reconcile_status(wh_settled, stale_poll)
        assert tr_stale.transition == TransitionKind.STALE_REGRESSION
        assert tr_stale.effective_status == NormalizedStatus.SUCCEEDED
        assert tr_stale.is_stale is True


def test_e2e_flutterwave_and_orange_money_webhook_reconciliation(
    httpx_mock: HTTPXMock,
) -> None:
    """E2E: Flutterwave verif-hash reversal & Orange Money provisional EXPIRED -> SUCCESS."""
    # Flutterwave
    httpx_mock.add_response(
        method="GET",
        url="https://api.flutterwave.com/v3/transactions/verify_by_reference?tx_ref=flw-e2e-1",
        json={
            "status": "success",
            "data": {
                "id": 777,
                "tx_ref": "flw-e2e-1",
                "amount": 1500,
                "currency": "UGX",
                "status": "successful",
            },
        },
    )
    with (
        FlutterwaveClient(
            FlutterwaveConfig(
                secret_key="FLWSECK_TEST-e2e",
                webhook_hash="flw-verif-secret",
                default_customer_email="buyer@example.com",
            )
        ) as flw_client,
        PaymentRouter([FlutterwaveProvider(flw_client)]) as flw_router,
    ):
        polled_ok = flw_router.get_status("flw-e2e-1", provider="flutterwave")
        assert polled_ok.status == NormalizedStatus.SUCCEEDED
        assert polled_ok.is_final() is True

        verify_static_token_webhook_request(
            headers={"verif-hash": "flw-verif-secret"},
            token_header_name="verif-hash",
            expected_token="flw-verif-secret",
            provider="flutterwave",
        )
        rev_wh = flw_router.parse_webhook(
            "flutterwave",
            {
                "event": "charge.completed",
                "data": {
                    "id": 777,
                    "tx_ref": "flw-e2e-1",
                    "amount": 1500,
                    "currency": "UGX",
                    "status": "reversed",
                },
            },
        )
        tr_rev = reconcile_status(polled_ok, rev_wh)
        assert tr_rev.transition == TransitionKind.POST_SETTLEMENT_REVERSAL
        assert tr_rev.requires_reconciliation is True

    # Orange Money
    httpx_mock.add_response(
        method="POST",
        url="https://api.orange.com/oauth/v3/token",
        json={"access_token": "om-tok", "expires_in": 3600},
    )
    httpx_mock.add_response(
        method="POST",
        url="https://api.orange.com/orange-money-webpay/dev/v1/webpayment",
        json={
            "status": 201,
            "pay_token": "PT_E2E_1",
            "payment_url": "https://webpayment.orange.com/pay/PT_E2E_1",
            "notif_token": "NOTIF_E2E_1",
        },
    )
    httpx_mock.add_response(
        method="POST",
        url="https://api.orange.com/orange-money-webpay/dev/v1/transactionstatus",
        json={"status": "EXPIRED", "order_id": "om-ord-1"},
    )
    with (
        OrangeMoneyClient(
            OrangeMoneyConfig(
                client_id="om-id",
                client_secret="om-sec",
                merchant_key="om-key",
                return_url="https://merchant.example.com/ret",
                cancel_url="https://merchant.example.com/can",
                notif_url="https://merchant.example.com/notif",
            )
        ) as om_client,
        PaymentRouter([OrangeMoneyProvider(om_client)]) as om_router,
    ):
        init_res = om_router.collect(
            PaymentRequest(
                amount="750",
                currency="XOF",
                payer_msisdn="221771234567",
                external_id="om-ord-1",
            )
        )
        assert init_res.reference_id == "PT_E2E_1"
        assert init_res.source == ObservationSource.INITIATION
        assert init_res.should_requery() is True

        polled_exp = om_router.get_status("PT_E2E_1", provider="orange_money")
        assert polled_exp.status == NormalizedStatus.EXPIRED
        assert polled_exp.finality == StatusFinality.PROVISIONAL
        assert polled_exp.should_requery() is True

        notif_payload = {
            "status": "SUCCESS",
            "notif_token": "NOTIF_E2E_1",
            "txnid": "MP26.OM.1",
            "pay_token": "PT_E2E_1",
        }
        om_client.verify_webhook_notification(notif_payload)
        wh_ok = om_router.parse_webhook("orange_money", notif_payload)
        tr_om = reconcile_status(polled_exp, wh_ok)
        assert tr_om.transition == TransitionKind.LATE_SETTLEMENT
        assert tr_om.effective_status == NormalizedStatus.SUCCEEDED
        assert tr_om.requires_reconciliation is True


@pytest.mark.asyncio
async def test_e2e_multi_rail_failover_late_settlement_double_debit_sync_and_async(
    httpx_mock: HTTPXMock,
) -> None:
    """E2E: MTN 503 failover to Airtel -> MTN later settles via webhook -> double settlement flagged."""
    # Sync failover run
    httpx_mock.add_response(
        method="POST",
        url="https://sandbox.momodeveloper.mtn.com/collection/token/",
        json={
            "access_token": "mtn-tok",
            "token_type": "access_token",
            "expires_in": 3600,
        },
    )
    httpx_mock.add_response(
        method="POST",
        url="https://sandbox.momodeveloper.mtn.com/collection/v1_0/requesttopay",
        status_code=503,
    )
    httpx_mock.add_response(
        method="POST",
        url="https://openapiuat.airtel.africa/auth/oauth2/token",
        json={"access_token": "airtel-tok", "expires_in": 3600},
    )
    httpx_mock.add_response(
        method="POST",
        url="https://openapiuat.airtel.africa/merchant/v1/payments/",
        json={"status": {"code": "200", "message": "Accepted", "result_code": "00"}},
    )
    httpx_mock.add_response(
        method="GET",
        url="https://openapiuat.airtel.africa/standard/v1/payments/ord-failover-1",
        json={
            "status": {"code": "200", "message": "Success", "result_code": "00"},
            "data": {"transaction": {"id": "ord-failover-1", "status": "TS"}},
        },
    )

    with (
        PyMomoSDK(_mtn_config()) as mtn_client,
        AirtelClient(_airtel_config()) as airtel_client,
        PaymentRouter(
            [MtnMomoProvider(mtn_client), AirtelMoneyProvider(airtel_client)]
        ) as router,
    ):
        primary_init = router.collect(
            PaymentRequest(
                amount="5000",
                currency="UGX",
                payer_msisdn="256771234567",
                reference_id="ord-failover-1",
                external_id="ord-failover-1",
            ),
            fallback=True,
            allow_ambiguous_write_fallback=True,
        )
        assert primary_init.provider == "airtel_money"
        prior_meta = primary_init.raw["prior_failed_attempts"]
        assert len(prior_meta) == 1
        assert prior_meta[0]["provider"] == "mtn_momo"
        mtn_ref = prior_meta[0]["reference_id"]
        assert mtn_ref is not None

        airtel_settled = router.get_status(
            primary_init.reference_id, provider="airtel_money"
        )
        mtn_late_wh = router.parse_webhook(
            "mtn_momo",
            {
                "referenceId": mtn_ref,
                "financialTransactionId": "MTN-LATE-777",
                "externalId": "ord-failover-1",
                "amount": "5000",
                "currency": "UGX",
                "status": "SUCCESSFUL",
            },
        )
        multi = reconcile_multi_rail(airtel_settled, [mtn_late_wh])
        assert multi.has_double_settlement is True
        assert multi.has_late_prior_settlement is True
        assert multi.requires_reconciliation is True
        assert {a.provider for a in multi.settled_attempts} == {
            "mtn_momo",
            "airtel_money",
        }

    # Async failover parity
    httpx_mock.add_response(
        method="POST",
        url="https://sandbox.momodeveloper.mtn.com/collection/token/",
        json={
            "access_token": "mtn-tok-a",
            "token_type": "access_token",
            "expires_in": 3600,
        },
    )
    httpx_mock.add_response(
        method="POST",
        url="https://sandbox.momodeveloper.mtn.com/collection/v1_0/requesttopay",
        status_code=503,
    )
    httpx_mock.add_response(
        method="POST",
        url="https://openapiuat.airtel.africa/auth/oauth2/token",
        json={"access_token": "airtel-tok-a", "expires_in": 3600},
    )
    httpx_mock.add_response(
        method="POST",
        url="https://openapiuat.airtel.africa/merchant/v1/payments/",
        json={"status": {"code": "200", "message": "Accepted", "result_code": "00"}},
    )
    httpx_mock.add_response(
        method="GET",
        url="https://openapiuat.airtel.africa/standard/v1/payments/ord-failover-2",
        json={
            "status": {"code": "200", "message": "Success", "result_code": "00"},
            "data": {"transaction": {"id": "ord-failover-2", "status": "TS"}},
        },
    )

    async with (
        AsyncPyMomoSDK(_mtn_config()) as amtn,
        AsyncAirtelClient(_airtel_config()) as aairtel,
        AsyncPaymentRouter(
            [AsyncMtnMomoProvider(amtn), AsyncAirtelMoneyProvider(aairtel)]
        ) as arouter,
    ):
        aprimary = await arouter.collect(
            PaymentRequest(
                amount="5000",
                currency="UGX",
                payer_msisdn="256771234567",
                reference_id="ord-failover-2",
                external_id="ord-failover-2",
            ),
            fallback=True,
            allow_ambiguous_write_fallback=True,
        )
        mtn_ref_a = aprimary.raw["prior_failed_attempts"][0]["reference_id"]
        aairtel_settled = await arouter.get_status(
            aprimary.reference_id, provider="airtel_money"
        )
        amtn_wh = arouter.parse_webhook(
            "mtn_momo",
            {
                "referenceId": mtn_ref_a,
                "financialTransactionId": "MTN-LATE-888",
                "externalId": "ord-failover-2",
                "amount": "5000",
                "currency": "UGX",
                "status": "SUCCESSFUL",
            },
        )
        amulti = reconcile_multi_rail(aairtel_settled, [amtn_wh])
        assert amulti.has_double_settlement is True
        assert amulti.requires_reconciliation is True
