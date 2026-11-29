from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from py_momo_sdk import (
    AsyncPaymentRouter,
    BalanceResult,
    DisbursementRequest,
    NormalizedStatus,
    ObservationSource,
    PaymentRequest,
    PaymentResult,
    PaymentRouter,
    ProviderCapabilities,
    PyMomoSDKError,
    StatusFinality,
    TransactionFailedError,
    TransitionKind,
    WebhookVerificationError,
    async_wait_for_settlement,
    parse_airtel_webhook,
    parse_flutterwave_webhook,
    parse_mpesa_webhook,
    parse_mtn_webhook,
    parse_orange_webhook,
    parse_paystack_webhook,
    parse_wave_webhook,
    parse_webhook,
    reconcile_multi_rail,
    reconcile_status,
    wait_for_settlement,
)


def _obs(
    status: NormalizedStatus,
    *,
    provider: str = "mtn_momo",
    reference_id: str = "ref-1",
    source: ObservationSource = ObservationSource.POLL,
    finality: StatusFinality | None = None,
    supports_status_polling: bool = True,
    observed_at: datetime | None = None,
    raw_status: str | None = None,
) -> PaymentResult:
    kwargs: dict[str, Any] = {
        "provider": provider,
        "reference_id": reference_id,
        "status": status,
        "source": source,
        "supports_status_polling": supports_status_polling,
        "raw_status": raw_status or status.value,
    }
    if finality is not None:
        kwargs["finality"] = finality
    if observed_at is not None:
        kwargs["observed_at"] = observed_at
    return PaymentResult(**kwargs)


def test_payment_result_finality_defaults_and_helpers() -> None:
    """PaymentResult derives sensible finality defaults and exposes re-query helpers."""
    pending = PaymentResult(
        provider="mtn_momo",
        reference_id="r-pending",
        status=NormalizedStatus.PENDING,
    )
    assert pending.finality == StatusFinality.NON_FINAL
    assert pending.is_pending() is True
    assert pending.is_final() is False
    assert pending.can_still_change() is True
    assert pending.should_requery() is True
    assert pending.is_reversed() is False
    assert pending.observed_at.tzinfo == timezone.utc

    initiated = PaymentResult(
        provider="mtn_momo",
        reference_id="r-init",
        status=NormalizedStatus.INITIATED,
        source=ObservationSource.INITIATION,
    )
    assert initiated.finality == StatusFinality.NON_FINAL
    assert initiated.can_still_change() is True
    assert initiated.should_requery() is True

    succeeded = PaymentResult(
        provider="mtn_momo",
        reference_id="r-ok",
        status=NormalizedStatus.SUCCEEDED,
    )
    assert succeeded.finality == StatusFinality.FINAL
    assert succeeded.is_successful() is True
    assert succeeded.is_final() is True
    assert succeeded.can_still_change() is False
    assert succeeded.should_requery() is False

    reversed_res = PaymentResult(
        provider="wave",
        reference_id="r-rev",
        status=NormalizedStatus.REVERSED,
    )
    assert reversed_res.is_reversed() is True
    assert reversed_res.is_successful() is False
    assert reversed_res.is_pending() is False
    assert reversed_res.is_failed() is False
    assert reversed_res.is_final() is True
    assert reversed_res.should_requery() is False

    # Provisional failure is still pollable
    provisional_failed = PaymentResult(
        provider="paystack",
        reference_id="r-abandoned",
        status=NormalizedStatus.EXPIRED,
        raw_status="abandoned",
        finality=StatusFinality.PROVISIONAL,
    )
    assert provisional_failed.is_failed() is True
    assert provisional_failed.is_final() is False
    assert provisional_failed.can_still_change() is True
    assert provisional_failed.should_requery() is True

    # Webhook-only flow (M-Pesa B2C) can still change, but should_requery() is False
    b2c_pending = PaymentResult(
        provider="mpesa",
        reference_id="AG_2026_001",
        status=NormalizedStatus.PENDING,
        source=ObservationSource.INITIATION,
        finality=StatusFinality.NON_FINAL,
        supports_status_polling=False,
    )
    assert b2c_pending.is_final() is False
    assert b2c_pending.can_still_change() is True
    assert b2c_pending.should_requery() is False

    # Naive observed_at is normalized to UTC
    naive_ts = datetime(2026, 11, 29, 12, 0, 0)
    res_naive = PaymentResult(
        provider="mtn_momo",
        reference_id="r-tz",
        status=NormalizedStatus.PENDING,
        observed_at=naive_ts,
    )
    assert res_naive.observed_at.tzinfo == timezone.utc
    assert res_naive.observed_at.hour == 12


@pytest.mark.parametrize(
    ("prev_status", "inc_status"),
    [
        (NormalizedStatus.INITIATED, NormalizedStatus.PENDING),
        (NormalizedStatus.INITIATED, NormalizedStatus.SUCCEEDED),
        (NormalizedStatus.INITIATED, NormalizedStatus.FAILED),
        (NormalizedStatus.INITIATED, NormalizedStatus.EXPIRED),
        (NormalizedStatus.INITIATED, NormalizedStatus.REVERSED),
        (NormalizedStatus.PENDING, NormalizedStatus.SUCCEEDED),
        (NormalizedStatus.PENDING, NormalizedStatus.FAILED),
        (NormalizedStatus.PENDING, NormalizedStatus.EXPIRED),
        (NormalizedStatus.PENDING, NormalizedStatus.REVERSED),
    ],
)
def test_reconcile_status_normal_progression(
    prev_status: NormalizedStatus, inc_status: NormalizedStatus
) -> None:
    t0 = datetime(2026, 11, 29, 10, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(seconds=5)
    tr = reconcile_status(
        _obs(prev_status, observed_at=t0),
        _obs(inc_status, observed_at=t1),
    )
    assert tr.transition == TransitionKind.PROGRESSED
    assert tr.effective_status == inc_status
    assert tr.requires_reconciliation is False
    assert tr.is_stale is False


@pytest.mark.parametrize(
    "prev_status", [NormalizedStatus.FAILED, NormalizedStatus.EXPIRED]
)
@pytest.mark.parametrize(
    "prev_finality", [StatusFinality.PROVISIONAL, StatusFinality.FINAL]
)
def test_reconcile_status_late_settlement_from_failed_or_expired(
    prev_status: NormalizedStatus, prev_finality: StatusFinality
) -> None:
    """FAILED or EXPIRED followed by SUCCEEDED must be flagged as LATE_SETTLEMENT."""
    t0 = datetime(2026, 11, 29, 10, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(seconds=30)
    prev = _obs(prev_status, finality=prev_finality, observed_at=t0)
    inc = _obs(
        NormalizedStatus.SUCCEEDED,
        source=ObservationSource.WEBHOOK,
        finality=StatusFinality.FINAL,
        observed_at=t1,
    )
    tr = reconcile_status(prev, inc)
    assert tr.transition == TransitionKind.LATE_SETTLEMENT
    assert tr.effective_status == NormalizedStatus.SUCCEEDED
    assert tr.effective_finality == StatusFinality.FINAL
    assert tr.requires_reconciliation is True
    assert tr.is_stale is False
    assert tr.should_requery is False
    assert tr.reason is not None and prev_status.value in tr.reason


@pytest.mark.parametrize(
    "prev_status",
    [NormalizedStatus.SUCCEEDED, NormalizedStatus.FAILED, NormalizedStatus.EXPIRED],
)
def test_reconcile_status_post_settlement_reversal(
    prev_status: NormalizedStatus,
) -> None:
    t0 = datetime(2026, 11, 29, 10, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=5)
    tr = reconcile_status(
        _obs(prev_status, observed_at=t0),
        _obs(
            NormalizedStatus.REVERSED,
            source=ObservationSource.WEBHOOK,
            observed_at=t1,
        ),
    )
    assert tr.transition == TransitionKind.POST_SETTLEMENT_REVERSAL
    assert tr.effective_status == NormalizedStatus.REVERSED
    assert tr.requires_reconciliation is True
    assert tr.is_stale is False


def test_reconcile_status_unchanged_and_finality_upgrades_or_downgrades() -> None:
    t0 = datetime(2026, 11, 29, 10, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(seconds=10)

    # Upgrade provisional FAILED -> final FAILED via webhook
    upgraded = reconcile_status(
        _obs(
            NormalizedStatus.FAILED,
            source=ObservationSource.POLL,
            finality=StatusFinality.PROVISIONAL,
            observed_at=t0,
        ),
        _obs(
            NormalizedStatus.FAILED,
            source=ObservationSource.WEBHOOK,
            finality=StatusFinality.FINAL,
            observed_at=t1,
        ),
    )
    assert upgraded.transition == TransitionKind.UNCHANGED
    assert upgraded.effective_finality == StatusFinality.FINAL
    assert upgraded.is_stale is False
    assert upgraded.should_requery is False

    # Downgrade final FAILED -> provisional FAILED is stale regression
    downgraded = reconcile_status(
        _obs(
            NormalizedStatus.FAILED,
            source=ObservationSource.WEBHOOK,
            finality=StatusFinality.FINAL,
            observed_at=t1,
        ),
        _obs(
            NormalizedStatus.FAILED,
            source=ObservationSource.POLL,
            finality=StatusFinality.PROVISIONAL,
            observed_at=t1,
        ),
    )
    assert downgraded.transition == TransitionKind.STALE_REGRESSION
    assert downgraded.effective_finality == StatusFinality.FINAL
    assert downgraded.is_stale is True

    # Older identical timestamp marks is_stale=True
    older_same = reconcile_status(
        _obs(NormalizedStatus.PENDING, observed_at=t1),
        _obs(NormalizedStatus.PENDING, observed_at=t0),
    )
    assert older_same.transition == TransitionKind.UNCHANGED
    assert older_same.is_stale is True


def test_reconcile_status_stale_regressions_and_conflicts() -> None:
    t0 = datetime(2026, 11, 29, 10, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(seconds=15)
    t2 = t1 + timedelta(seconds=15)

    # PENDING -> INITIATED is stale regression
    tr_init = reconcile_status(
        _obs(NormalizedStatus.PENDING, observed_at=t1),
        _obs(
            NormalizedStatus.INITIATED,
            source=ObservationSource.INITIATION,
            observed_at=t0,
        ),
    )
    assert tr_init.transition == TransitionKind.STALE_REGRESSION
    assert tr_init.effective_status == NormalizedStatus.PENDING
    assert tr_init.is_stale is True

    # SUCCEEDED (webhook) followed by stale FAILED (poll) preserves SUCCEEDED
    tr_stale_fail = reconcile_status(
        _obs(
            NormalizedStatus.SUCCEEDED, source=ObservationSource.WEBHOOK, observed_at=t1
        ),
        _obs(NormalizedStatus.FAILED, source=ObservationSource.POLL, observed_at=t2),
    )
    assert tr_stale_fail.transition == TransitionKind.STALE_REGRESSION
    assert tr_stale_fail.effective_status == NormalizedStatus.SUCCEEDED
    assert tr_stale_fail.is_stale is True
    assert tr_stale_fail.requires_reconciliation is False

    # SUCCEEDED followed by PENDING is stale regression
    tr_stale_pending = reconcile_status(
        _obs(NormalizedStatus.SUCCEEDED, observed_at=t1),
        _obs(NormalizedStatus.PENDING, observed_at=t2),
    )
    assert tr_stale_pending.transition == TransitionKind.STALE_REGRESSION
    assert tr_stale_pending.effective_status == NormalizedStatus.SUCCEEDED
    assert tr_stale_pending.is_stale is True

    # Contradictory final webhook FAILED after final webhook SUCCEEDED is CONFLICT
    tr_conflict = reconcile_status(
        _obs(
            NormalizedStatus.SUCCEEDED, source=ObservationSource.WEBHOOK, observed_at=t1
        ),
        _obs(NormalizedStatus.FAILED, source=ObservationSource.WEBHOOK, observed_at=t2),
    )
    assert tr_conflict.transition == TransitionKind.CONFLICT
    assert tr_conflict.effective_status == NormalizedStatus.SUCCEEDED
    assert tr_conflict.requires_reconciliation is True
    assert tr_conflict.is_stale is False

    # REVERSED followed by stale poll SUCCEEDED is stale regression; newer final webhook is conflict
    tr_rev_stale = reconcile_status(
        _obs(
            NormalizedStatus.REVERSED, source=ObservationSource.WEBHOOK, observed_at=t1
        ),
        _obs(NormalizedStatus.SUCCEEDED, source=ObservationSource.POLL, observed_at=t2),
    )
    assert tr_rev_stale.transition == TransitionKind.STALE_REGRESSION
    assert tr_rev_stale.effective_status == NormalizedStatus.REVERSED
    assert tr_rev_stale.is_stale is True

    tr_rev_conflict = reconcile_status(
        _obs(
            NormalizedStatus.REVERSED, source=ObservationSource.WEBHOOK, observed_at=t1
        ),
        _obs(
            NormalizedStatus.SUCCEEDED, source=ObservationSource.WEBHOOK, observed_at=t2
        ),
    )
    assert tr_rev_conflict.transition == TransitionKind.CONFLICT
    assert tr_rev_conflict.effective_status == NormalizedStatus.REVERSED
    assert tr_rev_conflict.requires_reconciliation is True

    # Final FAILED followed by PENDING is stale regression
    tr_fail_pending_stale = reconcile_status(
        _obs(NormalizedStatus.FAILED, finality=StatusFinality.FINAL, observed_at=t1),
        _obs(NormalizedStatus.PENDING, observed_at=t2),
    )
    assert tr_fail_pending_stale.transition == TransitionKind.STALE_REGRESSION
    assert tr_fail_pending_stale.effective_status == NormalizedStatus.FAILED

    # Provisional FAILED followed by newer poll PENDING is CONFLICT (requery recommended)
    tr_prov_pending = reconcile_status(
        _obs(
            NormalizedStatus.FAILED, finality=StatusFinality.PROVISIONAL, observed_at=t1
        ),
        _obs(NormalizedStatus.PENDING, observed_at=t2),
    )
    assert tr_prov_pending.transition == TransitionKind.CONFLICT
    assert tr_prov_pending.effective_status == NormalizedStatus.PENDING
    assert tr_prov_pending.requires_reconciliation is True
    assert tr_prov_pending.should_requery is True

    # Provisional EXPIRED finalized as FAILED is PROGRESSED
    tr_exp_fail = reconcile_status(
        _obs(
            NormalizedStatus.EXPIRED,
            finality=StatusFinality.PROVISIONAL,
            observed_at=t1,
        ),
        _obs(NormalizedStatus.FAILED, finality=StatusFinality.FINAL, observed_at=t2),
    )
    assert tr_exp_fail.transition == TransitionKind.PROGRESSED
    assert tr_exp_fail.effective_status == NormalizedStatus.FAILED
    assert tr_exp_fail.effective_finality == StatusFinality.FINAL

    # Final FAILED followed by provisional EXPIRED is stale regression
    tr_fail_exp_stale = reconcile_status(
        _obs(NormalizedStatus.FAILED, finality=StatusFinality.FINAL, observed_at=t1),
        _obs(
            NormalizedStatus.EXPIRED,
            finality=StatusFinality.PROVISIONAL,
            observed_at=t2,
        ),
    )
    assert tr_fail_exp_stale.transition == TransitionKind.STALE_REGRESSION
    assert tr_fail_exp_stale.effective_status == NormalizedStatus.FAILED

    # Cross-provider calls raise ValueError
    with pytest.raises(ValueError, match="reconcile_multi_rail"):
        reconcile_status(
            _obs(NormalizedStatus.FAILED, provider="mtn_momo"),
            _obs(NormalizedStatus.SUCCEEDED, provider="airtel_money"),
        )


def test_reconcile_multi_rail_failover_scenarios() -> None:
    """Multi-rail reconciliation flags double settlement, late prior settlement, and pending requeries."""
    # 1. Double settlement (Rail 1 5xx failover settled later while Rail 2 also settled)
    r1_late = _obs(
        NormalizedStatus.SUCCEEDED,
        provider="mtn_momo",
        reference_id="mtn-1",
        source=ObservationSource.WEBHOOK,
    )
    r2_ok = _obs(
        NormalizedStatus.SUCCEEDED,
        provider="airtel_money",
        reference_id="air-1",
        source=ObservationSource.POLL,
    )
    double = reconcile_multi_rail(r2_ok, [r1_late])
    assert double.has_double_settlement is True
    assert double.has_late_prior_settlement is True
    assert double.requires_reconciliation is True
    assert double.effective_status == NormalizedStatus.SUCCEEDED
    assert len(double.settled_attempts) == 2
    assert double.reason is not None and "Multiple rails settled" in double.reason

    # 2. Primary failed, prior rail settled late
    r2_fail = _obs(
        NormalizedStatus.FAILED,
        provider="airtel_money",
        reference_id="air-2",
        finality=StatusFinality.FINAL,
    )
    late_prior = reconcile_multi_rail(r2_fail, [r1_late])
    assert late_prior.has_double_settlement is False
    assert late_prior.has_late_prior_settlement is True
    assert late_prior.requires_reconciliation is True
    assert late_prior.effective_status == NormalizedStatus.SUCCEEDED
    assert late_prior.settled_attempts == (r1_late,)

    # 3. Clean failover (Rail 1 final failed, Rail 2 succeeded)
    r1_final_fail = _obs(
        NormalizedStatus.FAILED,
        provider="mtn_momo",
        reference_id="mtn-3",
        finality=StatusFinality.FINAL,
    )
    clean = reconcile_multi_rail(r2_ok, [r1_final_fail])
    assert clean.has_double_settlement is False
    assert clean.has_late_prior_settlement is False
    assert clean.requires_reconciliation is False
    assert clean.effective_status == NormalizedStatus.SUCCEEDED

    # 4. Unresolved attempts track which rails need re-querying (excluding webhook-only B2C)
    r1_prov = _obs(
        NormalizedStatus.FAILED,
        provider="paystack",
        reference_id="ps-1",
        finality=StatusFinality.PROVISIONAL,
        supports_status_polling=True,
    )
    r2_b2c = _obs(
        NormalizedStatus.PENDING,
        provider="mpesa",
        reference_id="b2c-1",
        finality=StatusFinality.NON_FINAL,
        supports_status_polling=False,
    )
    unresolved = reconcile_multi_rail(r2_b2c, [r1_prov])
    assert unresolved.effective_status == NormalizedStatus.PENDING
    assert unresolved.unresolved_attempts == (r1_prov, r2_b2c)
    assert unresolved.should_requery_attempts == (r1_prov,)

    # 5. Reversal on prior rail alongside settlement on primary
    r1_rev = _obs(NormalizedStatus.REVERSED, provider="wave", reference_id="w-1")
    rev_res = reconcile_multi_rail(r2_ok, [r1_rev])
    assert rev_res.has_late_prior_settlement is True
    assert rev_res.requires_reconciliation is True

    # 6. All failed -> primary status
    all_fail = reconcile_multi_rail(r2_fail, [r1_final_fail])
    assert all_fail.effective_status == NormalizedStatus.FAILED
    assert all_fail.requires_reconciliation is False

    # 7. Only reversed -> REVERSED
    only_rev = reconcile_multi_rail(r2_fail, [r1_rev])
    assert only_rev.effective_status == NormalizedStatus.REVERSED
    assert only_rev.requires_reconciliation is True


def test_parse_webhook_all_seven_rails_and_aliases() -> None:
    """Unified parse_webhook normalizes webhook payloads across all 7 rails."""
    # 1. MTN MoMo (including raw bytes input and alias "mtn")
    mtn_bytes = json.dumps(
        {
            "financialTransactionId": "88771122",
            "externalId": "inv-mtn-1",
            "amount": "1500",
            "currency": "UGX",
            "status": "SUCCESSFUL",
        }
    ).encode("utf-8")
    mtn_res = parse_webhook("mtn", mtn_bytes)
    assert mtn_res.provider == "mtn_momo"
    assert mtn_res.reference_id == "inv-mtn-1"
    assert mtn_res.provider_transaction_id == "88771122"
    assert mtn_res.status == NormalizedStatus.SUCCEEDED
    assert mtn_res.raw_status == "SUCCESSFUL"
    assert mtn_res.source == ObservationSource.WEBHOOK
    assert mtn_res.is_final() is True

    # 2. Airtel Money (flat transaction + nested data.transaction + TA/TE/TR/unknown)
    airtel_res = parse_webhook(
        "airtel",
        {
            "transaction": {
                "id": "air-ref-1",
                "status_code": "TS",
                "airtel_money_id": "MP260101.001",
                "message": "Paid UGX 5000",
                "amount": "5000",
                "currency": "UGX",
            }
        },
    )
    assert airtel_res.provider == "airtel_money"
    assert airtel_res.status == NormalizedStatus.SUCCEEDED
    assert airtel_res.raw_status == "TS"
    assert airtel_res.is_final() is True

    airtel_ambiguous = parse_airtel_webhook(
        {"data": {"transaction": {"id": "air-ref-2", "status": "TA"}}}
    )
    assert airtel_ambiguous.status == NormalizedStatus.PENDING
    assert airtel_ambiguous.finality == StatusFinality.NON_FINAL
    assert airtel_ambiguous.should_requery() is True

    airtel_unknown = parse_airtel_webhook(
        {"transaction": {"id": "air-ref-3", "status_code": "CARRIER_RETRY_99"}}
    )
    assert airtel_unknown.status == NormalizedStatus.FAILED
    assert airtel_unknown.raw_status == "CARRIER_RETRY_99"
    assert airtel_unknown.finality == StatusFinality.PROVISIONAL
    assert airtel_unknown.can_still_change() is True
    assert airtel_unknown.should_requery() is True

    airtel_rev = parse_airtel_webhook(
        {"transaction": {"id": "air-ref-4", "status_code": "TR"}}
    )
    assert airtel_rev.status == NormalizedStatus.REVERSED
    assert airtel_rev.is_reversed() is True
    assert airtel_rev.is_final() is True

    airtel_exp = parse_airtel_webhook(
        {"transaction": {"id": "air-ref-5", "status_code": "TE"}}
    )
    assert airtel_exp.status == NormalizedStatus.EXPIRED
    assert airtel_exp.is_final() is True

    # 3. Safaricom M-Pesa (STK Push & B2C ResultURL)
    mpesa_stk = parse_webhook(
        "mpesa",
        {
            "Body": {
                "stkCallback": {
                    "MerchantRequestID": "mr-1",
                    "CheckoutRequestID": "ws_CO_123",
                    "ResultCode": 0,
                    "ResultDesc": "Processed successfully",
                    "CallbackMetadata": {
                        "Item": [
                            {"Name": "Amount", "Value": 250},
                            {"Name": "MpesaReceiptNumber", "Value": "QWE12345"},
                        ]
                    },
                }
            }
        },
    )
    assert mpesa_stk.provider == "mpesa"
    assert mpesa_stk.status == NormalizedStatus.SUCCEEDED
    assert mpesa_stk.raw_status == "0"
    assert mpesa_stk.source == ObservationSource.WEBHOOK
    assert mpesa_stk.is_final() is True
    assert mpesa_stk.supports_status_polling is True

    mpesa_b2c = parse_mpesa_webhook(
        {
            "Result": {
                "ResultCode": 0,
                "ResultDesc": "Success",
                "OriginatorConversationID": "orig-1",
                "ConversationID": "AG_1",
                "TransactionID": "TXB2C1",
            }
        }
    )
    assert mpesa_b2c.status == NormalizedStatus.SUCCEEDED
    assert mpesa_b2c.is_final() is True
    assert mpesa_b2c.supports_status_polling is False

    # 4. Wave (checkout completed, expired, payment_status winning over expired, payout reversed)
    wave_ok = parse_webhook(
        "wave",
        json.dumps(
            {
                "id": "AE_1",
                "type": "checkout.session.completed",
                "data": {
                    "id": "cos-123",
                    "amount": "1500",
                    "currency": "XOF",
                    "client_reference": "ord-wave-1",
                    "checkout_status": "expired",
                    "payment_status": "succeeded",
                    "transaction_id": "T_WAVE_1",
                },
            }
        ),
    )
    assert wave_ok.provider == "wave"
    assert wave_ok.status == NormalizedStatus.SUCCEEDED
    assert wave_ok.raw_status == "succeeded"
    assert wave_ok.is_final() is True

    wave_rev = parse_wave_webhook(
        {
            "id": "AE_2",
            "type": "payout.reversed",
            "data": {"id": "pt-123", "receive_amount": "1000", "currency": "XOF"},
        }
    )
    assert wave_rev.status == NormalizedStatus.REVERSED
    assert wave_rev.is_reversed() is True

    # 5. Paystack (charge.success, refund.processed, abandoned)
    ps_ok = parse_webhook(
        "paystack",
        {
            "event": "charge.success",
            "data": {
                "id": 999,
                "status": "success",
                "reference": "ps-ref-1",
                "amount": 50000,
                "currency": "NGN",
                "gateway_response": "Approved",
            },
        },
    )
    assert ps_ok.provider == "paystack"
    assert ps_ok.status == NormalizedStatus.SUCCEEDED
    assert ps_ok.amount == "500.00"
    assert ps_ok.is_final() is True

    ps_refund = parse_paystack_webhook(
        {
            "event": "refund.processed",
            "data": {
                "status": "processed",
                "transaction_reference": "ps-ref-1",
                "amount": 50000,
                "currency": "NGN",
            },
        }
    )
    assert ps_refund.status == NormalizedStatus.REVERSED
    assert ps_refund.is_final() is True

    ps_abandoned = parse_paystack_webhook(
        {
            "event": "charge.abandoned",
            "data": {"status": "abandoned", "reference": "ps-ref-2"},
        }
    )
    assert ps_abandoned.status == NormalizedStatus.EXPIRED
    assert ps_abandoned.raw_status == "abandoned"
    assert ps_abandoned.finality == StatusFinality.PROVISIONAL
    assert ps_abandoned.can_still_change() is True
    assert ps_abandoned.should_requery() is True

    # 6. Flutterwave (collection + transfer)
    flw_res = parse_webhook(
        "flw",
        {
            "event": "charge.completed",
            "data": {
                "id": 4242,
                "tx_ref": "flw-tx-1",
                "amount": 1500,
                "currency": "UGX",
                "status": "successful",
                "processor_response": "Approved",
            },
        },
    )
    assert flw_res.provider == "flutterwave"
    assert flw_res.reference_id == "flw-tx-1"
    assert flw_res.status == NormalizedStatus.SUCCEEDED
    assert flw_res.is_final() is True

    # 7. Orange Money (with reference_id fallback)
    om_res = parse_webhook(
        "orange",
        {"status": "SUCCESS", "notif_token": "tok-1", "txnid": "MP26.001"},
        reference_id="PT_ORANGE_1",
    )
    assert om_res.provider == "orange_money"
    assert om_res.reference_id == "PT_ORANGE_1"
    assert om_res.provider_transaction_id == "MP26.001"
    assert om_res.status == NormalizedStatus.SUCCEEDED
    assert om_res.is_final() is True


def test_parse_webhook_validation_errors_and_custom_plugin_delegation() -> None:
    """Invalid payloads raise WebhookVerificationError; custom plugins can hook parse_webhook."""
    with pytest.raises(ValueError, match="non-empty"):
        parse_webhook("", {})
    with pytest.raises(PyMomoSDKError, match="Unsupported webhook provider"):
        parse_webhook("unknown_rail", {})
    with pytest.raises(WebhookVerificationError, match="valid JSON"):
        parse_webhook("paystack", b"{not-json")
    with pytest.raises(WebhookVerificationError, match="UTF-8"):
        parse_webhook("paystack", b"\xff\xfe")
    with pytest.raises(WebhookVerificationError, match="JSON object"):
        parse_webhook("paystack", "[]")
    with pytest.raises(WebhookVerificationError, match="transaction identifier"):
        parse_mtn_webhook({"status": "SUCCESSFUL"})
    with pytest.raises(WebhookVerificationError, match="transaction"):
        parse_airtel_webhook({"status": "ok"})
    with pytest.raises(WebhookVerificationError, match="Unrecognized M-Pesa"):
        parse_mpesa_webhook({"unexpected": True})
    with pytest.raises(WebhookVerificationError, match="data"):
        parse_wave_webhook({"type": "checkout.session.completed"})
    with pytest.raises(WebhookVerificationError, match="status"):
        parse_flutterwave_webhook({"data": {"tx_ref": "r1"}})
    with pytest.raises(WebhookVerificationError, match="status"):
        parse_orange_webhook({"txnid": "123"})

    class _CustomSyncProvider:
        @property
        def name(self) -> str:
            return "custom_rail"

        @property
        def capabilities(self) -> ProviderCapabilities:
            return ProviderCapabilities(provider_id="custom_rail", currencies=("UGX",))

        def collect(self, request: PaymentRequest) -> PaymentResult:
            return _obs(NormalizedStatus.PENDING, provider=self.name)

        def disburse(self, request: DisbursementRequest) -> PaymentResult:
            return _obs(NormalizedStatus.PENDING, provider=self.name)

        def get_status(
            self, reference_id: str, *, kind: str = "collection"
        ) -> PaymentResult:
            return _obs(
                NormalizedStatus.SUCCEEDED,
                provider=self.name,
                reference_id=reference_id,
            )

        def get_balance(
            self, *, kind: str = "collection", currency: str | None = None
        ) -> BalanceResult:
            return BalanceResult(
                provider=self.name, available_balance="0", currency="UGX"
            )

        def parse_webhook(
            self, payload: dict[str, Any], *, reference_id: str | None = None
        ) -> PaymentResult:
            return PaymentResult(
                provider=self.name,
                reference_id=reference_id or str(payload["id"]),
                status=NormalizedStatus.SUCCEEDED,
                source=ObservationSource.WEBHOOK,
                finality=StatusFinality.FINAL,
                raw=payload,
            )

    class _CustomAsyncProvider:
        @property
        def name(self) -> str:
            return "custom_rail"

        @property
        def capabilities(self) -> ProviderCapabilities:
            return ProviderCapabilities(provider_id="custom_rail", currencies=("UGX",))

        async def collect(self, request: PaymentRequest) -> PaymentResult:
            return _obs(NormalizedStatus.PENDING, provider=self.name)

        async def disburse(self, request: DisbursementRequest) -> PaymentResult:
            return _obs(NormalizedStatus.PENDING, provider=self.name)

        async def get_status(
            self, reference_id: str, *, kind: str = "collection"
        ) -> PaymentResult:
            return _obs(
                NormalizedStatus.SUCCEEDED,
                provider=self.name,
                reference_id=reference_id,
            )

        async def get_balance(
            self, *, kind: str = "collection", currency: str | None = None
        ) -> BalanceResult:
            return BalanceResult(
                provider=self.name, available_balance="0", currency="UGX"
            )

        def parse_webhook(self, payload: dict[str, Any]) -> PaymentResult:
            return PaymentResult(
                provider=self.name,
                reference_id=str(payload["id"]),
                status=NormalizedStatus.SUCCEEDED,
                source=ObservationSource.WEBHOOK,
                finality=StatusFinality.FINAL,
                raw=payload,
            )

    sync_router = PaymentRouter([_CustomSyncProvider()])
    parsed_sync = sync_router.parse_webhook("custom_rail", {"id": "c-1"})
    assert parsed_sync.provider == "custom_rail"
    assert parsed_sync.reference_id == "c-1"
    assert parsed_sync.is_final() is True

    async_router = AsyncPaymentRouter([_CustomAsyncProvider()])
    parsed_async = async_router.parse_webhook("custom_rail", b'{"id":"c-2"}')
    assert parsed_async.provider == "custom_rail"
    assert parsed_async.reference_id == "c-2"


@pytest.mark.asyncio
async def test_wait_for_settlement_respects_wait_for_final_sync_and_async() -> None:
    """wait_for_final=True keeps polling across provisional failures and stops on webhook-only flows."""
    provisional = _obs(
        NormalizedStatus.EXPIRED,
        provider="paystack",
        raw_status="abandoned",
        finality=StatusFinality.PROVISIONAL,
        supports_status_polling=True,
    )
    settled = _obs(
        NormalizedStatus.SUCCEEDED,
        provider="paystack",
        raw_status="success",
        finality=StatusFinality.FINAL,
        supports_status_polling=True,
    )

    # Default (wait_for_final=False) stops on first non-pending provisional failure
    calls_default = iter([provisional, settled])
    with pytest.raises(TransactionFailedError):
        wait_for_settlement(
            lambda: next(calls_default),
            interval=0.01,
            sleep_fn=lambda _: None,
            raise_on_failed=True,
        )

    # wait_for_final=True continues past provisional failure until final SUCCEEDED
    calls_final = iter([provisional, settled])
    res_sync = wait_for_settlement(
        lambda: next(calls_final),
        interval=0.01,
        sleep_fn=lambda _: None,
        raise_on_failed=True,
        wait_for_final=True,
    )
    assert res_sync.status == NormalizedStatus.SUCCEEDED
    assert res_sync.is_final() is True

    # Async parity
    async_calls = iter([provisional, settled])

    async def _poll_async() -> PaymentResult:
        return next(async_calls)

    async def _noop_sleep(_: float) -> None:
        return None

    res_async = await async_wait_for_settlement(
        _poll_async,
        interval=0.01,
        sleep_fn=_noop_sleep,
        raise_on_failed=True,
        wait_for_final=True,
    )
    assert res_async.status == NormalizedStatus.SUCCEEDED

    # Webhook-only flow (supports_status_polling=False) returns immediately with wait_for_final=True
    b2c_pending = _obs(
        NormalizedStatus.PENDING,
        provider="mpesa",
        source=ObservationSource.INITIATION,
        finality=StatusFinality.NON_FINAL,
        supports_status_polling=False,
    )
    poll_count = 0

    def _poll_b2c() -> PaymentResult:
        nonlocal poll_count
        poll_count += 1
        return b2c_pending

    b2c_res = wait_for_settlement(
        _poll_b2c,
        interval=0.01,
        sleep_fn=lambda _: None,
        wait_for_final=True,
    )
    assert b2c_res is b2c_pending
    assert poll_count == 1
