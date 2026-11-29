from __future__ import annotations

from typing import TYPE_CHECKING, Any

from py_momo_sdk._async.airtel.client import AsyncAirtelClient
from py_momo_sdk.airtel.client import AirtelClient
from py_momo_sdk.airtel.models import (
    _AIRTEL_DEFINITIVE_FAILED_STATUSES,
    _AIRTEL_EXPIRED_STATUSES,
    _AIRTEL_PENDING_STATUSES,
    _AIRTEL_REVERSED_STATUSES,
    _AIRTEL_SUCCESS_STATUSES,
    AirtelTransactionResponse,
)
from py_momo_sdk.exceptions import WebhookVerificationError
from py_momo_sdk.providers.models import (
    BalanceResult,
    DisbursementRequest,
    NormalizedStatus,
    ObservationSource,
    PaymentRequest,
    PaymentResult,
    ProviderCapabilities,
    StatusFinality,
    validate_operation_kind,
)

if TYPE_CHECKING:
    from typing_extensions import Self

_AIRTEL_CAPABILITIES = ProviderCapabilities(
    provider_id="airtel_money",
    supports_collection=True,
    supports_disbursement=True,
    supports_balance=True,
    supports_webhook_hmac=True,
    currencies=(
        "UGX",
        "KES",
        "TZS",
        "RWF",
        "ZMW",
        "MWK",
        "NGN",
        "XAF",
        "XOF",
        "GHS",
        "CDF",
        "USD",
        "MGA",
        "SCR",
    ),
)


def _check_airtel_currency(request_currency: str, configured_currency: str) -> str:
    expected = configured_currency.upper()
    actual = request_currency.upper()
    if actual != expected:
        raise ValueError(
            f"Request currency {actual!r} does not match configured Airtel currency {expected!r}"
        )
    return expected


def _map_airtel_status_and_finality(
    raw_status: str | None,
    *,
    envelope_success: bool | None = None,
    envelope_result_code: str | None = None,
    source: ObservationSource = ObservationSource.POLL,
) -> tuple[NormalizedStatus, StatusFinality]:
    norm = raw_status.strip().upper() if isinstance(raw_status, str) else ""
    if envelope_success is False:
        if norm in _AIRTEL_DEFINITIVE_FAILED_STATUSES:
            return NormalizedStatus.FAILED, StatusFinality.FINAL
        return NormalizedStatus.FAILED, StatusFinality.PROVISIONAL
    if not norm:
        if envelope_result_code not in ("00", "02", "DP0000000000", None):
            return NormalizedStatus.FAILED, StatusFinality.PROVISIONAL
        return NormalizedStatus.PENDING, StatusFinality.NON_FINAL
    if norm in _AIRTEL_SUCCESS_STATUSES:
        return NormalizedStatus.SUCCEEDED, StatusFinality.FINAL
    if norm in _AIRTEL_PENDING_STATUSES:
        return NormalizedStatus.PENDING, StatusFinality.NON_FINAL
    if norm in _AIRTEL_REVERSED_STATUSES:
        return NormalizedStatus.REVERSED, StatusFinality.FINAL
    if norm in _AIRTEL_EXPIRED_STATUSES:
        return (
            NormalizedStatus.EXPIRED,
            (
                StatusFinality.FINAL
                if source == ObservationSource.WEBHOOK
                else StatusFinality.PROVISIONAL
            ),
        )
    if norm in _AIRTEL_DEFINITIVE_FAILED_STATUSES:
        return NormalizedStatus.FAILED, StatusFinality.FINAL
    # Unknown/unrecognized carrier status code: mark provisional so callers know to re-query
    return NormalizedStatus.FAILED, StatusFinality.PROVISIONAL


def _map_airtel_result(
    reference_id: str,
    result: AirtelTransactionResponse,
    *,
    source: ObservationSource = ObservationSource.POLL,
) -> PaymentResult:
    tx = result.data.transaction
    raw_status = tx.status or result.status.result_code or result.status.code
    status, finality = _map_airtel_status_and_finality(
        tx.status,
        envelope_success=result.status.success,
        envelope_result_code=result.status.result_code,
        source=source,
    )
    return PaymentResult(
        provider="airtel_money",
        reference_id=reference_id,
        status=status,
        amount=tx.amount,
        currency=tx.currency,
        provider_transaction_id=tx.airtel_money_id or tx.id,
        external_id=tx.reference,
        reason=tx.message or result.status.message,
        raw_status=raw_status,
        source=source,
        finality=finality,
        supports_status_polling=True,
        raw=result.model_dump(mode="json"),
    )


def parse_airtel_webhook(
    payload: dict[str, Any], *, reference_id: str | None = None
) -> PaymentResult:
    """Parse an Airtel Money callback payload into a normalized ``PaymentResult``."""
    if not isinstance(payload, dict):
        raise WebhookVerificationError("Airtel webhook payload must be a JSON object")
    tx_obj = payload.get("transaction")
    if not isinstance(tx_obj, dict):
        data_obj = payload.get("data")
        tx_obj = data_obj.get("transaction") if isinstance(data_obj, dict) else None
    if not isinstance(tx_obj, dict):
        raise WebhookVerificationError(
            "Airtel webhook payload missing 'transaction' object"
        )

    raw_status_val = tx_obj.get("status_code")
    if raw_status_val is None or not str(raw_status_val).strip():
        raw_status_val = tx_obj.get("status")
    raw_status = (
        str(raw_status_val).strip()
        if raw_status_val is not None and str(raw_status_val).strip()
        else None
    )
    if raw_status is None:
        raise WebhookVerificationError(
            "Airtel webhook transaction object missing 'status_code' or 'status'"
        )

    tx_id = str(tx_obj.get("id") or "").strip()
    airtel_id = str(tx_obj.get("airtel_money_id") or "").strip() or None
    ext_ref = str(tx_obj.get("reference") or "").strip() or None
    resolved_ref = (
        (reference_id.strip() if isinstance(reference_id, str) else "")
        or tx_id
        or airtel_id
        or ext_ref
        or ""
    )
    if not resolved_ref:
        raise WebhookVerificationError(
            "Airtel webhook payload is missing a transaction identifier"
        )

    status, finality = _map_airtel_status_and_finality(
        raw_status, source=ObservationSource.WEBHOOK
    )
    amount_val = tx_obj.get("amount")
    amount = str(amount_val).strip() if amount_val is not None else None
    currency_val = tx_obj.get("currency")
    currency = (
        str(currency_val).strip().upper()
        if isinstance(currency_val, str) and currency_val.strip()
        else None
    )
    message_val = tx_obj.get("message")
    reason = (
        str(message_val).strip()
        if isinstance(message_val, str) and message_val.strip()
        else None
    )
    return PaymentResult(
        provider="airtel_money",
        reference_id=resolved_ref,
        status=status,
        amount=amount or None,
        currency=currency,
        provider_transaction_id=airtel_id or (tx_id or None),
        external_id=ext_ref,
        reason=reason,
        raw_status=raw_status,
        source=ObservationSource.WEBHOOK,
        finality=finality,
        supports_status_polling=True,
        raw=payload,
    )


class AirtelMoneyProvider:
    """Synchronous unified provider adapter for Airtel Money."""

    def __init__(self, client: AirtelClient) -> None:
        self._client = client

    @property
    def name(self) -> str:
        return "airtel_money"

    @property
    def capabilities(self) -> ProviderCapabilities:
        return _AIRTEL_CAPABILITIES

    def collect(self, request: PaymentRequest) -> PaymentResult:
        currency = _check_airtel_currency(
            request.currency, self._client._config.currency
        )
        ref = self._client.collection.request_to_pay(
            amount=request.amount,
            payer_msisdn=request.payer_msisdn,
            reference_id=request.reference_id,
            external_id=request.external_id or None,
        )
        return PaymentResult(
            provider=self.name,
            reference_id=ref,
            status=NormalizedStatus.PENDING,
            amount=request.amount,
            currency=currency,
            external_id=request.external_id or None,
            raw_status="TIP",
            source=ObservationSource.INITIATION,
            finality=StatusFinality.NON_FINAL,
            supports_status_polling=True,
        )

    def disburse(self, request: DisbursementRequest) -> PaymentResult:
        currency = _check_airtel_currency(
            request.currency, self._client._config.currency
        )
        ref = self._client.disbursement.transfer(
            amount=request.amount,
            payee_msisdn=request.payee_msisdn,
            reference_id=request.reference_id,
            external_id=request.external_id or None,
        )
        return PaymentResult(
            provider=self.name,
            reference_id=ref,
            status=NormalizedStatus.PENDING,
            amount=request.amount,
            currency=currency,
            external_id=request.external_id or None,
            raw_status="TIP",
            source=ObservationSource.INITIATION,
            finality=StatusFinality.NON_FINAL,
            supports_status_polling=True,
        )

    def get_status(
        self, reference_id: str, *, kind: str = "collection"
    ) -> PaymentResult:
        validate_operation_kind(kind)
        if kind == "disbursement":
            result = self._client.disbursement.get_transfer_status(reference_id)
        else:
            result = self._client.collection.get_payment_status(reference_id)
        return _map_airtel_result(reference_id, result)

    def get_balance(
        self, *, kind: str = "collection", currency: str | None = None
    ) -> BalanceResult:
        validate_operation_kind(kind)
        if currency is not None:
            _check_airtel_currency(currency, self._client._config.currency)
        balance = self._client.disbursement.get_balance()
        wallet = balance.data.wallet
        return BalanceResult(
            provider=self.name,
            available_balance=wallet.balance,
            currency=wallet.currency,
            raw=balance.model_dump(mode="json"),
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class AsyncAirtelMoneyProvider:
    """Asynchronous unified provider adapter for Airtel Money."""

    def __init__(self, client: AsyncAirtelClient) -> None:
        self._client = client

    @property
    def name(self) -> str:
        return "airtel_money"

    @property
    def capabilities(self) -> ProviderCapabilities:
        return _AIRTEL_CAPABILITIES

    async def collect(self, request: PaymentRequest) -> PaymentResult:
        currency = _check_airtel_currency(
            request.currency, self._client._config.currency
        )
        ref = await self._client.collection.request_to_pay(
            amount=request.amount,
            payer_msisdn=request.payer_msisdn,
            reference_id=request.reference_id,
            external_id=request.external_id or None,
        )
        return PaymentResult(
            provider=self.name,
            reference_id=ref,
            status=NormalizedStatus.PENDING,
            amount=request.amount,
            currency=currency,
            external_id=request.external_id or None,
            raw_status="TIP",
            source=ObservationSource.INITIATION,
            finality=StatusFinality.NON_FINAL,
            supports_status_polling=True,
        )

    async def disburse(self, request: DisbursementRequest) -> PaymentResult:
        currency = _check_airtel_currency(
            request.currency, self._client._config.currency
        )
        ref = await self._client.disbursement.transfer(
            amount=request.amount,
            payee_msisdn=request.payee_msisdn,
            reference_id=request.reference_id,
            external_id=request.external_id or None,
        )
        return PaymentResult(
            provider=self.name,
            reference_id=ref,
            status=NormalizedStatus.PENDING,
            amount=request.amount,
            currency=currency,
            external_id=request.external_id or None,
            raw_status="TIP",
            source=ObservationSource.INITIATION,
            finality=StatusFinality.NON_FINAL,
            supports_status_polling=True,
        )

    async def get_status(
        self, reference_id: str, *, kind: str = "collection"
    ) -> PaymentResult:
        validate_operation_kind(kind)
        if kind == "disbursement":
            result = await self._client.disbursement.get_transfer_status(reference_id)
        else:
            result = await self._client.collection.get_payment_status(reference_id)
        return _map_airtel_result(reference_id, result)

    async def get_balance(
        self, *, kind: str = "collection", currency: str | None = None
    ) -> BalanceResult:
        validate_operation_kind(kind)
        if currency is not None:
            _check_airtel_currency(currency, self._client._config.currency)
        balance = await self._client.disbursement.get_balance()
        wallet = balance.data.wallet
        return BalanceResult(
            provider=self.name,
            available_balance=wallet.balance,
            currency=wallet.currency,
            raw=balance.model_dump(mode="json"),
        )

    async def aclose(self) -> None:
        await self._client.close()

    async def close(self) -> None:
        await self.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()
