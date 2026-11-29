from __future__ import annotations

from typing import TYPE_CHECKING, Any

from py_momo_sdk._async.client import AsyncPyMomoSDK
from py_momo_sdk.client import PyMomoSDK
from py_momo_sdk.exceptions import WebhookVerificationError
from py_momo_sdk.models import TransactionResult, TransactionStatus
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
from py_momo_sdk.utils import generate_reference_id
from py_momo_sdk.webhooks import WebhookHandler

if TYPE_CHECKING:
    from typing_extensions import Self

_MTN_STATUS_MAP = {
    TransactionStatus.pending: NormalizedStatus.PENDING,
    TransactionStatus.successful: NormalizedStatus.SUCCEEDED,
    TransactionStatus.failed: NormalizedStatus.FAILED,
}

_MTN_PROVISIONAL_FAILURE_REASONS = frozenset(
    {
        "INTERNAL_PROCESSING_ERROR",
        "RESOURCE_TEMPORARILY_UNAVAILABLE",
        "SERVICE_UNAVAILABLE",
        "TIMEOUT",
    }
)

_MTN_CAPABILITIES = ProviderCapabilities(
    provider_id="mtn_momo",
    supports_collection=True,
    supports_disbursement=True,
    supports_balance=True,
    supports_webhook_hmac=False,
    currencies=(
        "UGX",
        "GHS",
        "ZMW",
        "XAF",
        "XOF",
        "EUR",
        "ZAR",
        "SZL",
        "LRD",
        "USD",
        "GNF",
        "RWF",
        "NGN",
    ),
)


def _mtn_finality(
    status: NormalizedStatus,
    reason: str | None,
    source: ObservationSource,
) -> StatusFinality:
    if status in (NormalizedStatus.INITIATED, NormalizedStatus.PENDING):
        return StatusFinality.NON_FINAL
    if (
        status == NormalizedStatus.FAILED
        and source != ObservationSource.WEBHOOK
        and reason is not None
        and reason.strip().upper() in _MTN_PROVISIONAL_FAILURE_REASONS
    ):
        return StatusFinality.PROVISIONAL
    return StatusFinality.FINAL


def _map_mtn_result(
    reference_id: str,
    result: TransactionResult,
    *,
    source: ObservationSource = ObservationSource.POLL,
    raw_override: dict[str, Any] | None = None,
) -> PaymentResult:
    status = _MTN_STATUS_MAP[result.status]
    return PaymentResult(
        provider="mtn_momo",
        reference_id=reference_id,
        status=status,
        amount=result.amount,
        currency=result.currency,
        provider_transaction_id=result.financial_transaction_id,
        external_id=result.external_id,
        reason=result.reason,
        raw_status=result.status.value,
        source=source,
        finality=_mtn_finality(status, result.reason, source),
        supports_status_polling=True,
        raw=(
            raw_override if raw_override is not None else result.model_dump(mode="json")
        ),
    )


def parse_mtn_webhook(
    payload: dict[str, Any], *, reference_id: str | None = None
) -> PaymentResult:
    """Parse an MTN MoMo webhook callback payload into a normalized ``PaymentResult``."""
    tx = WebhookHandler.parse_transaction_notification(payload)
    raw_ref = (
        reference_id
        or payload.get("referenceId")
        or payload.get("reference_id")
        or tx.external_id
        or tx.financial_transaction_id
    )
    resolved_ref = str(raw_ref).strip() if raw_ref is not None else ""
    if not resolved_ref:
        raise WebhookVerificationError(
            "MTN webhook payload is missing a transaction identifier"
        )
    return _map_mtn_result(
        resolved_ref,
        tx,
        source=ObservationSource.WEBHOOK,
        raw_override=payload,
    )


class MtnMomoProvider:
    """Synchronous unified provider adapter for MTN MoMo."""

    def __init__(self, client: PyMomoSDK) -> None:
        self._client = client

    @property
    def name(self) -> str:
        return "mtn_momo"

    @property
    def capabilities(self) -> ProviderCapabilities:
        return _MTN_CAPABILITIES

    def collect(self, request: PaymentRequest) -> PaymentResult:
        planned_ref = request.reference_id or generate_reference_id()
        ext_id = request.external_id or planned_ref
        ref = self._client.collection.request_to_pay(
            amount=request.amount,
            currency=request.currency,
            payer_msisdn=request.payer_msisdn,
            external_id=ext_id,
            payer_message=request.payer_message,
            payee_note=request.payee_note,
            reference_id=planned_ref,
            callback_url=request.callback_url,
        )
        return PaymentResult(
            provider=self.name,
            reference_id=ref,
            status=NormalizedStatus.PENDING,
            amount=request.amount,
            currency=request.currency,
            external_id=ext_id,
            raw_status="PENDING",
            source=ObservationSource.INITIATION,
            finality=StatusFinality.NON_FINAL,
            supports_status_polling=True,
        )

    def disburse(self, request: DisbursementRequest) -> PaymentResult:
        planned_ref = request.reference_id or generate_reference_id()
        ext_id = request.external_id or planned_ref
        ref = self._client.disbursement.transfer(
            amount=request.amount,
            currency=request.currency,
            payee_msisdn=request.payee_msisdn,
            external_id=ext_id,
            payer_message=request.payer_message,
            payee_note=request.payee_note,
            reference_id=planned_ref,
            callback_url=request.callback_url,
        )
        return PaymentResult(
            provider=self.name,
            reference_id=ref,
            status=NormalizedStatus.PENDING,
            amount=request.amount,
            currency=request.currency,
            external_id=ext_id,
            raw_status="PENDING",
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
        return _map_mtn_result(reference_id, result)

    def get_balance(
        self, *, kind: str = "collection", currency: str | None = None
    ) -> BalanceResult:
        validate_operation_kind(kind)
        product = (
            self._client.disbursement
            if kind == "disbursement"
            else self._client.collection
        )
        balance = (
            product.get_balance_for_currency(currency)
            if currency is not None
            else product.get_balance()
        )
        return BalanceResult(
            provider=self.name,
            available_balance=balance.available_balance,
            currency=balance.currency,
            raw=balance.model_dump(mode="json"),
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class AsyncMtnMomoProvider:
    """Asynchronous unified provider adapter for MTN MoMo."""

    def __init__(self, client: AsyncPyMomoSDK) -> None:
        self._client = client

    @property
    def name(self) -> str:
        return "mtn_momo"

    @property
    def capabilities(self) -> ProviderCapabilities:
        return _MTN_CAPABILITIES

    async def collect(self, request: PaymentRequest) -> PaymentResult:
        planned_ref = request.reference_id or generate_reference_id()
        ext_id = request.external_id or planned_ref
        ref = await self._client.collection.request_to_pay(
            amount=request.amount,
            currency=request.currency,
            payer_msisdn=request.payer_msisdn,
            external_id=ext_id,
            payer_message=request.payer_message,
            payee_note=request.payee_note,
            reference_id=planned_ref,
            callback_url=request.callback_url,
        )
        return PaymentResult(
            provider=self.name,
            reference_id=ref,
            status=NormalizedStatus.PENDING,
            amount=request.amount,
            currency=request.currency,
            external_id=ext_id,
            raw_status="PENDING",
            source=ObservationSource.INITIATION,
            finality=StatusFinality.NON_FINAL,
            supports_status_polling=True,
        )

    async def disburse(self, request: DisbursementRequest) -> PaymentResult:
        planned_ref = request.reference_id or generate_reference_id()
        ext_id = request.external_id or planned_ref
        ref = await self._client.disbursement.transfer(
            amount=request.amount,
            currency=request.currency,
            payee_msisdn=request.payee_msisdn,
            external_id=ext_id,
            payer_message=request.payer_message,
            payee_note=request.payee_note,
            reference_id=planned_ref,
            callback_url=request.callback_url,
        )
        return PaymentResult(
            provider=self.name,
            reference_id=ref,
            status=NormalizedStatus.PENDING,
            amount=request.amount,
            currency=request.currency,
            external_id=ext_id,
            raw_status="PENDING",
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
        return _map_mtn_result(reference_id, result)

    async def get_balance(
        self, *, kind: str = "collection", currency: str | None = None
    ) -> BalanceResult:
        validate_operation_kind(kind)
        product = (
            self._client.disbursement
            if kind == "disbursement"
            else self._client.collection
        )
        balance = (
            await product.get_balance_for_currency(currency)
            if currency is not None
            else await product.get_balance()
        )
        return BalanceResult(
            provider=self.name,
            available_balance=balance.available_balance,
            currency=balance.currency,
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
