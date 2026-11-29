from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from py_momo_sdk.utils import (
    validate_amount,
    validate_callback_url,
    validate_currency,
    validate_header_value,
)


def validate_email_address(email: str) -> str:
    """Validate that an email address is non-empty, header-safe, and well-formed."""
    if not isinstance(email, str) or not email.strip():
        raise ValueError("email must be a non-empty string")
    cleaned = email.strip()
    validate_header_value(cleaned, field_name="email")
    if (
        any(ch.isspace() for ch in cleaned)
        or cleaned.count("@") != 1
        or cleaned.startswith("@")
        or cleaned.endswith("@")
    ):
        raise ValueError("email must be a valid email address")
    domain = cleaned.split("@", 1)[1]
    if "." not in domain or domain.startswith(".") or domain.endswith("."):
        raise ValueError("email must be a valid email address")
    return cleaned


def validate_operation_kind(kind: str) -> str:
    """Validate that a status or balance operation kind is supported."""
    if kind not in ("collection", "disbursement"):
        raise ValueError("kind must be 'collection' or 'disbursement'")
    return kind


class NormalizedStatus(str, Enum):
    """Canonical transaction status across all payment providers."""

    INITIATED = "INITIATED"
    PENDING = "PENDING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    EXPIRED = "EXPIRED"
    REVERSED = "REVERSED"


class ObservationSource(str, Enum):
    """Origin of a normalized payment status snapshot."""

    INITIATION = "initiation"
    POLL = "poll"
    WEBHOOK = "webhook"


class StatusFinality(str, Enum):
    """Whether a payment status snapshot is final or can still change."""

    NON_FINAL = "non_final"
    PROVISIONAL = "provisional"
    FINAL = "final"


class TransitionKind(str, Enum):
    """Classification of a transition between two payment status snapshots."""

    UNCHANGED = "unchanged"
    PROGRESSED = "progressed"
    LATE_SETTLEMENT = "late_settlement"
    POST_SETTLEMENT_REVERSAL = "post_settlement_reversal"
    STALE_REGRESSION = "stale_regression"
    CONFLICT = "conflict"


_FINALITY_RANK: dict[StatusFinality, int] = {
    StatusFinality.NON_FINAL: 0,
    StatusFinality.PROVISIONAL: 1,
    StatusFinality.FINAL: 2,
}


def _default_finality_for_status(status: NormalizedStatus) -> StatusFinality:
    if status in (NormalizedStatus.INITIATED, NormalizedStatus.PENDING):
        return StatusFinality.NON_FINAL
    return StatusFinality.FINAL


class ProviderCapabilities(BaseModel):
    """Declarative capability metadata for a payment provider adapter."""

    model_config = ConfigDict(extra="ignore")

    provider_id: str
    supports_collection: bool = True
    supports_disbursement: bool = True
    supports_balance: bool = True
    supports_webhook_hmac: bool = False
    currencies: tuple[str, ...] = ()

    @field_validator("currencies")
    @classmethod
    def _normalize_currencies(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        normalized: list[str] = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("Currency codes in capabilities must be non-empty")
            normalized.append(item.strip().upper())
        return tuple(normalized)


class PaymentRequest(BaseModel):
    """Normalized collection payment request."""

    model_config = ConfigDict(extra="ignore")

    amount: str
    currency: str
    payer_msisdn: str
    payer_email: str | None = None
    external_id: str = ""
    payer_message: str = ""
    payee_note: str = ""
    reference_id: str | None = None
    callback_url: str | None = None

    @field_validator("amount")
    @classmethod
    def _check_amount(cls, value: str) -> str:
        return validate_amount(value)

    @field_validator("currency")
    @classmethod
    def _check_currency(cls, value: str) -> str:
        return validate_currency(value)

    @field_validator("payer_msisdn")
    @classmethod
    def _check_payer_msisdn(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("payer_msisdn must not be blank")
        return validate_header_value(value.strip(), field_name="payer_msisdn")

    @field_validator("payer_email")
    @classmethod
    def _check_payer_email(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_email_address(value)

    @field_validator("callback_url")
    @classmethod
    def _check_callback_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_callback_url(value)

    @model_validator(mode="after")
    def _check_amount_currency_precision(self) -> PaymentRequest:
        validate_amount(self.amount, currency=self.currency)
        return self


class DisbursementRequest(BaseModel):
    """Normalized disbursement payout request."""

    model_config = ConfigDict(extra="ignore")

    amount: str
    currency: str
    payee_msisdn: str
    payee_bank_code: str | None = None
    external_id: str = ""
    payer_message: str = ""
    payee_note: str = ""
    reference_id: str | None = None
    callback_url: str | None = None

    @field_validator("amount")
    @classmethod
    def _check_amount(cls, value: str) -> str:
        return validate_amount(value)

    @field_validator("currency")
    @classmethod
    def _check_currency(cls, value: str) -> str:
        return validate_currency(value)

    @field_validator("payee_msisdn")
    @classmethod
    def _check_payee_msisdn(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("payee_msisdn must not be blank")
        return validate_header_value(value.strip(), field_name="payee_msisdn")

    @field_validator("payee_bank_code")
    @classmethod
    def _check_payee_bank_code(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.strip():
            raise ValueError("payee_bank_code must not be blank")
        return validate_header_value(value.strip(), field_name="payee_bank_code")

    @field_validator("callback_url")
    @classmethod
    def _check_callback_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_callback_url(value)

    @model_validator(mode="after")
    def _check_amount_currency_precision(self) -> DisbursementRequest:
        validate_amount(self.amount, currency=self.currency)
        return self


class PaymentResult(BaseModel):
    """Normalized response for collections, disbursements, status queries, and webhooks."""

    model_config = ConfigDict(extra="ignore")

    provider: str
    reference_id: str
    status: NormalizedStatus
    amount: str | None = None
    currency: str | None = None
    provider_transaction_id: str | None = None
    external_id: str | None = None
    checkout_url: str | None = None
    reason: str | None = None
    raw_status: str | None = None
    source: ObservationSource = ObservationSource.POLL
    finality: StatusFinality = StatusFinality.NON_FINAL
    supports_status_polling: bool = True
    observed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    raw: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _default_finality_from_status(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.get("finality") is None:
            status_val = data.get("status")
            try:
                norm_status = (
                    status_val
                    if isinstance(status_val, NormalizedStatus)
                    else NormalizedStatus(status_val)
                )
            except ValueError:
                return data
            updated = dict(data)
            updated["finality"] = _default_finality_for_status(norm_status)
            return updated
        return data

    @field_validator("observed_at")
    @classmethod
    def _ensure_utc_observed_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    def is_successful(self) -> bool:
        """Return True if the transaction settled successfully."""
        return self.status == NormalizedStatus.SUCCEEDED

    def is_pending(self) -> bool:
        """Return True if the transaction is still awaiting settlement."""
        return self.status in (NormalizedStatus.INITIATED, NormalizedStatus.PENDING)

    def is_failed(self) -> bool:
        """Return True if the transaction failed or expired."""
        return self.status in (NormalizedStatus.FAILED, NormalizedStatus.EXPIRED)

    def is_reversed(self) -> bool:
        """Return True if the transaction was reversed or refunded."""
        return self.status == NormalizedStatus.REVERSED

    def is_final(self) -> bool:
        """Return True if the rail considers this snapshot final/terminal."""
        return self.finality == StatusFinality.FINAL

    def can_still_change(self) -> bool:
        """Return True if this payment snapshot can still transition to another status."""
        return self.finality != StatusFinality.FINAL

    def should_requery(self) -> bool:
        """Return True when the app should re-query ``get_status`` for an update.

        Returns ``False`` when the snapshot is already final or when the rail
        flow only confirms final settlement via webhooks (for example M-Pesa B2C).
        """
        return self.can_still_change() and self.supports_status_polling


class BalanceResult(BaseModel):
    """Normalized wallet or merchant account balance."""

    model_config = ConfigDict(extra="ignore")

    provider: str
    available_balance: str
    currency: str
    raw: dict[str, Any] = Field(default_factory=dict)


class StatusTransition(BaseModel):
    """Stateless reconciliation result comparing a prior and incoming snapshot."""

    model_config = ConfigDict(extra="ignore")

    provider: str
    reference_id: str
    previous_status: NormalizedStatus
    incoming_status: NormalizedStatus
    effective_status: NormalizedStatus
    effective_finality: StatusFinality
    transition: TransitionKind
    requires_reconciliation: bool = False
    is_stale: bool = False
    should_requery: bool = False
    reason: str | None = None
    previous: PaymentResult
    incoming: PaymentResult


class MultiRailReconciliation(BaseModel):
    """Stateless cross-rail reconciliation summary across failover attempts."""

    model_config = ConfigDict(extra="ignore")

    primary: PaymentResult
    attempts: tuple[PaymentResult, ...]
    settled_attempts: tuple[PaymentResult, ...] = ()
    unresolved_attempts: tuple[PaymentResult, ...] = ()
    should_requery_attempts: tuple[PaymentResult, ...] = ()
    effective_status: NormalizedStatus
    has_double_settlement: bool = False
    has_late_prior_settlement: bool = False
    requires_reconciliation: bool = False
    reason: str | None = None


def _max_finality(left: StatusFinality, right: StatusFinality) -> StatusFinality:
    return left if _FINALITY_RANK[left] >= _FINALITY_RANK[right] else right


def reconcile_status(
    previous: PaymentResult,
    incoming: PaymentResult,
) -> StatusTransition:
    """Reconcile an incoming ``PaymentResult`` against a prior snapshot on the same rail.

    This helper is pure and stateless. It classifies normal forward progression,
    ``FAILED``/``EXPIRED`` -> ``SUCCEEDED`` late settlements, post-settlement
    reversals, stale out-of-order regressions, and conflicting final states.

    Raises:
        ValueError: If ``previous`` and ``incoming`` belong to different providers.
            Use :func:`reconcile_multi_rail` for cross-rail failover reconciliation.
    """
    if previous.provider != incoming.provider:
        raise ValueError(
            "reconcile_status expects observations from the same provider "
            f"(got {previous.provider!r} and {incoming.provider!r}); "
            "use reconcile_multi_rail for cross-rail reconciliation"
        )

    prev_s = previous.status
    inc_s = incoming.status
    ref = incoming.reference_id or previous.reference_id
    older_timestamp = incoming.observed_at < previous.observed_at
    webhook_overridden_by_non_webhook = (
        previous.source == ObservationSource.WEBHOOK
        and incoming.source != ObservationSource.WEBHOOK
    )
    can_poll = previous.supports_status_polling and incoming.supports_status_polling

    def _build(
        *,
        effective_status: NormalizedStatus,
        effective_finality: StatusFinality,
        transition: TransitionKind,
        requires_reconciliation: bool = False,
        is_stale: bool = False,
        should_requery: bool | None = None,
        reason: str | None = None,
    ) -> StatusTransition:
        resolved_requery = (
            should_requery
            if should_requery is not None
            else (effective_finality != StatusFinality.FINAL and can_poll)
        )
        return StatusTransition(
            provider=incoming.provider,
            reference_id=ref,
            previous_status=prev_s,
            incoming_status=inc_s,
            effective_status=effective_status,
            effective_finality=effective_finality,
            transition=transition,
            requires_reconciliation=requires_reconciliation,
            is_stale=is_stale,
            should_requery=resolved_requery,
            reason=reason,
            previous=previous,
            incoming=incoming,
        )

    # 1. Identical normalized status
    if prev_s == inc_s:
        prev_rank = _FINALITY_RANK[previous.finality]
        inc_rank = _FINALITY_RANK[incoming.finality]
        strongest = _max_finality(previous.finality, incoming.finality)
        if inc_rank < prev_rank:
            return _build(
                effective_status=prev_s,
                effective_finality=strongest,
                transition=TransitionKind.STALE_REGRESSION,
                is_stale=True,
                reason=(
                    f"Ignoring weaker {incoming.finality.value} snapshot for "
                    f"{prev_s.value} after {previous.finality.value} observation"
                ),
            )
        is_older = older_timestamp and inc_rank == prev_rank
        return _build(
            effective_status=inc_s,
            effective_finality=strongest,
            transition=TransitionKind.UNCHANGED,
            is_stale=is_older,
        )

    # 2. Forward progress from INITIATED / PENDING
    if prev_s in (NormalizedStatus.INITIATED, NormalizedStatus.PENDING):
        if prev_s == NormalizedStatus.PENDING and inc_s == NormalizedStatus.INITIATED:
            return _build(
                effective_status=prev_s,
                effective_finality=previous.finality,
                transition=TransitionKind.STALE_REGRESSION,
                is_stale=True,
                should_requery=previous.should_requery(),
                reason="Ignoring stale INITIATED snapshot after PENDING observation",
            )
        return _build(
            effective_status=inc_s,
            effective_finality=incoming.finality,
            transition=TransitionKind.PROGRESSED,
            should_requery=incoming.should_requery(),
        )

    # 3. Late settlement: previously FAILED or EXPIRED, now SUCCEEDED
    if (
        prev_s in (NormalizedStatus.FAILED, NormalizedStatus.EXPIRED)
        and inc_s == NormalizedStatus.SUCCEEDED
    ):
        return _build(
            effective_status=NormalizedStatus.SUCCEEDED,
            effective_finality=incoming.finality,
            transition=TransitionKind.LATE_SETTLEMENT,
            requires_reconciliation=True,
            should_requery=incoming.should_requery(),
            reason=(
                f"Payment settled on {incoming.provider} after previously reporting "
                f"{prev_s.value} ({previous.finality.value})"
            ),
        )

    # 4. Post-settlement reversal (including FAILED/EXPIRED -> REVERSED which proves funds moved)
    if inc_s == NormalizedStatus.REVERSED:
        return _build(
            effective_status=NormalizedStatus.REVERSED,
            effective_finality=incoming.finality,
            transition=TransitionKind.POST_SETTLEMENT_REVERSAL,
            requires_reconciliation=True,
            should_requery=incoming.should_requery(),
            reason=(
                f"Payment on {incoming.provider} transitioned from "
                f"{prev_s.value} to REVERSED"
            ),
        )

    # 5. Updates arriving after SUCCEEDED
    if prev_s == NormalizedStatus.SUCCEEDED:
        if (
            inc_s in (NormalizedStatus.INITIATED, NormalizedStatus.PENDING)
            or older_timestamp
            or not incoming.is_final()
            or webhook_overridden_by_non_webhook
        ):
            return _build(
                effective_status=NormalizedStatus.SUCCEEDED,
                effective_finality=previous.finality,
                transition=TransitionKind.STALE_REGRESSION,
                is_stale=True,
                should_requery=False,
                reason=(
                    f"Ignoring stale {inc_s.value} ({incoming.source.value}) snapshot "
                    f"after SUCCEEDED observation"
                ),
            )
        return _build(
            effective_status=NormalizedStatus.SUCCEEDED,
            effective_finality=previous.finality,
            transition=TransitionKind.CONFLICT,
            requires_reconciliation=True,
            should_requery=incoming.supports_status_polling,
            reason=(
                f"Conflicting final {inc_s.value} observation received after "
                f"SUCCEEDED on {incoming.provider}"
            ),
        )

    # 6. Updates arriving after REVERSED
    if prev_s == NormalizedStatus.REVERSED:
        if (
            inc_s in (NormalizedStatus.INITIATED, NormalizedStatus.PENDING)
            or older_timestamp
            or not incoming.is_final()
            or webhook_overridden_by_non_webhook
        ):
            return _build(
                effective_status=NormalizedStatus.REVERSED,
                effective_finality=previous.finality,
                transition=TransitionKind.STALE_REGRESSION,
                is_stale=True,
                should_requery=False,
                reason=(
                    f"Ignoring stale {inc_s.value} ({incoming.source.value}) snapshot "
                    f"after REVERSED observation"
                ),
            )
        return _build(
            effective_status=NormalizedStatus.REVERSED,
            effective_finality=previous.finality,
            transition=TransitionKind.CONFLICT,
            requires_reconciliation=True,
            should_requery=incoming.supports_status_polling,
            reason=(
                f"Conflicting final {inc_s.value} observation received after "
                f"REVERSED on {incoming.provider}"
            ),
        )

    # 7. Remaining cases: previous is FAILED or EXPIRED
    if inc_s in (NormalizedStatus.INITIATED, NormalizedStatus.PENDING):
        if (
            previous.is_final()
            or incoming.source == ObservationSource.INITIATION
            or older_timestamp
        ):
            return _build(
                effective_status=prev_s,
                effective_finality=previous.finality,
                transition=TransitionKind.STALE_REGRESSION,
                is_stale=True,
                should_requery=previous.should_requery(),
                reason=(
                    f"Ignoring stale {inc_s.value} snapshot after "
                    f"{prev_s.value} ({previous.finality.value})"
                ),
            )
        return _build(
            effective_status=inc_s,
            effective_finality=incoming.finality,
            transition=TransitionKind.CONFLICT,
            requires_reconciliation=True,
            should_requery=incoming.should_requery(),
            reason=(
                f"Newer {inc_s.value} observation contradicts provisional "
                f"{prev_s.value} snapshot on {incoming.provider}"
            ),
        )

    # 8. FAILED <-> EXPIRED transition
    if (
        older_timestamp
        or (previous.is_final() and not incoming.is_final())
        or webhook_overridden_by_non_webhook
    ):
        return _build(
            effective_status=prev_s,
            effective_finality=previous.finality,
            transition=TransitionKind.STALE_REGRESSION,
            is_stale=True,
            should_requery=previous.should_requery(),
            reason=(
                f"Ignoring stale {inc_s.value} snapshot after "
                f"{prev_s.value} ({previous.finality.value})"
            ),
        )
    return _build(
        effective_status=inc_s,
        effective_finality=_max_finality(previous.finality, incoming.finality),
        transition=TransitionKind.PROGRESSED,
        should_requery=incoming.should_requery(),
    )


def reconcile_multi_rail(
    primary: PaymentResult,
    prior_attempts: Sequence[PaymentResult] = (),
) -> MultiRailReconciliation:
    """Reconcile a primary failover ``PaymentResult`` against prior rail attempts.

    Intended for workflows that enable ``allow_ambiguous_write_fallback=True`` on
    ``PaymentRouter`` and later poll or receive webhooks for references recorded
    in ``result.raw['prior_failed_attempts']`` or ``exc.attempted_references``.
    """
    prior_tuple = tuple(prior_attempts)
    all_attempts = (*prior_tuple, primary)
    settled = tuple(a for a in all_attempts if a.is_successful())
    unresolved = tuple(a for a in all_attempts if a.can_still_change())
    requery = tuple(a for a in all_attempts if a.should_requery())

    has_double_settlement = len(settled) > 1
    has_late_prior_settlement = any(
        a.is_successful() or a.is_reversed() for a in prior_tuple
    )
    has_reversal_with_settlement = bool(settled) and any(
        a.is_reversed() for a in all_attempts
    )
    requires_reconciliation = (
        has_double_settlement
        or has_late_prior_settlement
        or has_reversal_with_settlement
    )

    if settled:
        effective_status = NormalizedStatus.SUCCEEDED
    elif any(a.is_reversed() for a in all_attempts):
        effective_status = NormalizedStatus.REVERSED
    elif unresolved:
        effective_status = NormalizedStatus.PENDING
    else:
        effective_status = primary.status

    reason: str | None = None
    if has_double_settlement:
        rails = ", ".join(a.provider for a in settled)
        reason = (
            f"Multiple rails settled for the same payment ({rails}); "
            "refund or manual reconciliation required"
        )
    elif has_late_prior_settlement:
        late_rails = ", ".join(
            a.provider for a in prior_tuple if a.is_successful() or a.is_reversed()
        )
        reason = (
            f"Prior failed failover attempt settled or reversed on {late_rails}; "
            "reconcile against primary attempt"
        )
    elif has_reversal_with_settlement:
        reason = "One rail settled while another rail reported REVERSED"

    return MultiRailReconciliation(
        primary=primary,
        attempts=all_attempts,
        settled_attempts=settled,
        unresolved_attempts=unresolved,
        should_requery_attempts=requery,
        effective_status=effective_status,
        has_double_settlement=has_double_settlement,
        has_late_prior_settlement=has_late_prior_settlement,
        requires_reconciliation=requires_reconciliation,
        reason=reason,
    )
