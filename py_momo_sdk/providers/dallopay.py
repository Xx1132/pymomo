from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from decimal import Decimal
from typing import TYPE_CHECKING, Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from py_momo_sdk._async.http import AsyncHttpClient
from py_momo_sdk.exceptions import WebhookVerificationError
from py_momo_sdk.http import (
    DEFAULT_MAX_RESPONSE_BYTES,
    HttpClient,
    parse_model,
)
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
from py_momo_sdk.telemetry import TelemetryHook
from py_momo_sdk.tls import TlsConfig
from py_momo_sdk.utils import (
    encode_path_segment,
    generate_reference_id,
    validate_amount,
    validate_base_url,
    validate_callback_url,
    validate_currency,
    validate_header_value,
    validate_max_retries,
    validate_retry_backoff,
    validate_timeout,
)
from py_momo_sdk.webhooks import WebhookHandler

if TYPE_CHECKING:
    from typing_extensions import Self

DALLOPAY_BASE_URL = "https://dallopay.com"
DALLOPAY_SANDBOX_ASSET_ID = "base-sepolia-tusdt"
DALLOPAY_LIVE_ASSET_ID = "base:usdc"

_VALID_DALLOPAY_ENVIRONMENTS = frozenset({"sandbox", "production"})
_DALLOPAY_SECRET_KEY_RE = re.compile(r"pp_(?:sk_sandbox_|live_)[a-f0-9]{64}")
_DALLOPAY_IDEMPOTENCY_KEY_RE = re.compile(r"[A-Za-z0-9_.:-]{8,128}")
_DALLOPAY_BASE_UNITS_RE = re.compile(r"[1-9][0-9]{0,59}")
_DALLOPAY_METADATA_KEY_RE = re.compile(r"[A-Za-z0-9_-]{1,40}")
_DALLOPAY_INTENT_ID_RE = re.compile(r"[a-f0-9-]{36}")
_DALLOPAY_MAX_REFERENCE_LENGTH = 128
_DALLOPAY_MAX_METADATA_ENTRIES = 10
_DALLOPAY_MAX_METADATA_VALUE_LENGTH = 200
_DALLOPAY_MIN_WEBHOOK_SECRET_LENGTH = 32
_DALLOPAY_DEFAULT_MAX_FUTURE_SKEW_SECONDS = 30.0

# Payment rails the DalloPay ``/v1/payment-intents`` API accepts, keyed by ``assetId``:
# (API asset symbol, token decimals, live key required). Sandbox keys may only use the
# Base Sepolia test token; live keys may only use native USDC on Base (chain 8453).
_DALLOPAY_ASSETS: dict[str, tuple[str, int, bool]] = {
    DALLOPAY_SANDBOX_ASSET_ID: ("tUSDT", 6, False),
    DALLOPAY_LIVE_ASSET_ID: ("USDC", 6, True),
}
_DALLOPAY_SYMBOL_DECIMALS: dict[str, int] = {
    symbol: decimals for symbol, decimals, _live in _DALLOPAY_ASSETS.values()
}

DalloPayPaymentStatus = Literal[
    "CREATED",
    "AWAITING_PAYMENT",
    "PROCESSING",
    "CONFIRMING",
    "SUCCEEDED",
    "FAILED",
    "CANCELLED",
    "EXPIRED",
    "REFUNDED",
]

DalloPayWebhookEventType = Literal[
    "payment.created",
    "payment.processing",
    "payment.succeeded",
    "payment.failed",
    "payment.refunded",
    "escrow.created",
    "escrow.funded",
    "escrow.accepted",
    "escrow.disputed",
    "escrow.released",
    "escrow.refunded",
    "escrow.settled",
    "escrow.expired",
]

_DALLOPAY_STATUS_MAP: dict[str, NormalizedStatus] = {
    "CREATED": NormalizedStatus.INITIATED,
    "AWAITING_PAYMENT": NormalizedStatus.INITIATED,
    "PROCESSING": NormalizedStatus.PENDING,
    "CONFIRMING": NormalizedStatus.PENDING,
    "SUCCEEDED": NormalizedStatus.SUCCEEDED,
    "FAILED": NormalizedStatus.FAILED,
    "CANCELLED": NormalizedStatus.FAILED,
    "EXPIRED": NormalizedStatus.EXPIRED,
    "REFUNDED": NormalizedStatus.REVERSED,
}

# DalloPay marks verification failures for manual review and an on-chain transfer can
# still land after expiry, so FAILED and EXPIRED snapshots stay provisional.
_DALLOPAY_PROVISIONAL_STATUSES = frozenset({"FAILED", "EXPIRED"})

_DALLOPAY_EVENT_STATUS_MAP: dict[str, str] = {
    "payment.created": "AWAITING_PAYMENT",
    "payment.processing": "PROCESSING",
    "payment.succeeded": "SUCCEEDED",
    "payment.failed": "FAILED",
    "payment.refunded": "REFUNDED",
}

_DALLOPAY_CAPABILITIES = ProviderCapabilities(
    provider_id="dallopay",
    supports_collection=True,
    supports_disbursement=False,
    supports_balance=False,
    supports_webhook_hmac=True,
    currencies=("USD",),
)


def _is_dallopay_live_key(secret_key: str) -> bool:
    return secret_key.startswith("pp_live_")


@dataclass
class DalloPayConfig:
    """Credentials and settings for the DalloPay merchant payment API.

    ``secret_key`` is a server-side DalloPay key (``pp_sk_sandbox_...`` or
    ``pp_live_...``). The key alone decides the mode: sandbox keys create Base
    Sepolia test-token payments and live keys create native USDC payments on Base.
    ``success_url`` and ``cancel_url`` must be public HTTPS URLs on an origin
    registered for the merchant in DalloPay.
    """

    secret_key: str
    webhook_secret: str | None = None
    success_url: str | None = None
    cancel_url: str | None = None
    asset_id: str | None = None
    base_url: str = DALLOPAY_BASE_URL
    timeout: float = 30.0
    max_retries: int = 0
    retry_backoff: float = 0.5
    telemetry: TelemetryHook | None = None
    environment: str | None = None

    @property
    def is_live(self) -> bool:
        """Return ``True`` when the configured key is a live (``pp_live_``) key."""
        return _is_dallopay_live_key(self.secret_key)

    @property
    def allow_localhost(self) -> bool:
        if self.environment == "production":
            return False
        if self.environment == "sandbox":
            return True
        return not self.is_live

    @property
    def resolved_asset_id(self) -> str:
        """Return the configured ``asset_id`` or the default rail for the key mode."""
        if self.asset_id is not None:
            return self.asset_id
        return DALLOPAY_LIVE_ASSET_ID if self.is_live else DALLOPAY_SANDBOX_ASSET_ID

    def __post_init__(self) -> None:
        if not isinstance(self.secret_key, str) or not self.secret_key.strip():
            raise ValueError("secret_key must be a non-empty string")
        self.secret_key = validate_header_value(
            self.secret_key.strip(), field_name="secret_key"
        )
        if not _DALLOPAY_SECRET_KEY_RE.fullmatch(self.secret_key):
            raise ValueError(
                "secret_key must be a DalloPay server key "
                "(pp_sk_sandbox_<64 hex> or pp_live_<64 hex>)"
            )
        if (
            self.environment is not None
            and self.environment not in _VALID_DALLOPAY_ENVIRONMENTS
        ):
            raise ValueError("environment must be 'sandbox' or 'production'")
        if self.environment == "sandbox" and self.is_live:
            raise ValueError(
                "Live DalloPay secret_key must not be used in sandbox environment"
            )
        if self.environment == "production" and not self.is_live:
            raise ValueError(
                "Sandbox DalloPay secret_key must not be used in production environment"
            )
        if self.webhook_secret is not None:
            if (
                not isinstance(self.webhook_secret, str)
                or not self.webhook_secret.strip()
            ):
                raise ValueError("webhook_secret must not be blank")
            validate_header_value(self.webhook_secret, field_name="webhook_secret")
            if len(self.webhook_secret) < _DALLOPAY_MIN_WEBHOOK_SECRET_LENGTH:
                raise ValueError(
                    "webhook_secret must be the DalloPay endpoint signing secret"
                )
        if self.success_url is not None:
            _validate_dallopay_return_url(self.success_url, field_name="success_url")
        if self.cancel_url is not None:
            _validate_dallopay_return_url(self.cancel_url, field_name="cancel_url")
        if self.asset_id is not None:
            _validate_dallopay_asset_id(self.asset_id, live=self.is_live)
        validate_base_url(self.base_url, allow_localhost=self.allow_localhost)
        self.timeout = validate_timeout(self.timeout)
        self.max_retries = validate_max_retries(self.max_retries)
        self.retry_backoff = validate_retry_backoff(self.retry_backoff)

    def __repr__(self) -> str:
        return (
            f"DalloPayConfig(secret_key=<redacted>, webhook_secret=<redacted>, "
            f"asset_id={self.resolved_asset_id!r}, base_url={self.base_url!r}, "
            f"timeout={self.timeout!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()


class DalloPayPaymentIntent(BaseModel):
    """A DalloPay payment intent (``/v1/payment-intents``) with its hosted checkout URL."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    payment_intent_id: str = Field(alias="paymentIntentId")
    checkout_url: str = Field(alias="checkoutUrl")
    status: DalloPayPaymentStatus
    expires_at: int = Field(alias="expiresAt", strict=True)
    amount: str
    asset: str
    network: str
    recipient: str
    external_reference: str = Field(alias="externalReference")
    mode: Literal["sandbox", "live"]
    fee: dict[str, Any] | None = None

    @field_validator("payment_intent_id")
    @classmethod
    def _check_payment_intent_id(cls, value: str) -> str:
        if not _DALLOPAY_INTENT_ID_RE.fullmatch(value):
            raise ValueError("paymentIntentId must be a DalloPay payment intent ID")
        return value

    @field_validator("amount")
    @classmethod
    def _check_amount(cls, value: str) -> str:
        if not _DALLOPAY_BASE_UNITS_RE.fullmatch(value):
            raise ValueError("amount must be a positive base-unit integer string")
        return value


class DalloPayWebhookEvent(BaseModel):
    """A verified DalloPay webhook event envelope."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    id: str
    type: DalloPayWebhookEventType
    merchant_id: str = Field(alias="merchantId")
    revision: int = Field(strict=True)
    created_at: int = Field(alias="createdAt", strict=True)
    data: dict[str, Any]

    @field_validator("data")
    @classmethod
    def _check_data_id(cls, value: dict[str, Any]) -> dict[str, Any]:
        data_id = value.get("id")
        if not isinstance(data_id, str) or not data_id.strip():
            raise ValueError("data.id must be a non-empty string")
        return value


def _validate_dallopay_return_url(url: str, *, field_name: str) -> str:
    # DalloPay accepts only public HTTPS return URLs (never localhost), so the
    # localhost allowance used for sandbox base URLs does not apply here.
    try:
        return validate_callback_url(url, allow_localhost=False)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be a public HTTPS URL") from exc


def _validate_dallopay_asset_id(asset_id: str, *, live: bool) -> str:
    asset = _DALLOPAY_ASSETS.get(asset_id) if isinstance(asset_id, str) else None
    if asset is None:
        raise ValueError(
            "asset_id must be one of: " + ", ".join(sorted(_DALLOPAY_ASSETS))
        )
    if asset[2] != live:
        mode = "live" if live else "sandbox"
        raise ValueError(f"asset_id {asset_id!r} is not available to {mode} keys")
    return asset_id


def _validate_dallopay_base_units(amount: str) -> str:
    if not isinstance(amount, str) or not _DALLOPAY_BASE_UNITS_RE.fullmatch(amount):
        raise ValueError(
            "amount must be a positive base-unit integer string (for example '1500000')"
        )
    return amount


def _validate_dallopay_reference(reference: str) -> str:
    if (
        not isinstance(reference, str)
        or not reference.strip()
        or len(reference) > _DALLOPAY_MAX_REFERENCE_LENGTH
    ):
        raise ValueError("external_reference must be 1 to 128 characters")
    return validate_header_value(reference, field_name="external_reference")


def _validate_dallopay_metadata(metadata: dict[str, str]) -> dict[str, str]:
    if not isinstance(metadata, dict) or len(metadata) > _DALLOPAY_MAX_METADATA_ENTRIES:
        raise ValueError("metadata must be a dict with at most 10 entries")
    for key, value in metadata.items():
        if not isinstance(key, str) or not _DALLOPAY_METADATA_KEY_RE.fullmatch(key):
            raise ValueError("metadata keys must match [A-Za-z0-9_-]{1,40}")
        if (
            not isinstance(value, str)
            or len(value) > _DALLOPAY_MAX_METADATA_VALUE_LENGTH
        ):
            raise ValueError("metadata values must be strings of at most 200 chars")
    return dict(metadata)


def _validate_dallopay_intent_id(payment_intent_id: str) -> str:
    if not isinstance(payment_intent_id, str) or not _DALLOPAY_INTENT_ID_RE.fullmatch(
        payment_intent_id.strip()
    ):
        raise ValueError(
            "payment_intent_id must be a DalloPay payment intent ID "
            "(36-character lowercase UUID)"
        )
    return payment_intent_id.strip()


def _derive_dallopay_idempotency_key(external_reference: str) -> str:
    """Derive a stable ``Idempotency-Key`` so retries never create a second intent."""
    if _DALLOPAY_IDEMPOTENCY_KEY_RE.fullmatch(external_reference):
        return external_reference
    digest = hashlib.sha256(
        f"py_momo_sdk:dallopay:{external_reference}".encode()
    ).hexdigest()
    return f"dp-{digest[:40]}"


def _usd_to_dallopay_base_units(amount: str, *, decimals: int) -> str:
    """Convert a USD decimal amount to stablecoin base units at face value (1 USD = 1 token)."""
    validated = validate_amount(amount, currency="USD")
    scaled = Decimal(validated) * (Decimal(10) ** decimals)
    if scaled != scaled.to_integral_value():
        raise ValueError("Amount has more precision than the DalloPay asset supports")
    return str(int(scaled))


def _dallopay_base_units_to_decimal(amount: Any, symbol: Any) -> str | None:
    if not isinstance(amount, str) or not _DALLOPAY_BASE_UNITS_RE.fullmatch(amount):
        return None
    decimals = (
        _DALLOPAY_SYMBOL_DECIMALS.get(symbol) if isinstance(symbol, str) else None
    )
    if decimals is None:
        return None
    value = Decimal(amount) / (Decimal(10) ** decimals)
    cents = value.quantize(Decimal("0.01"))
    if value == cents:
        return f"{cents:f}"
    return f"{value.normalize():f}"


def _build_dallopay_intent_payload(
    config: DalloPayConfig,
    amount: str,
    *,
    external_reference: str | None,
    success_url: str | None,
    cancel_url: str | None,
    asset_id: str | None,
    metadata: dict[str, str] | None,
    idempotency_key: str | None,
) -> tuple[dict[str, Any], str, str]:
    validated_amount = _validate_dallopay_base_units(amount)
    reference = _validate_dallopay_reference(
        external_reference
        if external_reference is not None
        else generate_reference_id()
    )
    resolved_asset = _validate_dallopay_asset_id(
        asset_id if asset_id is not None else config.resolved_asset_id,
        live=config.is_live,
    )
    if success_url is not None:
        _validate_dallopay_return_url(success_url, field_name="success_url")
    if cancel_url is not None:
        _validate_dallopay_return_url(cancel_url, field_name="cancel_url")
    resolved_success = success_url or config.success_url
    resolved_cancel = cancel_url or config.cancel_url
    if not resolved_success or not resolved_cancel:
        raise ValueError(
            "success_url and cancel_url are required for DalloPay payment intents"
        )
    if idempotency_key is not None:
        if not isinstance(
            idempotency_key, str
        ) or not _DALLOPAY_IDEMPOTENCY_KEY_RE.fullmatch(idempotency_key):
            raise ValueError("idempotency_key must match [A-Za-z0-9_.:-]{8,128}")
        key = idempotency_key
    else:
        key = _derive_dallopay_idempotency_key(reference)
    payload: dict[str, Any] = {
        "amount": validated_amount,
        "assetId": resolved_asset,
        "externalReference": reference,
        "successUrl": resolved_success,
        "cancelUrl": resolved_cancel,
    }
    if metadata is not None:
        payload["metadata"] = _validate_dallopay_metadata(metadata)
    return payload, key, reference


def _parse_dallopay_webhook_event(payload: bytes) -> DalloPayWebhookEvent:
    try:
        return DalloPayWebhookEvent.model_validate_json(payload)
    except ValidationError as exc:
        raise WebhookVerificationError(
            "DalloPay webhook payload is not a valid event"
        ) from exc


class DalloPayClient:
    """Synchronous DalloPay merchant payment client (hosted USDC payment links)."""

    def __init__(
        self,
        config: DalloPayConfig,
        *,
        client: httpx.Client | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        telemetry: TelemetryHook | None = None,
        tls: TlsConfig | None = None,
    ) -> None:
        self._config = config
        self._http = HttpClient(
            base_url=config.base_url,
            timeout=config.timeout,
            max_retries=config.max_retries,
            retry_backoff=config.retry_backoff,
            max_response_bytes=max_response_bytes,
            client=client,
            telemetry=telemetry if telemetry is not None else config.telemetry,
            provider_name="DalloPay",
            allow_localhost=config.allow_localhost,
            tls=tls,
        )

    @property
    def config(self) -> DalloPayConfig:
        return self._config

    def _headers(self, *, idempotency_key: str | None = None) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self._config.secret_key}",
            "Accept": "application/json",
        }
        if idempotency_key is not None:
            headers["Content-Type"] = "application/json"
            headers["Idempotency-Key"] = idempotency_key
        return headers

    def create_payment_intent(
        self,
        amount: str,
        *,
        external_reference: str | None = None,
        success_url: str | None = None,
        cancel_url: str | None = None,
        asset_id: str | None = None,
        metadata: dict[str, str] | None = None,
        idempotency_key: str | None = None,
    ) -> DalloPayPaymentIntent:
        """Create a payment intent (``POST /v1/payment-intents``).

        ``amount`` is in the asset's base units (``"1500000"`` is 1.5 USDC).
        """
        payload, key, reference = _build_dallopay_intent_payload(
            self._config,
            amount,
            external_reference=external_reference,
            success_url=success_url,
            cancel_url=cancel_url,
            asset_id=asset_id,
            metadata=metadata,
            idempotency_key=idempotency_key,
        )
        response = self._http.request(
            "POST",
            "/v1/payment-intents",
            headers=self._headers(idempotency_key=key),
            json=payload,
            idempotent=True,
            reference_id=reference,
        )
        return parse_model(response, DalloPayPaymentIntent, reference_id=reference)

    def get_payment_intent(self, payment_intent_id: str) -> DalloPayPaymentIntent:
        """Retrieve a payment intent (``GET /v1/payment-intents/{id}``)."""
        intent_id = _validate_dallopay_intent_id(payment_intent_id)
        encoded = encode_path_segment(intent_id, field_name="payment_intent_id")
        response = self._http.request(
            "GET",
            f"/v1/payment-intents/{encoded}",
            headers=self._headers(),
            reference_id=intent_id,
        )
        return parse_model(response, DalloPayPaymentIntent, reference_id=intent_id)

    def verify_webhook(
        self,
        payload: bytes,
        signature_header: str,
        *,
        tolerance_seconds: int = 300,
        max_future_skew_seconds: float = _DALLOPAY_DEFAULT_MAX_FUTURE_SKEW_SECONDS,
    ) -> None:
        """Verify a ``ParcelPay-Signature`` header against the raw request body bytes."""
        WebhookHandler.verify_timestamped_hmac_signature(
            payload,
            signature_header,
            self._config.webhook_secret or "",
            tolerance_seconds=tolerance_seconds,
            max_future_skew_seconds=max_future_skew_seconds,
            timestamp_separator=".",
        )

    def construct_webhook_event(
        self,
        payload: bytes,
        signature_header: str,
        *,
        tolerance_seconds: int = 300,
        max_future_skew_seconds: float = _DALLOPAY_DEFAULT_MAX_FUTURE_SKEW_SECONDS,
    ) -> DalloPayWebhookEvent:
        """Verify a webhook signature, then parse the event envelope."""
        self.verify_webhook(
            payload,
            signature_header,
            tolerance_seconds=tolerance_seconds,
            max_future_skew_seconds=max_future_skew_seconds,
        )
        return _parse_dallopay_webhook_event(payload)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class AsyncDalloPayClient:
    """Asynchronous DalloPay merchant payment client (hosted USDC payment links)."""

    def __init__(
        self,
        config: DalloPayConfig,
        *,
        client: httpx.AsyncClient | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        telemetry: TelemetryHook | None = None,
        tls: TlsConfig | None = None,
    ) -> None:
        self._config = config
        self._http = AsyncHttpClient(
            base_url=config.base_url,
            timeout=config.timeout,
            max_retries=config.max_retries,
            retry_backoff=config.retry_backoff,
            max_response_bytes=max_response_bytes,
            client=client,
            telemetry=telemetry if telemetry is not None else config.telemetry,
            provider_name="DalloPay",
            allow_localhost=config.allow_localhost,
            tls=tls,
        )

    @property
    def config(self) -> DalloPayConfig:
        return self._config

    def _headers(self, *, idempotency_key: str | None = None) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self._config.secret_key}",
            "Accept": "application/json",
        }
        if idempotency_key is not None:
            headers["Content-Type"] = "application/json"
            headers["Idempotency-Key"] = idempotency_key
        return headers

    async def create_payment_intent(
        self,
        amount: str,
        *,
        external_reference: str | None = None,
        success_url: str | None = None,
        cancel_url: str | None = None,
        asset_id: str | None = None,
        metadata: dict[str, str] | None = None,
        idempotency_key: str | None = None,
    ) -> DalloPayPaymentIntent:
        """Create a payment intent asynchronously (``POST /v1/payment-intents``)."""
        payload, key, reference = _build_dallopay_intent_payload(
            self._config,
            amount,
            external_reference=external_reference,
            success_url=success_url,
            cancel_url=cancel_url,
            asset_id=asset_id,
            metadata=metadata,
            idempotency_key=idempotency_key,
        )
        response = await self._http.request(
            "POST",
            "/v1/payment-intents",
            headers=self._headers(idempotency_key=key),
            json=payload,
            idempotent=True,
            reference_id=reference,
        )
        return parse_model(response, DalloPayPaymentIntent, reference_id=reference)

    async def get_payment_intent(self, payment_intent_id: str) -> DalloPayPaymentIntent:
        """Retrieve a payment intent asynchronously."""
        intent_id = _validate_dallopay_intent_id(payment_intent_id)
        encoded = encode_path_segment(intent_id, field_name="payment_intent_id")
        response = await self._http.request(
            "GET",
            f"/v1/payment-intents/{encoded}",
            headers=self._headers(),
            reference_id=intent_id,
        )
        return parse_model(response, DalloPayPaymentIntent, reference_id=intent_id)

    def verify_webhook(
        self,
        payload: bytes,
        signature_header: str,
        *,
        tolerance_seconds: int = 300,
        max_future_skew_seconds: float = _DALLOPAY_DEFAULT_MAX_FUTURE_SKEW_SECONDS,
    ) -> None:
        """Verify a ``ParcelPay-Signature`` header against the raw request body bytes."""
        WebhookHandler.verify_timestamped_hmac_signature(
            payload,
            signature_header,
            self._config.webhook_secret or "",
            tolerance_seconds=tolerance_seconds,
            max_future_skew_seconds=max_future_skew_seconds,
            timestamp_separator=".",
        )

    def construct_webhook_event(
        self,
        payload: bytes,
        signature_header: str,
        *,
        tolerance_seconds: int = 300,
        max_future_skew_seconds: float = _DALLOPAY_DEFAULT_MAX_FUTURE_SKEW_SECONDS,
    ) -> DalloPayWebhookEvent:
        """Verify a webhook signature, then parse the event envelope."""
        self.verify_webhook(
            payload,
            signature_header,
            tolerance_seconds=tolerance_seconds,
            max_future_skew_seconds=max_future_skew_seconds,
        )
        return _parse_dallopay_webhook_event(payload)

    async def close(self) -> None:
        await self._http.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()


def _dallopay_finality(raw_status: str, status: NormalizedStatus) -> StatusFinality:
    if status in (NormalizedStatus.INITIATED, NormalizedStatus.PENDING):
        return StatusFinality.NON_FINAL
    if raw_status in _DALLOPAY_PROVISIONAL_STATUSES:
        return StatusFinality.PROVISIONAL
    return StatusFinality.FINAL


def _map_dallopay_intent_to_result(
    provider: str,
    intent: DalloPayPaymentIntent,
    *,
    source: ObservationSource = ObservationSource.POLL,
) -> PaymentResult:
    status = _DALLOPAY_STATUS_MAP[intent.status]
    return PaymentResult(
        provider=provider,
        reference_id=intent.payment_intent_id,
        status=status,
        amount=_dallopay_base_units_to_decimal(intent.amount, intent.asset),
        currency=intent.asset,
        external_id=intent.external_reference,
        checkout_url=intent.checkout_url,
        raw_status=intent.status,
        source=source,
        finality=_dallopay_finality(intent.status, status),
        supports_status_polling=True,
        raw=intent.model_dump(mode="json", by_alias=True),
    )


def parse_dallopay_webhook(
    payload: dict[str, Any], *, reference_id: str | None = None
) -> PaymentResult:
    """Parse a DalloPay payment webhook event into a normalized ``PaymentResult``.

    Verify the ``ParcelPay-Signature`` header first (``DalloPayClient.verify_webhook``).
    Only ``payment.*`` events map to payment results; escrow events are rejected.
    """
    if not isinstance(payload, dict):
        raise WebhookVerificationError("DalloPay webhook payload must be a JSON object")
    event_type = payload.get("type")
    if not isinstance(event_type, str) or event_type not in _DALLOPAY_EVENT_STATUS_MAP:
        raise WebhookVerificationError(
            "DalloPay webhook payload is not a supported payment event"
        )
    data = payload.get("data")
    if not isinstance(data, dict):
        raise WebhookVerificationError("DalloPay webhook payload missing 'data' object")

    data_status = data.get("status")
    raw_status = (
        data_status.strip().upper()
        if isinstance(data_status, str) and data_status.strip()
        else _DALLOPAY_EVENT_STATUS_MAP[event_type]
    )
    status = _DALLOPAY_STATUS_MAP.get(raw_status)
    if status is None:
        raise WebhookVerificationError(
            "DalloPay webhook payload has an unrecognized payment status"
        )

    raw_ref = reference_id or data.get("id")
    resolved_ref = str(raw_ref).strip() if isinstance(raw_ref, str) else ""
    if not resolved_ref:
        raise WebhookVerificationError(
            "DalloPay webhook payload is missing a payment intent identifier"
        )

    asset = data.get("asset")
    external_ref = data.get("externalReference")
    return PaymentResult(
        provider="dallopay",
        reference_id=resolved_ref,
        status=status,
        amount=_dallopay_base_units_to_decimal(data.get("amount"), asset),
        currency=asset.strip() if isinstance(asset, str) and asset.strip() else None,
        external_id=(
            external_ref.strip()
            if isinstance(external_ref, str) and external_ref.strip()
            else None
        ),
        raw_status=raw_status,
        source=ObservationSource.WEBHOOK,
        finality=_dallopay_finality(raw_status, status),
        supports_status_polling=True,
        raw=payload,
    )


def _resolve_dallopay_reference(
    reference_id: str | None, external_id: str | None
) -> str:
    if reference_id is not None:
        return reference_id
    if external_id and external_id.strip():
        return external_id.strip()
    return generate_reference_id()


def _dallopay_collect_amount(request: PaymentRequest, asset_id: str) -> str:
    if validate_currency(request.currency) != "USD":
        raise ValueError("DalloPay collections are denominated in USD")
    return _usd_to_dallopay_base_units(
        request.amount, decimals=_DALLOPAY_ASSETS[asset_id][1]
    )


class DalloPayProvider:
    """Synchronous unified provider adapter for DalloPay USDC payment links."""

    def __init__(self, client: DalloPayClient) -> None:
        self._client = client

    @property
    def name(self) -> str:
        return "dallopay"

    @property
    def capabilities(self) -> ProviderCapabilities:
        return _DALLOPAY_CAPABILITIES

    def collect(self, request: PaymentRequest) -> PaymentResult:
        asset_id = self._client.config.resolved_asset_id
        intent = self._client.create_payment_intent(
            _dallopay_collect_amount(request, asset_id),
            external_reference=_resolve_dallopay_reference(
                request.reference_id, request.external_id
            ),
            success_url=request.callback_url,
            asset_id=asset_id,
        )
        return _map_dallopay_intent_to_result(
            self.name, intent, source=ObservationSource.INITIATION
        )

    def disburse(self, request: DisbursementRequest) -> PaymentResult:
        del request
        raise NotImplementedError("DalloPay adapter supports collections only")

    def get_status(
        self, reference_id: str, *, kind: str = "collection"
    ) -> PaymentResult:
        validate_operation_kind(kind)
        if kind == "disbursement":
            raise NotImplementedError("DalloPay adapter supports collections only")
        intent = self._client.get_payment_intent(reference_id)
        return _map_dallopay_intent_to_result(
            self.name, intent, source=ObservationSource.POLL
        )

    def get_balance(
        self, *, kind: str = "collection", currency: str | None = None
    ) -> BalanceResult:
        del currency
        validate_operation_kind(kind)
        raise NotImplementedError(
            "DalloPay is non-custodial and does not expose merchant balances"
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class AsyncDalloPayProvider:
    """Asynchronous unified provider adapter for DalloPay USDC payment links."""

    def __init__(self, client: AsyncDalloPayClient) -> None:
        self._client = client

    @property
    def name(self) -> str:
        return "dallopay"

    @property
    def capabilities(self) -> ProviderCapabilities:
        return _DALLOPAY_CAPABILITIES

    async def collect(self, request: PaymentRequest) -> PaymentResult:
        asset_id = self._client.config.resolved_asset_id
        intent = await self._client.create_payment_intent(
            _dallopay_collect_amount(request, asset_id),
            external_reference=_resolve_dallopay_reference(
                request.reference_id, request.external_id
            ),
            success_url=request.callback_url,
            asset_id=asset_id,
        )
        return _map_dallopay_intent_to_result(
            self.name, intent, source=ObservationSource.INITIATION
        )

    async def disburse(self, request: DisbursementRequest) -> PaymentResult:
        del request
        raise NotImplementedError("DalloPay adapter supports collections only")

    async def get_status(
        self, reference_id: str, *, kind: str = "collection"
    ) -> PaymentResult:
        validate_operation_kind(kind)
        if kind == "disbursement":
            raise NotImplementedError("DalloPay adapter supports collections only")
        intent = await self._client.get_payment_intent(reference_id)
        return _map_dallopay_intent_to_result(
            self.name, intent, source=ObservationSource.POLL
        )

    async def get_balance(
        self, *, kind: str = "collection", currency: str | None = None
    ) -> BalanceResult:
        del currency
        validate_operation_kind(kind)
        raise NotImplementedError(
            "DalloPay is non-custodial and does not expose merchant balances"
        )

    async def aclose(self) -> None:
        await self._client.close()

    async def close(self) -> None:
        await self.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()
