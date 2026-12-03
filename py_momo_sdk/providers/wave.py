from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypeVar
from urllib.parse import quote

import httpx
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, ValidationError

from py_momo_sdk._async.http import AsyncHttpClient
from py_momo_sdk.exceptions import (
    PyMomoSDKError,
    ResourceNotFoundError,
    WebhookVerificationError,
)
from py_momo_sdk.http import (
    DEFAULT_MAX_RESPONSE_BYTES,
    HttpClient,
    parse_json_dict,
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
    normalise_msisdn,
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

WAVE_BASE_URL = "https://api.wave.com"
_VALID_WAVE_ENVIRONMENTS = frozenset({"sandbox", "production"})


def _is_wave_live_key(api_key: str) -> bool:
    return "_prod_" in api_key.lower()


_WAVE_CAPABILITIES = ProviderCapabilities(
    provider_id="wave",
    supports_collection=True,
    supports_disbursement=True,
    supports_balance=True,
    supports_webhook_hmac=True,
    currencies=("XOF", "UGX", "GMD"),
)


@dataclass
class WaveConfig:
    """Credentials and settings for Wave Mobile Money API."""

    api_key: str
    webhook_secret: str | None = None
    signing_secret: str | None = None
    success_url: str | None = None
    error_url: str | None = None
    base_url: str = WAVE_BASE_URL
    timeout: float = 30.0
    max_retries: int = 0
    retry_backoff: float = 0.5
    telemetry: TelemetryHook | None = None
    environment: str | None = None

    @property
    def allow_localhost(self) -> bool:
        if self.environment == "production":
            return False
        if self.environment == "sandbox":
            return True
        return not _is_wave_live_key(self.api_key)

    def __post_init__(self) -> None:
        if not isinstance(self.api_key, str) or not self.api_key.strip():
            raise ValueError("api_key must be a non-empty string")
        validate_header_value(self.api_key, field_name="api_key")
        if (
            self.environment is not None
            and self.environment not in _VALID_WAVE_ENVIRONMENTS
        ):
            raise ValueError("environment must be 'sandbox' or 'production'")
        if self.environment == "sandbox" and _is_wave_live_key(self.api_key):
            raise ValueError(
                "Live Wave API key must not be used in sandbox environment"
            )
        if self.webhook_secret is not None:
            if (
                not isinstance(self.webhook_secret, str)
                or not self.webhook_secret.strip()
            ):
                raise ValueError("webhook_secret must not be blank")
            validate_header_value(self.webhook_secret, field_name="webhook_secret")
        if self.signing_secret is not None:
            if (
                not isinstance(self.signing_secret, str)
                or not self.signing_secret.strip()
            ):
                raise ValueError("signing_secret must not be blank")
            validate_header_value(self.signing_secret, field_name="signing_secret")
        allow_localhost = self.allow_localhost
        if self.success_url is not None:
            validate_callback_url(self.success_url, allow_localhost=allow_localhost)
        if self.error_url is not None:
            validate_callback_url(self.error_url, allow_localhost=allow_localhost)
        validate_base_url(self.base_url, allow_localhost=allow_localhost)
        self.timeout = validate_timeout(self.timeout)
        self.max_retries = validate_max_retries(self.max_retries)
        self.retry_backoff = validate_retry_backoff(self.retry_backoff)

    def __repr__(self) -> str:
        return (
            f"WaveConfig(api_key=<redacted>, webhook_secret=<redacted>, "
            f"signing_secret=<redacted>, base_url={self.base_url!r}, "
            f"timeout={self.timeout!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()


class WaveCheckoutSession(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    amount: str
    currency: str
    checkout_status: str = "open"
    payment_status: str = "processing"
    wave_launch_url: str | None = None
    client_reference: str | None = None
    transaction_id: str | None = None
    when_completed: str | None = None
    last_payment_error: dict[str, Any] | str | None = None


class WavePayoutResponse(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    id: str
    receive_amount: str = Field(
        validation_alias=AliasChoices("receive_amount", "amount")
    )
    currency: str
    status: str = "processing"
    client_reference: str | None = None
    transaction_id: str | None = None
    when_completed: str | None = None
    payout_error: dict[str, Any] | str | None = None

    @property
    def amount(self) -> str:
        """Backward-compatible alias for ``receive_amount``."""
        return self.receive_amount


def _extract_wave_error(err: dict[str, Any] | str | None) -> str | None:
    if err is None:
        return None
    if isinstance(err, str):
        return err.strip() or None
    if isinstance(err, dict):
        code = err.get("code")
        msg = err.get("message")
        if code and msg:
            return f"{code}: {msg}"
        if msg:
            return str(msg)
        if code:
            return str(code)
    return None


class WaveBalanceResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    amount: str
    currency: str


def _map_wave_status(raw_status: str) -> NormalizedStatus:
    normalized = raw_status.strip().lower()
    if normalized in ("succeeded", "complete", "completed"):
        return NormalizedStatus.SUCCEEDED
    if normalized in ("expired",):
        return NormalizedStatus.EXPIRED
    if normalized in ("reversed",):
        return NormalizedStatus.REVERSED
    if normalized in ("cancelled", "canceled", "failed"):
        return NormalizedStatus.FAILED
    return NormalizedStatus.PENDING


_WAVE_DEFAULT_MAX_FUTURE_SKEW_SECONDS = 30.0
_WaveModelT = TypeVar("_WaveModelT", bound=BaseModel)


def _sign_wave_request(
    body: bytes, secret: str, *, timestamp: int | None = None
) -> str:
    """Compute a Wave ``Wave-Signature`` header (``t=<ts>,v1=<hex>``) over raw body bytes."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    signed_payload = str(ts).encode("ascii") + body
    digest = hmac.new(
        secret.encode("utf-8"), signed_payload, hashlib.sha256
    ).hexdigest()
    return f"t={ts},v1={digest}"


def _encode_wave_query_ref(client_reference: str) -> str:
    if not isinstance(client_reference, str) or not client_reference.strip():
        raise ValueError("client_reference must be a non-empty string")
    cleaned = validate_header_value(
        client_reference.strip(), field_name="client_reference"
    )
    return quote(cleaned, safe="")


def _parse_optional_json_dict(
    response: httpx.Response, *, reference_id: str | None = None
) -> dict[str, Any]:
    if not response.content or not response.content.strip():
        return {}
    return parse_json_dict(response, reference_id=reference_id)


def _parse_wave_search_results(
    res: dict[str, Any],
    model_cls: type[_WaveModelT],
    *,
    reference_id: str | None = None,
) -> list[_WaveModelT]:
    items = res.get("result")
    if not isinstance(items, list):
        raise PyMomoSDKError(
            "Malformed Wave search response: expected list in 'result'",
            reference_id=reference_id,
            provider="Wave",
        )
    parsed: list[_WaveModelT] = []
    for item in items:
        if not isinstance(item, dict):
            raise PyMomoSDKError(
                "Malformed Wave search response item",
                reference_id=reference_id,
                provider="Wave",
            )
        try:
            parsed.append(model_cls.model_validate(item))
        except ValidationError as exc:
            raise PyMomoSDKError(
                f"Malformed Wave {model_cls.__name__} item in search response",
                reference_id=reference_id,
                provider="Wave",
            ) from exc
    return parsed


def _map_wave_session_status(session: WaveCheckoutSession) -> NormalizedStatus:
    mapped = _map_wave_status(session.payment_status)
    if mapped in (NormalizedStatus.SUCCEEDED, NormalizedStatus.REVERSED):
        return mapped
    if session.checkout_status.strip().lower() == "expired":
        return NormalizedStatus.EXPIRED
    return mapped


class WaveClient:
    """Synchronous Wave Mobile Money client."""

    def __init__(
        self,
        config: WaveConfig,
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
            provider_name="Wave",
            allow_localhost=config.allow_localhost,
            tls=tls,
        )

    def _headers(self, *, idempotency_key: str | None = None) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self._config.api_key}",
            "Content-Type": "application/json",
        }
        if idempotency_key:
            validate_header_value(idempotency_key, field_name="client_reference")
            headers["Idempotency-Key"] = idempotency_key
        return headers

    def _request(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
        idempotent: bool | None = None,
        reference_id: str | None = None,
    ) -> httpx.Response:
        headers = self._headers(idempotency_key=idempotency_key)
        secret = self._config.signing_secret
        if secret is not None:
            raw_body = (
                json.dumps(payload, separators=(",", ":")).encode("utf-8")
                if payload is not None
                else b""
            )

            def _signer(hdrs: dict[str, str]) -> dict[str, str]:
                hdrs["Wave-Signature"] = _sign_wave_request(raw_body, secret)
                return hdrs

            return self._http.request(
                method,
                path,
                headers=headers,
                content=raw_body if payload is not None or method == "POST" else None,
                idempotent=idempotent,
                reference_id=reference_id,
                header_signer=_signer,
            )
        return self._http.request(
            method,
            path,
            headers=headers,
            json=payload,
            content=b"" if payload is None and method == "POST" else None,
            idempotent=idempotent,
            reference_id=reference_id,
        )

    def create_checkout_session(
        self,
        amount: str,
        currency: str,
        *,
        client_reference: str | None = None,
        success_url: str | None = None,
        error_url: str | None = None,
        restrict_payer_mobile: str | None = None,
    ) -> WaveCheckoutSession:
        """Create a Wave checkout session."""
        validated_currency = validate_currency(currency)
        validated_amount = validate_amount(amount, currency=validated_currency)
        if success_url is not None:
            validate_callback_url(
                success_url, allow_localhost=self._config.allow_localhost
            )
        if error_url is not None:
            validate_callback_url(
                error_url, allow_localhost=self._config.allow_localhost
            )
        resolved_success = success_url or self._config.success_url
        resolved_error = error_url or self._config.error_url
        if not resolved_success or not resolved_error:
            raise ValueError(
                "success_url and error_url are required for Wave checkout sessions"
            )
        ref = client_reference or generate_reference_id()
        payload: dict[str, Any] = {
            "amount": validated_amount,
            "currency": validated_currency,
            "success_url": resolved_success,
            "error_url": resolved_error,
            "client_reference": ref,
        }
        if restrict_payer_mobile is not None:
            payload["restrict_payer_mobile"] = (
                f"+{normalise_msisdn(restrict_payer_mobile)}"
            )
        response = self._request(
            "POST",
            "/v1/checkout/sessions",
            payload=payload,
            idempotency_key=ref,
            idempotent=True,
            reference_id=ref,
        )
        return parse_model(response, WaveCheckoutSession, reference_id=ref)

    def get_checkout_session(self, session_id: str) -> WaveCheckoutSession:
        """Retrieve a Wave checkout session by ID."""
        encoded = encode_path_segment(session_id, field_name="session_id")
        response = self._request(
            "GET",
            f"/v1/checkout/sessions/{encoded}",
            reference_id=session_id,
        )
        return parse_model(response, WaveCheckoutSession, reference_id=session_id)

    def refund_checkout_session(self, session_id: str) -> dict[str, Any]:
        """Refund a completed Wave checkout session (``POST /v1/checkout/sessions/{id}/refund``)."""
        encoded = encode_path_segment(session_id, field_name="session_id")
        response = self._request(
            "POST",
            f"/v1/checkout/sessions/{encoded}/refund",
            idempotent=False,
            reference_id=session_id,
        )
        return _parse_optional_json_dict(response, reference_id=session_id)

    def expire_checkout_session(self, session_id: str) -> dict[str, Any]:
        """Expire an open Wave checkout session (``POST /v1/checkout/sessions/{id}/expire``)."""
        encoded = encode_path_segment(session_id, field_name="session_id")
        response = self._request(
            "POST",
            f"/v1/checkout/sessions/{encoded}/expire",
            idempotent=True,
            reference_id=session_id,
        )
        return _parse_optional_json_dict(response, reference_id=session_id)

    def search_checkout_sessions(
        self, client_reference: str
    ) -> list[WaveCheckoutSession]:
        """Search Wave checkout sessions by ``client_reference``."""
        encoded = _encode_wave_query_ref(client_reference)
        response = self._request(
            "GET",
            f"/v1/checkout/sessions/search?client_reference={encoded}",
            reference_id=client_reference,
        )
        res = parse_json_dict(response, reference_id=client_reference)
        return _parse_wave_search_results(
            res, WaveCheckoutSession, reference_id=client_reference
        )

    def create_payout(
        self,
        amount: str,
        currency: str,
        mobile: str,
        *,
        client_reference: str | None = None,
        name: str | None = None,
        payment_reason: str | None = None,
        national_id: str | None = None,
        aggregated_merchant_id: str | None = None,
    ) -> WavePayoutResponse:
        """Send a Wave payout to a subscriber mobile number."""
        validated_currency = validate_currency(currency)
        validated_amount = validate_amount(amount, currency=validated_currency)
        ref = client_reference or generate_reference_id()
        payload: dict[str, Any] = {
            "receive_amount": validated_amount,
            "currency": validated_currency,
            "mobile": f"+{normalise_msisdn(mobile)}",
            "client_reference": ref,
        }
        for key, val in (
            ("name", name),
            ("payment_reason", payment_reason),
            ("national_id", national_id),
            ("aggregated_merchant_id", aggregated_merchant_id),
        ):
            if val is not None:
                if not isinstance(val, str) or not val.strip():
                    raise ValueError(f"{key} must not be blank")
                payload[key] = val.strip()
        response = self._request(
            "POST",
            "/v1/payout",
            payload=payload,
            idempotency_key=ref,
            idempotent=True,
            reference_id=ref,
        )
        return parse_model(response, WavePayoutResponse, reference_id=ref)

    def get_payout(self, payout_id: str) -> WavePayoutResponse:
        """Retrieve a Wave payout status by ID."""
        encoded = encode_path_segment(payout_id, field_name="payout_id")
        response = self._request(
            "GET",
            f"/v1/payout/{encoded}",
            reference_id=payout_id,
        )
        return parse_model(response, WavePayoutResponse, reference_id=payout_id)

    def reverse_payout(self, payout_id: str) -> dict[str, Any]:
        """Reverse a Wave payout (``POST /v1/payout/{id}/reverse``)."""
        encoded = encode_path_segment(payout_id, field_name="payout_id")
        response = self._request(
            "POST",
            f"/v1/payout/{encoded}/reverse",
            idempotent=False,
            reference_id=payout_id,
        )
        return _parse_optional_json_dict(response, reference_id=payout_id)

    def search_payouts(self, client_reference: str) -> list[WavePayoutResponse]:
        """Search Wave payouts by ``client_reference``."""
        encoded = _encode_wave_query_ref(client_reference)
        response = self._request(
            "GET",
            f"/v1/payouts/search?client_reference={encoded}",
            reference_id=client_reference,
        )
        res = parse_json_dict(response, reference_id=client_reference)
        return _parse_wave_search_results(
            res, WavePayoutResponse, reference_id=client_reference
        )

    def get_balance(self) -> WaveBalanceResponse:
        """Retrieve the Wave merchant balance."""
        response = self._request("GET", "/v1/balance")
        return parse_model(response, WaveBalanceResponse)

    def verify_webhook(
        self,
        payload: bytes,
        signature_header: str,
        *,
        tolerance_seconds: int = 300,
        max_future_skew_seconds: float = _WAVE_DEFAULT_MAX_FUTURE_SKEW_SECONDS,
    ) -> None:
        """Verify a ``Wave-Signature`` header against raw request body bytes."""
        WebhookHandler.verify_timestamped_hmac_signature(
            payload,
            signature_header,
            self._config.webhook_secret or "",
            tolerance_seconds=tolerance_seconds,
            max_future_skew_seconds=max_future_skew_seconds,
            timestamp_separator="",
        )

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class AsyncWaveClient:
    """Asynchronous Wave Mobile Money client."""

    def __init__(
        self,
        config: WaveConfig,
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
            provider_name="Wave",
            allow_localhost=config.allow_localhost,
            tls=tls,
        )

    def _headers(self, *, idempotency_key: str | None = None) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self._config.api_key}",
            "Content-Type": "application/json",
        }
        if idempotency_key:
            validate_header_value(idempotency_key, field_name="client_reference")
            headers["Idempotency-Key"] = idempotency_key
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
        idempotent: bool | None = None,
        reference_id: str | None = None,
    ) -> httpx.Response:
        headers = self._headers(idempotency_key=idempotency_key)
        secret = self._config.signing_secret
        if secret is not None:
            raw_body = (
                json.dumps(payload, separators=(",", ":")).encode("utf-8")
                if payload is not None
                else b""
            )

            def _signer(hdrs: dict[str, str]) -> dict[str, str]:
                hdrs["Wave-Signature"] = _sign_wave_request(raw_body, secret)
                return hdrs

            return await self._http.request(
                method,
                path,
                headers=headers,
                content=raw_body if payload is not None or method == "POST" else None,
                idempotent=idempotent,
                reference_id=reference_id,
                header_signer=_signer,
            )
        return await self._http.request(
            method,
            path,
            headers=headers,
            json=payload,
            content=b"" if payload is None and method == "POST" else None,
            idempotent=idempotent,
            reference_id=reference_id,
        )

    async def create_checkout_session(
        self,
        amount: str,
        currency: str,
        *,
        client_reference: str | None = None,
        success_url: str | None = None,
        error_url: str | None = None,
        restrict_payer_mobile: str | None = None,
    ) -> WaveCheckoutSession:
        validated_currency = validate_currency(currency)
        validated_amount = validate_amount(amount, currency=validated_currency)
        if success_url is not None:
            validate_callback_url(
                success_url, allow_localhost=self._config.allow_localhost
            )
        if error_url is not None:
            validate_callback_url(
                error_url, allow_localhost=self._config.allow_localhost
            )
        resolved_success = success_url or self._config.success_url
        resolved_error = error_url or self._config.error_url
        if not resolved_success or not resolved_error:
            raise ValueError(
                "success_url and error_url are required for Wave checkout sessions"
            )
        ref = client_reference or generate_reference_id()
        payload: dict[str, Any] = {
            "amount": validated_amount,
            "currency": validated_currency,
            "success_url": resolved_success,
            "error_url": resolved_error,
            "client_reference": ref,
        }
        if restrict_payer_mobile is not None:
            payload["restrict_payer_mobile"] = (
                f"+{normalise_msisdn(restrict_payer_mobile)}"
            )
        response = await self._request(
            "POST",
            "/v1/checkout/sessions",
            payload=payload,
            idempotency_key=ref,
            idempotent=True,
            reference_id=ref,
        )
        return parse_model(response, WaveCheckoutSession, reference_id=ref)

    async def get_checkout_session(self, session_id: str) -> WaveCheckoutSession:
        encoded = encode_path_segment(session_id, field_name="session_id")
        response = await self._request(
            "GET",
            f"/v1/checkout/sessions/{encoded}",
            reference_id=session_id,
        )
        return parse_model(response, WaveCheckoutSession, reference_id=session_id)

    async def refund_checkout_session(self, session_id: str) -> dict[str, Any]:
        """Refund a completed Wave checkout session asynchronously."""
        encoded = encode_path_segment(session_id, field_name="session_id")
        response = await self._request(
            "POST",
            f"/v1/checkout/sessions/{encoded}/refund",
            idempotent=False,
            reference_id=session_id,
        )
        return _parse_optional_json_dict(response, reference_id=session_id)

    async def expire_checkout_session(self, session_id: str) -> dict[str, Any]:
        """Expire an open Wave checkout session asynchronously."""
        encoded = encode_path_segment(session_id, field_name="session_id")
        response = await self._request(
            "POST",
            f"/v1/checkout/sessions/{encoded}/expire",
            idempotent=True,
            reference_id=session_id,
        )
        return _parse_optional_json_dict(response, reference_id=session_id)

    async def search_checkout_sessions(
        self, client_reference: str
    ) -> list[WaveCheckoutSession]:
        """Search Wave checkout sessions by ``client_reference`` asynchronously."""
        encoded = _encode_wave_query_ref(client_reference)
        response = await self._request(
            "GET",
            f"/v1/checkout/sessions/search?client_reference={encoded}",
            reference_id=client_reference,
        )
        res = parse_json_dict(response, reference_id=client_reference)
        return _parse_wave_search_results(
            res, WaveCheckoutSession, reference_id=client_reference
        )

    async def create_payout(
        self,
        amount: str,
        currency: str,
        mobile: str,
        *,
        client_reference: str | None = None,
        name: str | None = None,
        payment_reason: str | None = None,
        national_id: str | None = None,
        aggregated_merchant_id: str | None = None,
    ) -> WavePayoutResponse:
        validated_currency = validate_currency(currency)
        validated_amount = validate_amount(amount, currency=validated_currency)
        ref = client_reference or generate_reference_id()
        payload: dict[str, Any] = {
            "receive_amount": validated_amount,
            "currency": validated_currency,
            "mobile": f"+{normalise_msisdn(mobile)}",
            "client_reference": ref,
        }
        for key, val in (
            ("name", name),
            ("payment_reason", payment_reason),
            ("national_id", national_id),
            ("aggregated_merchant_id", aggregated_merchant_id),
        ):
            if val is not None:
                if not isinstance(val, str) or not val.strip():
                    raise ValueError(f"{key} must not be blank")
                payload[key] = val.strip()
        response = await self._request(
            "POST",
            "/v1/payout",
            payload=payload,
            idempotency_key=ref,
            idempotent=True,
            reference_id=ref,
        )
        return parse_model(response, WavePayoutResponse, reference_id=ref)

    async def get_payout(self, payout_id: str) -> WavePayoutResponse:
        encoded = encode_path_segment(payout_id, field_name="payout_id")
        response = await self._request(
            "GET",
            f"/v1/payout/{encoded}",
            reference_id=payout_id,
        )
        return parse_model(response, WavePayoutResponse, reference_id=payout_id)

    async def reverse_payout(self, payout_id: str) -> dict[str, Any]:
        """Reverse a Wave payout asynchronously."""
        encoded = encode_path_segment(payout_id, field_name="payout_id")
        response = await self._request(
            "POST",
            f"/v1/payout/{encoded}/reverse",
            idempotent=False,
            reference_id=payout_id,
        )
        return _parse_optional_json_dict(response, reference_id=payout_id)

    async def search_payouts(self, client_reference: str) -> list[WavePayoutResponse]:
        """Search Wave payouts by ``client_reference`` asynchronously."""
        encoded = _encode_wave_query_ref(client_reference)
        response = await self._request(
            "GET",
            f"/v1/payouts/search?client_reference={encoded}",
            reference_id=client_reference,
        )
        res = parse_json_dict(response, reference_id=client_reference)
        return _parse_wave_search_results(
            res, WavePayoutResponse, reference_id=client_reference
        )

    async def get_balance(self) -> WaveBalanceResponse:
        response = await self._request("GET", "/v1/balance")
        return parse_model(response, WaveBalanceResponse)

    def verify_webhook(
        self,
        payload: bytes,
        signature_header: str,
        *,
        tolerance_seconds: int = 300,
        max_future_skew_seconds: float = _WAVE_DEFAULT_MAX_FUTURE_SKEW_SECONDS,
    ) -> None:
        """Verify a ``Wave-Signature`` header against raw request body bytes."""
        WebhookHandler.verify_timestamped_hmac_signature(
            payload,
            signature_header,
            self._config.webhook_secret or "",
            tolerance_seconds=tolerance_seconds,
            max_future_skew_seconds=max_future_skew_seconds,
            timestamp_separator="",
        )

    async def close(self) -> None:
        await self._http.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()


def _resolve_wave_client_reference(
    reference_id: str | None, external_id: str | None
) -> str:
    if reference_id is not None:
        return reference_id
    if external_id and external_id.strip():
        return external_id.strip()
    return generate_reference_id()


def _wave_finality(
    status: NormalizedStatus, source: ObservationSource
) -> StatusFinality:
    if status in (NormalizedStatus.INITIATED, NormalizedStatus.PENDING):
        return StatusFinality.NON_FINAL
    if status == NormalizedStatus.EXPIRED and source != ObservationSource.WEBHOOK:
        return StatusFinality.PROVISIONAL
    return StatusFinality.FINAL


def _map_wave_session_to_result(
    provider: str,
    session: WaveCheckoutSession,
    *,
    source: ObservationSource = ObservationSource.POLL,
) -> PaymentResult:
    status = _map_wave_session_status(session)
    raw_status = (
        session.checkout_status
        if status == NormalizedStatus.EXPIRED
        and session.checkout_status.strip().lower() == "expired"
        else (session.payment_status or session.checkout_status or None)
    )
    return PaymentResult(
        provider=provider,
        reference_id=session.id,
        status=status,
        amount=session.amount,
        currency=session.currency,
        external_id=session.client_reference,
        provider_transaction_id=session.transaction_id,
        checkout_url=session.wave_launch_url,
        reason=_extract_wave_error(session.last_payment_error),
        raw_status=raw_status,
        source=source,
        finality=_wave_finality(status, source),
        supports_status_polling=True,
        raw=session.model_dump(mode="json"),
    )


def _map_wave_payout_to_result(
    provider: str,
    payout: WavePayoutResponse,
    *,
    source: ObservationSource = ObservationSource.POLL,
) -> PaymentResult:
    status = _map_wave_status(payout.status)
    return PaymentResult(
        provider=provider,
        reference_id=payout.id,
        status=status,
        amount=payout.receive_amount,
        currency=payout.currency,
        external_id=payout.client_reference,
        provider_transaction_id=payout.transaction_id,
        reason=_extract_wave_error(payout.payout_error),
        raw_status=payout.status or None,
        source=source,
        finality=_wave_finality(status, source),
        supports_status_polling=True,
        raw=payout.model_dump(mode="json"),
    )


_WAVE_EVENT_STATUS_MAP: dict[str, NormalizedStatus] = {
    "checkout.session.completed": NormalizedStatus.SUCCEEDED,
    "checkout.session.expired": NormalizedStatus.EXPIRED,
    "checkout.session.payment_failed": NormalizedStatus.FAILED,
    "checkout.session.refunded": NormalizedStatus.REVERSED,
    "b2b.payment_received": NormalizedStatus.SUCCEEDED,
    "b2b.payment_failed": NormalizedStatus.FAILED,
    "merchant.payment_received": NormalizedStatus.SUCCEEDED,
    "payout.succeeded": NormalizedStatus.SUCCEEDED,
    "payout.completed": NormalizedStatus.SUCCEEDED,
    "payout.failed": NormalizedStatus.FAILED,
    "payout.reversed": NormalizedStatus.REVERSED,
}


def parse_wave_webhook(
    payload: dict[str, Any], *, reference_id: str | None = None
) -> PaymentResult:
    """Parse a Wave webhook event payload into a normalized ``PaymentResult``."""
    if not isinstance(payload, dict):
        raise WebhookVerificationError("Wave webhook payload must be a JSON object")
    event_type = str(payload.get("type") or "").strip().lower()
    data = payload.get("data")
    if not isinstance(data, dict):
        raise WebhookVerificationError("Wave webhook payload missing 'data' object")

    raw_payment_status = str(data.get("payment_status") or "").strip()
    raw_checkout_status = str(data.get("checkout_status") or "").strip()
    raw_payout_status = str(data.get("status") or "").strip()

    status: NormalizedStatus | None = None
    raw_status: str | None = None

    if raw_payment_status or raw_checkout_status:
        mapped_pay = (
            _map_wave_status(raw_payment_status)
            if raw_payment_status
            else NormalizedStatus.PENDING
        )
        if mapped_pay in (NormalizedStatus.SUCCEEDED, NormalizedStatus.REVERSED):
            status = mapped_pay
            raw_status = raw_payment_status
        elif raw_checkout_status.lower() == "expired":
            status = NormalizedStatus.EXPIRED
            raw_status = raw_checkout_status
        elif raw_payment_status:
            status = mapped_pay
            raw_status = raw_payment_status
        else:
            status = _map_wave_status(raw_checkout_status)
            raw_status = raw_checkout_status
    elif raw_payout_status:
        status = _map_wave_status(raw_payout_status)
        raw_status = raw_payout_status
    elif event_type in _WAVE_EVENT_STATUS_MAP:
        status = _WAVE_EVENT_STATUS_MAP[event_type]
        raw_status = event_type
    else:
        raise WebhookVerificationError(
            "Wave webhook payload missing recognizable status or event type"
        )

    raw_ref = (
        reference_id
        or data.get("id")
        or data.get("client_reference")
        or payload.get("id")
    )
    resolved_ref = str(raw_ref).strip() if raw_ref is not None else ""
    if not resolved_ref:
        raise WebhookVerificationError(
            "Wave webhook payload is missing a transaction identifier"
        )

    amount_val = data.get("amount")
    if amount_val is None:
        amount_val = data.get("receive_amount")
    amount = str(amount_val) if amount_val is not None else None
    currency_val = data.get("currency")
    currency = (
        str(currency_val).strip().upper()
        if isinstance(currency_val, str) and currency_val.strip()
        else None
    )
    client_ref = (
        str(data["client_reference"]).strip()
        if isinstance(data.get("client_reference"), str)
        and data["client_reference"].strip()
        else None
    )
    tx_id = (
        str(data["transaction_id"]).strip()
        if isinstance(data.get("transaction_id"), str)
        and data["transaction_id"].strip()
        else None
    )
    launch_url = (
        str(data["wave_launch_url"]).strip()
        if isinstance(data.get("wave_launch_url"), str)
        and data["wave_launch_url"].strip()
        else None
    )
    err_obj = data.get("last_payment_error") or data.get("payout_error")
    reason = _extract_wave_error(err_obj) if isinstance(err_obj, dict) else None

    return PaymentResult(
        provider="wave",
        reference_id=resolved_ref,
        status=status,
        amount=amount,
        currency=currency,
        external_id=client_ref,
        provider_transaction_id=tx_id,
        checkout_url=launch_url,
        reason=reason,
        raw_status=raw_status,
        source=ObservationSource.WEBHOOK,
        finality=_wave_finality(status, ObservationSource.WEBHOOK),
        supports_status_polling=True,
        raw=payload,
    )


def _validate_wave_lookup_ref(reference_id: str) -> str:
    if not isinstance(reference_id, str) or not reference_id.strip():
        raise ValueError("reference_id must be a non-empty string")
    return reference_id.strip()


class WaveProvider:
    """Synchronous unified provider adapter for Wave."""

    def __init__(self, client: WaveClient) -> None:
        self._client = client

    @property
    def name(self) -> str:
        return "wave"

    @property
    def capabilities(self) -> ProviderCapabilities:
        return _WAVE_CAPABILITIES

    def collect(self, request: PaymentRequest) -> PaymentResult:
        client_ref = _resolve_wave_client_reference(
            request.reference_id, request.external_id
        )
        session = self._client.create_checkout_session(
            amount=request.amount,
            currency=request.currency,
            client_reference=client_ref,
            success_url=request.callback_url,
            error_url=None,
        )
        return _map_wave_session_to_result(
            self.name, session, source=ObservationSource.INITIATION
        )

    def disburse(self, request: DisbursementRequest) -> PaymentResult:
        client_ref = _resolve_wave_client_reference(
            request.reference_id, request.external_id
        )
        payout = self._client.create_payout(
            amount=request.amount,
            currency=request.currency,
            mobile=request.payee_msisdn,
            client_reference=client_ref,
            payment_reason=request.payer_message or None,
        )
        return _map_wave_payout_to_result(
            self.name, payout, source=ObservationSource.INITIATION
        )

    def get_status(
        self, reference_id: str, *, kind: str = "collection"
    ) -> PaymentResult:
        validate_operation_kind(kind)
        cleaned = _validate_wave_lookup_ref(reference_id)
        if kind == "disbursement":
            if cleaned.startswith("pt-"):
                payout = self._client.get_payout(cleaned)
            else:
                payout_matches = self._client.search_payouts(cleaned)
                if not payout_matches:
                    raise ResourceNotFoundError(
                        f"Wave payout not found for client_reference: {cleaned}",
                        reference_id=cleaned,
                        status_code=404,
                        provider=self.name,
                    )
                payout = payout_matches[0]
            return _map_wave_payout_to_result(
                self.name, payout, source=ObservationSource.POLL
            )
        if cleaned.startswith("cos-"):
            session = self._client.get_checkout_session(cleaned)
        else:
            session_matches = self._client.search_checkout_sessions(cleaned)
            if not session_matches:
                raise ResourceNotFoundError(
                    f"Wave checkout session not found for client_reference: {cleaned}",
                    reference_id=cleaned,
                    status_code=404,
                    provider=self.name,
                )
            session = session_matches[0]
        return _map_wave_session_to_result(
            self.name, session, source=ObservationSource.POLL
        )

    def get_balance(
        self, *, kind: str = "collection", currency: str | None = None
    ) -> BalanceResult:
        del currency
        validate_operation_kind(kind)
        balance = self._client.get_balance()
        return BalanceResult(
            provider=self.name,
            available_balance=balance.amount,
            currency=balance.currency,
            raw=balance.model_dump(mode="json"),
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class AsyncWaveProvider:
    """Asynchronous unified provider adapter for Wave."""

    def __init__(self, client: AsyncWaveClient) -> None:
        self._client = client

    @property
    def name(self) -> str:
        return "wave"

    @property
    def capabilities(self) -> ProviderCapabilities:
        return _WAVE_CAPABILITIES

    async def collect(self, request: PaymentRequest) -> PaymentResult:
        client_ref = _resolve_wave_client_reference(
            request.reference_id, request.external_id
        )
        session = await self._client.create_checkout_session(
            amount=request.amount,
            currency=request.currency,
            client_reference=client_ref,
            success_url=request.callback_url,
            error_url=None,
        )
        return _map_wave_session_to_result(
            self.name, session, source=ObservationSource.INITIATION
        )

    async def disburse(self, request: DisbursementRequest) -> PaymentResult:
        client_ref = _resolve_wave_client_reference(
            request.reference_id, request.external_id
        )
        payout = await self._client.create_payout(
            amount=request.amount,
            currency=request.currency,
            mobile=request.payee_msisdn,
            client_reference=client_ref,
            payment_reason=request.payer_message or None,
        )
        return _map_wave_payout_to_result(
            self.name, payout, source=ObservationSource.INITIATION
        )

    async def get_status(
        self, reference_id: str, *, kind: str = "collection"
    ) -> PaymentResult:
        validate_operation_kind(kind)
        cleaned = _validate_wave_lookup_ref(reference_id)
        if kind == "disbursement":
            if cleaned.startswith("pt-"):
                payout = await self._client.get_payout(cleaned)
            else:
                payout_matches = await self._client.search_payouts(cleaned)
                if not payout_matches:
                    raise ResourceNotFoundError(
                        f"Wave payout not found for client_reference: {cleaned}",
                        reference_id=cleaned,
                        status_code=404,
                        provider=self.name,
                    )
                payout = payout_matches[0]
            return _map_wave_payout_to_result(
                self.name, payout, source=ObservationSource.POLL
            )
        if cleaned.startswith("cos-"):
            session = await self._client.get_checkout_session(cleaned)
        else:
            session_matches = await self._client.search_checkout_sessions(cleaned)
            if not session_matches:
                raise ResourceNotFoundError(
                    f"Wave checkout session not found for client_reference: {cleaned}",
                    reference_id=cleaned,
                    status_code=404,
                    provider=self.name,
                )
            session = session_matches[0]
        return _map_wave_session_to_result(
            self.name, session, source=ObservationSource.POLL
        )

    async def get_balance(
        self, *, kind: str = "collection", currency: str | None = None
    ) -> BalanceResult:
        del currency
        validate_operation_kind(kind)
        balance = await self._client.get_balance()
        return BalanceResult(
            provider=self.name,
            available_balance=balance.amount,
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
