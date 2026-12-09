from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

import pytest
from pytest_httpx import HTTPXMock

from py_momo_sdk import (
    AsyncDalloPayClient,
    AsyncDalloPayProvider,
    AsyncPaymentRouter,
    AuthenticationError,
    ConflictError,
    DalloPayClient,
    DalloPayConfig,
    DalloPayPaymentIntent,
    DalloPayProvider,
    DisbursementRequest,
    NormalizedStatus,
    ObservationSource,
    PaymentRequest,
    PaymentRouter,
    PyMomoSDKError,
    StatusFinality,
    WebhookVerificationError,
    async_wait_for_settlement,
    parse_dallopay_webhook,
    parse_webhook,
    wait_for_settlement,
)
from py_momo_sdk.telemetry import RequestTelemetryEvent, WebhookTelemetryEvent

BASE = "https://dallopay.com"
SANDBOX_KEY = "pp_sk_sandbox_" + "a1" * 32
LIVE_KEY = "pp_live_" + "b2" * 32
WEBHOOK_SECRET = "c3" * 32
INTENT_ID = "6f1c2b9e-4d3a-4f5b-8c7d-1e2f3a4b5c6d"
SUCCESS_URL = "https://shop.example.com/orders/1001/paid"
CANCEL_URL = "https://shop.example.com/orders/1001/cancelled"


def _config(**overrides: Any) -> DalloPayConfig:
    values: dict[str, Any] = {
        "secret_key": SANDBOX_KEY,
        "webhook_secret": WEBHOOK_SECRET,
        "success_url": SUCCESS_URL,
        "cancel_url": CANCEL_URL,
    }
    values.update(overrides)
    return DalloPayConfig(**values)


def _intent(
    status: str = "AWAITING_PAYMENT",
    *,
    amount: str = "1500000",
    asset: str = "tUSDT",
    network: str = "base-sepolia-tusdt",
    mode: str = "sandbox",
    reference: str = "order-1001",
) -> dict[str, Any]:
    return {
        "paymentIntentId": INTENT_ID,
        "checkoutUrl": f"{BASE}/checkout/{INTENT_ID}",
        "status": status,
        "expiresAt": 1_765_000_000_000,
        "amount": amount,
        "asset": asset,
        "network": network,
        "recipient": "0x" + "4" * 40,
        "externalReference": reference,
        "mode": mode,
        "fee": None,
    }


def _sign(raw: bytes, secret: str = WEBHOOK_SECRET, ts: int | None = None) -> str:
    stamp = int(time.time()) if ts is None else ts
    digest = hmac.new(
        secret.encode("utf-8"), str(stamp).encode() + b"." + raw, hashlib.sha256
    ).hexdigest()
    return f"t={stamp},v1={digest}"


def _event(event_type: str, status: str, *, amount: str = "1500000") -> bytes:
    return json.dumps(
        {
            "id": "9a8b7c6d5e4f30211203948576abcdef",
            "type": event_type,
            "merchantId": "m-1",
            "revision": 2,
            "createdAt": 1_765_000_100_000,
            "data": {
                "id": INTENT_ID,
                "merchantId": "m-1",
                "status": status,
                "amount": amount,
                "asset": "USDC",
                "network": "base-usdc",
                "externalReference": "order-1001",
                "mode": "live",
                "fee": None,
            },
        },
        separators=(",", ":"),
    ).encode()


# ---------------------------------------------------------------- configuration


def test_config_defaults_follow_key_mode() -> None:
    sandbox = _config()
    assert sandbox.is_live is False
    assert sandbox.resolved_asset_id == "base-sepolia-tusdt"
    assert sandbox.allow_localhost is True

    live = _config(secret_key=LIVE_KEY)
    assert live.is_live is True
    assert live.resolved_asset_id == "base:usdc"
    assert live.allow_localhost is False


@pytest.mark.parametrize(
    "overrides",
    [
        {"secret_key": "sk_test_" + "a" * 64},
        {"secret_key": "pp_sk_sandbox_" + "A1" * 32},
        {"secret_key": "pp_live_short"},
        {"secret_key": "   "},
        {"environment": "sandbox", "secret_key": LIVE_KEY},
        {"environment": "production"},
        {"environment": "staging"},
        {"asset_id": "base:usdc"},
        {"asset_id": "ethereum:usdt"},
        {"secret_key": LIVE_KEY, "asset_id": "base-sepolia-tusdt"},
        {"success_url": "http://shop.example.com/paid"},
        {"success_url": "http://localhost:8000/paid"},
        {"cancel_url": "https://user:pw@shop.example.com/x"},
        {"webhook_secret": "too-short"},
    ],
)
def test_config_rejects_values_the_api_refuses(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        _config(**overrides)


def test_config_rejects_plain_http_base_url() -> None:
    with pytest.raises(PyMomoSDKError, match="HTTPS"):
        _config(secret_key=LIVE_KEY, base_url="http://dallopay.com")


def test_config_repr_redacts_credentials() -> None:
    cfg = _config(secret_key=LIVE_KEY)
    for text in (repr(cfg), str(cfg)):
        assert LIVE_KEY not in text
        assert WEBHOOK_SECRET not in text
        assert "<redacted>" in text


# ---------------------------------------------------------------- client: create


def test_create_payment_intent_sends_the_api_request(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE}/v1/payment-intents",
        json=_intent(),
        status_code=201,
    )
    with DalloPayClient(_config()) as client:
        intent = client.create_payment_intent(
            "1500000",
            external_reference="order-1001",
            metadata={"cart": "c-77"},
        )

    assert isinstance(intent, DalloPayPaymentIntent)
    assert intent.payment_intent_id == INTENT_ID
    assert intent.checkout_url == f"{BASE}/checkout/{INTENT_ID}"
    assert intent.status == "AWAITING_PAYMENT"
    assert intent.mode == "sandbox"

    request = httpx_mock.get_requests()[0]
    assert request.headers["Authorization"] == f"Bearer {SANDBOX_KEY}"
    assert request.headers["Idempotency-Key"] == "order-1001"
    assert request.headers["Content-Type"] == "application/json"
    # DalloPay refuses server API calls that carry a browser Origin or Cookie.
    assert "origin" not in request.headers
    assert "cookie" not in request.headers
    assert json.loads(request.content) == {
        "amount": "1500000",
        "assetId": "base-sepolia-tusdt",
        "externalReference": "order-1001",
        "successUrl": SUCCESS_URL,
        "cancelUrl": CANCEL_URL,
        "metadata": {"cart": "c-77"},
    }


def test_live_key_uses_base_usdc(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE}/v1/payment-intents",
        json=_intent(asset="USDC", network="base-usdc", mode="live"),
        status_code=201,
    )
    with DalloPayClient(_config(secret_key=LIVE_KEY)) as client:
        intent = client.create_payment_intent("1000000", external_reference="o-9")
    assert intent.mode == "live"
    body = json.loads(httpx_mock.get_requests()[0].content)
    assert body["assetId"] == "base:usdc"


def test_idempotency_key_is_derived_from_short_references(
    httpx_mock: HTTPXMock,
) -> None:
    for _ in range(2):
        httpx_mock.add_response(
            method="POST",
            url=f"{BASE}/v1/payment-intents",
            json=_intent(reference="A1"),
            status_code=200,
        )
    with DalloPayClient(_config()) as client:
        client.create_payment_intent("1000000", external_reference="A1")
        client.create_payment_intent("1000000", external_reference="A1")
    keys = [r.headers["Idempotency-Key"] for r in httpx_mock.get_requests()]
    assert keys[0] == keys[1]
    assert keys[0].startswith("dp-") and 8 <= len(keys[0]) <= 128


def test_transient_failure_retries_with_the_same_idempotency_key(
    httpx_mock: HTTPXMock,
) -> None:
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE}/v1/payment-intents",
        json={"error": {"code": "INTERNAL"}},
        status_code=503,
    )
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE}/v1/payment-intents",
        json=_intent(),
        status_code=201,
    )
    with DalloPayClient(_config(max_retries=1, retry_backoff=0.01)) as client:
        intent = client.create_payment_intent(
            "1500000", external_reference="order-1001"
        )
    assert intent.payment_intent_id == INTENT_ID
    keys = {r.headers["Idempotency-Key"] for r in httpx_mock.get_requests()}
    assert keys == {"order-1001"}


@pytest.mark.parametrize(
    ("amount", "kwargs"),
    [
        ("1.5", {}),
        ("0", {}),
        ("01", {}),
        ("1000000", {"external_reference": ""}),
        ("1000000", {"external_reference": "x" * 129}),
        ("1000000", {"asset_id": "base:usdc"}),
        ("1000000", {"metadata": {f"k{i}": "v" for i in range(11)}}),
        ("1000000", {"metadata": {"bad key": "v"}}),
        ("1000000", {"metadata": {"k": "v" * 201}}),
        ("1000000", {"idempotency_key": "short"}),
        ("1000000", {"success_url": "https://localhost/paid"}),
    ],
)
def test_create_payment_intent_validates_before_sending(
    amount: str, kwargs: dict[str, Any]
) -> None:
    with DalloPayClient(_config()) as client, pytest.raises(ValueError):
        client.create_payment_intent(amount, **kwargs)


def test_return_urls_are_required() -> None:
    with (
        DalloPayClient(_config(success_url=None, cancel_url=None)) as client,
        pytest.raises(ValueError, match="success_url and cancel_url"),
    ):
        client.create_payment_intent("1000000", external_reference="order-1")


# ---------------------------------------------------------------- client: read


def test_get_payment_intent(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE}/v1/payment-intents/{INTENT_ID}",
        json=_intent("CONFIRMING"),
    )
    with DalloPayClient(_config()) as client:
        intent = client.get_payment_intent(INTENT_ID)
    assert intent.status == "CONFIRMING"
    request = httpx_mock.get_requests()[0]
    assert "Idempotency-Key" not in request.headers


@pytest.mark.parametrize("bad", ["", "order-1001", INTENT_ID.upper(), "../x" * 9])
def test_get_payment_intent_rejects_non_intent_ids(bad: str) -> None:
    with DalloPayClient(_config()) as client, pytest.raises(ValueError):
        client.get_payment_intent(bad)


def test_unexpected_status_is_a_malformed_response(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE}/v1/payment-intents/{INTENT_ID}",
        json=_intent("PAID"),
    )
    with DalloPayClient(_config()) as client, pytest.raises(PyMomoSDKError):
        client.get_payment_intent(INTENT_ID)


# ---------------------------------------------------------------- transport safety


def test_api_error_codes_map_to_typed_exceptions(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE}/v1/payment-intents/{INTENT_ID}",
        json={"error": {"code": "INVALID_API_KEY"}},
        status_code=401,
    )
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE}/v1/payment-intents",
        json={"error": {"code": "IDEMPOTENCY_CONFLICT"}},
        status_code=409,
    )
    with DalloPayClient(_config()) as client:
        with pytest.raises(AuthenticationError) as auth_exc:
            client.get_payment_intent(INTENT_ID)
        with pytest.raises(ConflictError) as conflict_exc:
            client.create_payment_intent("1000000", external_reference="order-1001")
    assert auth_exc.value.error_code == "INVALID_API_KEY"
    assert conflict_exc.value.error_code == "IDEMPOTENCY_CONFLICT"
    for exc in (auth_exc.value, conflict_exc.value):
        assert SANDBOX_KEY not in str(exc)
        assert SANDBOX_KEY not in repr(exc)


def test_redirects_are_not_followed(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE}/v1/payment-intents/{INTENT_ID}",
        status_code=302,
        headers={"Location": "https://attacker.example.net/steal"},
    )
    with DalloPayClient(_config()) as client, pytest.raises(PyMomoSDKError) as exc:
        client.get_payment_intent(INTENT_ID)
    assert exc.value.status_code == 302
    assert len(httpx_mock.get_requests()) == 1


def test_response_size_is_bounded(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE}/v1/payment-intents/{INTENT_ID}",
        json={**_intent(), "padding": "x" * 4096},
    )
    with (
        DalloPayClient(_config(), max_response_bytes=1024) as client,
        pytest.raises(PyMomoSDKError, match="maximum allowed size"),
    ):
        client.get_payment_intent(INTENT_ID)


class _RecordingTelemetry:
    def __init__(self) -> None:
        self.requests: list[RequestTelemetryEvent] = []
        self.webhooks: list[WebhookTelemetryEvent] = []

    def on_request(self, event: RequestTelemetryEvent) -> None:
        self.requests.append(event)

    def on_webhook(self, event: WebhookTelemetryEvent) -> None:
        self.webhooks.append(event)


def test_telemetry_hook_receives_sanitized_events(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE}/v1/payment-intents",
        json=_intent(),
        status_code=201,
    )
    hook = _RecordingTelemetry()
    with DalloPayClient(_config(telemetry=hook)) as client:
        client.create_payment_intent("1500000", external_reference="order-1001")
    assert len(hook.requests) == 1
    event = hook.requests[0]
    assert event.method == "POST"
    assert event.path == "/v1/payment-intents"
    assert event.status_code == 201
    assert SANDBOX_KEY not in repr(event)


# ---------------------------------------------------------------- webhooks


def test_verify_webhook_accepts_dallopay_signatures() -> None:
    raw = _event("payment.succeeded", "SUCCEEDED")
    with DalloPayClient(_config()) as client:
        client.verify_webhook(raw, _sign(raw))
        event = client.construct_webhook_event(raw, _sign(raw))
    assert event.type == "payment.succeeded"
    assert event.revision == 2
    assert event.data["id"] == INTENT_ID


@pytest.mark.parametrize(
    "header_for",
    [
        lambda raw: _sign(raw + b" "),
        lambda raw: _sign(raw, secret="d4" * 32),
        lambda raw: _sign(raw, ts=int(time.time()) - 301),
        lambda raw: _sign(raw).replace("v1=", "v0="),
        lambda raw: "",
    ],
)
def test_verify_webhook_rejects_tampering(header_for: Any) -> None:
    raw = _event("payment.succeeded", "SUCCEEDED")
    with DalloPayClient(_config()) as client, pytest.raises(WebhookVerificationError):
        client.verify_webhook(raw, header_for(raw))


def test_construct_webhook_event_rejects_unknown_event_types() -> None:
    raw = _event("payment.disputed", "SUCCEEDED")
    with DalloPayClient(_config()) as client, pytest.raises(WebhookVerificationError):
        client.construct_webhook_event(raw, _sign(raw))


def test_verify_webhook_requires_configured_secret() -> None:
    raw = _event("payment.succeeded", "SUCCEEDED")
    with (
        DalloPayClient(_config(webhook_secret=None)) as client,
        pytest.raises(WebhookVerificationError),
    ):
        client.verify_webhook(raw, _sign(raw))


@pytest.mark.parametrize(
    ("event_type", "status", "expected", "finality"),
    [
        ("payment.created", "AWAITING_PAYMENT", "INITIATED", "non_final"),
        ("payment.processing", "CONFIRMING", "PENDING", "non_final"),
        ("payment.succeeded", "SUCCEEDED", "SUCCEEDED", "final"),
        ("payment.failed", "FAILED", "FAILED", "provisional"),
        ("payment.failed", "CANCELLED", "FAILED", "final"),
        ("payment.failed", "EXPIRED", "EXPIRED", "provisional"),
        ("payment.refunded", "REFUNDED", "REVERSED", "final"),
    ],
)
def test_parse_dallopay_webhook(
    event_type: str, status: str, expected: str, finality: str
) -> None:
    result = parse_dallopay_webhook(json.loads(_event(event_type, status)))
    assert result.provider == "dallopay"
    assert result.reference_id == INTENT_ID
    assert result.status == NormalizedStatus(expected)
    assert result.finality == StatusFinality(finality)
    assert result.source == ObservationSource.WEBHOOK
    assert result.raw_status == status
    assert result.amount == "1.50"
    assert result.currency == "USDC"
    assert result.external_id == "order-1001"


def test_parse_dallopay_webhook_rejects_escrow_and_malformed_events() -> None:
    escrow = json.loads(_event("escrow.funded", "FUNDED"))
    with pytest.raises(WebhookVerificationError):
        parse_dallopay_webhook(escrow)
    missing = json.loads(_event("payment.succeeded", "SUCCEEDED"))
    missing["data"]["id"] = ""
    with pytest.raises(WebhookVerificationError):
        parse_dallopay_webhook(missing)
    unknown = json.loads(_event("payment.succeeded", "PAID"))
    with pytest.raises(WebhookVerificationError):
        parse_dallopay_webhook(unknown)


def test_router_parse_webhook_supports_dallopay() -> None:
    raw = _event("payment.succeeded", "SUCCEEDED", amount="2500000")
    result = parse_webhook("dallopay", raw)
    assert result.status == NormalizedStatus.SUCCEEDED
    assert result.amount == "2.50"
    with PaymentRouter([DalloPayProvider(DalloPayClient(_config()))]) as router:
        routed = router.parse_webhook("dallopay", raw)
    assert routed.reference_id == INTENT_ID


# ---------------------------------------------------------------- provider


def _payment_request(**overrides: Any) -> PaymentRequest:
    values: dict[str, Any] = {
        "amount": "1.50",
        "currency": "USD",
        "payer_msisdn": "256772123456",
        "external_id": "order-1001",
    }
    values.update(overrides)
    return PaymentRequest(**values)


def test_provider_collect_converts_usd_to_base_units(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE}/v1/payment-intents",
        json=_intent(),
        status_code=201,
    )
    with DalloPayProvider(DalloPayClient(_config())) as provider:
        assert provider.name == "dallopay"
        assert provider.capabilities.currencies == ("USD",)
        assert provider.capabilities.supports_disbursement is False
        result = provider.collect(_payment_request())

    body = json.loads(httpx_mock.get_requests()[0].content)
    assert body["amount"] == "1500000"
    assert body["externalReference"] == "order-1001"
    assert result.status == NormalizedStatus.INITIATED
    assert result.source == ObservationSource.INITIATION
    assert result.finality == StatusFinality.NON_FINAL
    assert result.reference_id == INTENT_ID
    assert result.checkout_url == f"{BASE}/checkout/{INTENT_ID}"
    assert result.amount == "1.50"
    assert result.currency == "tUSDT"
    assert result.raw["paymentIntentId"] == INTENT_ID


def test_provider_collect_uses_callback_url_as_success_url(
    httpx_mock: HTTPXMock,
) -> None:
    httpx_mock.add_response(
        method="POST", url=f"{BASE}/v1/payment-intents", json=_intent()
    )
    override = "https://shop.example.com/thanks"
    with DalloPayProvider(DalloPayClient(_config())) as provider:
        provider.collect(_payment_request(callback_url=override))
    body = json.loads(httpx_mock.get_requests()[0].content)
    assert body["successUrl"] == override
    assert body["cancelUrl"] == CANCEL_URL


def test_provider_collect_rejects_non_usd() -> None:
    with (
        DalloPayProvider(DalloPayClient(_config())) as provider,
        pytest.raises(ValueError, match="USD"),
    ):
        provider.collect(_payment_request(currency="UGX", amount="1500"))


@pytest.mark.parametrize(
    ("status", "expected", "finality"),
    [
        ("CREATED", "INITIATED", "non_final"),
        ("AWAITING_PAYMENT", "INITIATED", "non_final"),
        ("PROCESSING", "PENDING", "non_final"),
        ("CONFIRMING", "PENDING", "non_final"),
        ("SUCCEEDED", "SUCCEEDED", "final"),
        ("FAILED", "FAILED", "provisional"),
        ("CANCELLED", "FAILED", "final"),
        ("EXPIRED", "EXPIRED", "provisional"),
        ("REFUNDED", "REVERSED", "final"),
    ],
)
def test_provider_get_status_maps_every_api_status(
    httpx_mock: HTTPXMock, status: str, expected: str, finality: str
) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE}/v1/payment-intents/{INTENT_ID}",
        json=_intent(status),
    )
    with DalloPayProvider(DalloPayClient(_config())) as provider:
        result = provider.get_status(INTENT_ID)
    assert result.status == NormalizedStatus(expected)
    assert result.finality == StatusFinality(finality)
    assert result.source == ObservationSource.POLL
    assert result.raw_status == status


def test_provider_unsupported_operations() -> None:
    with DalloPayProvider(DalloPayClient(_config())) as provider:
        with pytest.raises(NotImplementedError):
            provider.disburse(
                DisbursementRequest(
                    amount="1.00", currency="USD", payee_msisdn="256772123456"
                )
            )
        with pytest.raises(NotImplementedError):
            provider.get_status(INTENT_ID, kind="disbursement")
        with pytest.raises(NotImplementedError):
            provider.get_balance()


def test_wait_for_settlement_polls_until_succeeded(httpx_mock: HTTPXMock) -> None:
    for status in ("AWAITING_PAYMENT", "CONFIRMING", "SUCCEEDED"):
        httpx_mock.add_response(
            method="GET",
            url=f"{BASE}/v1/payment-intents/{INTENT_ID}",
            json=_intent(status),
        )
    with DalloPayProvider(DalloPayClient(_config())) as provider:
        settled = wait_for_settlement(
            lambda: provider.get_status(INTENT_ID),
            timeout=30,
            interval=0.01,
            sleep_fn=lambda _seconds: None,
            raise_on_failed=True,
            reference_id=INTENT_ID,
        )
    assert settled.status == NormalizedStatus.SUCCEEDED
    assert len(httpx_mock.get_requests()) == 3


def test_payment_router_routes_usd_collections_to_dallopay(
    httpx_mock: HTTPXMock,
) -> None:
    httpx_mock.add_response(
        method="POST", url=f"{BASE}/v1/payment-intents", json=_intent()
    )
    with PaymentRouter(
        [DalloPayProvider(DalloPayClient(_config()))],
        default_provider="dallopay",
    ) as router:
        result = router.collect(_payment_request(), provider="dallopay")
    assert result.provider == "dallopay"
    assert result.checkout_url is not None


# ---------------------------------------------------------------- async


async def test_async_client_and_provider(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE}/v1/payment-intents",
        json=_intent(),
        status_code=201,
    )
    for status in ("PROCESSING", "SUCCEEDED"):
        httpx_mock.add_response(
            method="GET",
            url=f"{BASE}/v1/payment-intents/{INTENT_ID}",
            json=_intent(status),
        )

    async def _no_sleep(_seconds: float) -> None:
        return None

    async with AsyncDalloPayProvider(AsyncDalloPayClient(_config())) as provider:
        created = await provider.collect(_payment_request())
        assert created.status == NormalizedStatus.INITIATED
        settled = await async_wait_for_settlement(
            lambda: provider.get_status(created.reference_id),
            timeout=30,
            interval=0.01,
            sleep_fn=_no_sleep,
        )
    assert settled.status == NormalizedStatus.SUCCEEDED
    assert httpx_mock.get_requests()[0].headers["Idempotency-Key"] == "order-1001"


async def test_async_client_webhook_and_errors(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE}/v1/payment-intents/{INTENT_ID}",
        json={"error": {"code": "PAYMENT_NOT_FOUND"}},
        status_code=404,
    )
    raw = _event("payment.succeeded", "SUCCEEDED")
    async with AsyncDalloPayClient(_config()) as client:
        event = client.construct_webhook_event(raw, _sign(raw))
        assert event.type == "payment.succeeded"
        with pytest.raises(PyMomoSDKError) as exc:
            await client.get_payment_intent(INTENT_ID)
    assert exc.value.error_code == "PAYMENT_NOT_FOUND"


async def test_async_router(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="POST", url=f"{BASE}/v1/payment-intents", json=_intent()
    )
    async with AsyncPaymentRouter(
        [AsyncDalloPayProvider(AsyncDalloPayClient(_config()))]
    ) as router:
        result = await router.collect(_payment_request(), provider="dallopay")
    assert result.provider == "dallopay"
    with pytest.raises(NotImplementedError):
        await AsyncDalloPayProvider(AsyncDalloPayClient(_config())).get_balance()
