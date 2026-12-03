# Resilience and observability

Py MoMo SDK provides bounded idempotent retries, streaming response caps, HTTP redirect rejection, settlement polling, carrier detection, telemetry hooks, framework webhook verifiers, and a local mock gateway for reliable operations and CI testing.

## Idempotent retries and rate limits

Configure `max_retries` and `retry_backoff` on `PyMomoSDKConfig` (or any provider config) to automatically retry transient `429`, `502`, `503`, `504`, timeout, and connection failures with exponential backoff, `secrets`-based jitter, and clamped `Retry-After` handling (numeric seconds and HTTP-date headers, clamped to `30s` max).

To prevent duplicate charges, retries are restricted to safe `GET`, `HEAD`, and `OPTIONS` calls, OAuth token acquisitions, and `POST` write requests where the caller supplies an explicit idempotency key (`reference_id` / `X-Reference-Id` or `Idempotency-Key`). Auto-generated write references are never silently retried on ambiguous failures:

```python
from py_momo_sdk import ProductConfig, PyMomoSDK, PyMomoSDKConfig

config = PyMomoSDKConfig(
    environment="sandbox",
    max_retries=2,
    retry_backoff=0.5,
    collection=ProductConfig(
        subscription_key="your-subscription-key",
        api_user="550e8400-e29b-41d4-a716-446655440000",
        api_key="your-api-key",
    ),
)
```

## Response size bounds and redirect protection

Every synchronous and asynchronous HTTP client streams responses in chunks and enforces `max_response_bytes` (default `1_048_576` bytes / `1 MiB`) on both `Content-Length` headers and chunked streams without `Content-Length`, preventing memory exhaustion from oversized upstream responses.

All clients disable automatic HTTP redirects (`follow_redirects=False`) and reject `3xx` responses with `PyMomoSDKError`, preventing credential or authorization-header leakage to untrusted redirect targets:

```python
with PyMomoSDK(config, max_response_bytes=524_288) as client:
    balance = client.collection.get_balance()
    print(balance.available_balance)
```

## Transport security, mTLS, and post-quantum TLS readiness

Every SDK HTTP client builds a hardened `ssl.SSLContext` via `build_ssl_context()` enforcing TLS 1.2 minimum (or strict TLS 1.3), strict certificate and hostname verification, `OP_NO_COMPRESSION`, and forward-secret AEAD ciphers for TLS 1.2 while preserving TLS 1.3 suites such as `TLS_AES_256_GCM_SHA384`.

Pass `TlsConfig` to enforce TLS 1.3 or configure mTLS client certificates for enterprise gateway endpoints, and call `get_tls_security_info()` to verify whether your Python runtime is linked against OpenSSL 3.5+ with hybrid post-quantum `X25519MLKEM768` TLS key exchange:

```python
from py_momo_sdk import PyMomoSDK, TlsConfig, get_tls_security_info

tls_info = get_tls_security_info()
print(tls_info.openssl_version, tls_info.supports_hybrid_pqc_tls)

tls_cfg = TlsConfig(minimum_version="TLSv1.3")
with PyMomoSDK(config, tls=tls_cfg) as client:
    balance = client.collection.get_balance()
    print(balance.available_balance)
```

## Authenticated encryption at rest and post-quantum envelopes

Install the optional cryptography extra (`pip install "py-momo-sdk[pqc]"`) to protect sensitive payment artifacts at rest and across internal services using AES-256-GCM and NIST post-quantum algorithms (ML-KEM-768/1024 and ML-DSA-65/87). All envelopes and signatures are wire-compatible with `js-momo-sdk`.

### Encrypting Orange Money context stores with AES-256-GCM

Wrap any `OrangePaymentContextStore` (Redis, PostgreSQL, or in-memory) with `EncryptedOrangeContextStore` so `notif_token` values are encrypted with AES-256-GCM and bound to their `pay_token` via AAD. Pass `previous_keys` for zero-downtime key rotation:

```python
from py_momo_sdk import (
    EncryptedOrangeContextStore,
    OrangeMoneyClient,
    OrangeMoneyConfig,
    generate_aes256_key,
)

primary_key = generate_aes256_key()
previous_key = generate_aes256_key()

encrypted_store = EncryptedOrangeContextStore(
    inner=your_redis_or_db_context_store,
    key=primary_key,
    key_id="orange-v2",
    previous_keys={"orange-v1": previous_key},
)

client = OrangeMoneyClient(
    OrangeMoneyConfig(
        client_id="your-client-id",
        client_secret="your-client-secret",
        merchant_key="your-merchant-key",
    ),
    context_store=encrypted_store,
)
```

### Post-quantum ML-KEM envelope encryption

Use `generate_ml_kem_keypair()`, `seal_pqc_envelope()`, and `open_pqc_envelope()` for ML-KEM-768 or ML-KEM-1024 key encapsulation paired with HKDF-SHA256 and AES-256-GCM:

```python
from py_momo_sdk import (
    generate_ml_kem_keypair,
    open_pqc_envelope,
    seal_pqc_envelope,
)

recipient = generate_ml_kem_keypair("ML-KEM-768", key_id="ledger-2026")
envelope = seal_pqc_envelope(
    b'{"order_id":"ord-100","amount":"5000","currency":"UGX"}',
    recipient.public_key_pem,
    aad=b"tenant:acme",
    key_id=recipient.key_id,
)
plaintext = open_pqc_envelope(
    envelope.to_json(),
    recipient.private_key_pem,
    aad=b"tenant:acme",
)
```

## Settlement polling helpers

Use `wait_for_settlement()` and `async_wait_for_settlement()` (exported from top-level `py_momo_sdk`) to poll until a transaction leaves the pending state with bounded exponential backoff and jitter. Pass `raise_on_failed=True` to convert settled `FAILED` outcomes directly into `TransactionFailedError`:

```python
from py_momo_sdk import wait_for_settlement

settled = wait_for_settlement(
    lambda: client.collection.get_payment_status(reference_id),
    timeout=60.0,
    interval=2.0,
    backoff=1.5,
    raise_on_failed=True,
)
print(settled.status)
```

## Structured telemetry hooks

Implement `TelemetryHook` and pass it to `PyMomoSDKConfig(telemetry=...)`, `AirtelConfig(telemetry=...)`, or any provider config (`WaveConfig`, `MpesaConfig`, `PaystackConfig`, `FlutterwaveConfig`, `OrangeMoneyConfig`) and webhook verifier to forward latencies, attempt counts, error types, and verification outcomes to OpenTelemetry, Prometheus, or structured logs. Exceptions raised inside user telemetry hooks are caught and logged without disrupting payment or webhook execution:

```python
from py_momo_sdk import (
    RequestTelemetryEvent,
    TelemetryHook,
    WebhookTelemetryEvent,
)


class MetricsHook(TelemetryHook):
    def on_request(self, event: RequestTelemetryEvent) -> None:
        print(event.method, event.path, event.status_code, round(event.latency_ms, 2))

    def on_webhook(self, event: WebhookTelemetryEvent) -> None:
        print(event.provider, event.verified, event.reason)
```

## Carrier detection and local mock server

Detect country and mobile money rail prefixes across 18 African markets with `detect_carrier_from_msisdn()`, or spin up the built-in multi-provider local mock gateway in tests with `start_mock_server_thread()`:

```python
from py_momo_sdk import detect_carrier_from_msisdn, start_mock_server_thread

print(detect_carrier_from_msisdn("+256771234567"))  # ("UG", "mtn_momo")

server, state, thread = start_mock_server_thread(port=0, default_status="SUCCESSFUL")
print(server.server_address)
server.shutdown()
server.server_close()
```

Next step: [Review webhook processing](webhooks.md).
