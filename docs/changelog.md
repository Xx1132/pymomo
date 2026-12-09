# Changelog

All notable changes to the Py MoMo SDK (`py-momo-sdk`) project will be documented in this file.

## Unreleased

### Added
- Added the DalloPay provider (`DalloPayClient`, `AsyncDalloPayClient`, `DalloPayProvider`, `AsyncDalloPayProvider`, `DalloPayConfig`, `parse_dallopay_webhook`) for hosted USDC payment links: idempotent `POST /v1/payment-intents`, `GET /v1/payment-intents/{id}` status polling, `ParcelPay-Signature` webhook verification via `construct_webhook_event()`, and `dallopay` webhook parsing in `PaymentRouter` and `AsyncPaymentRouter`.

## 1.3.3 - 2026-11-28

### Security
- Attached `Wave-Signature` headers across all 10 Wave `GET` and `POST` endpoints when `WaveConfig.signing_secret` is configured, and refreshed `Wave-Signature` timestamps per attempt across transient retries via `header_signer` in `HttpClient` and `AsyncHttpClient` (#161).
- Added Base64 HMAC digest verification (`encoding="base64"`, auto-selected when `provider="airtel"`) across `verify_raw_webhook_request()`, `create_asgi_webhook_verifier()`, `verify_django_webhook_request()`, and `py-momo-sdk webhook verify --encoding` (#165).
- Redacted `authorization_code` and `encryption_key` in exception `response_body` dictionaries, and redacted `client_id` in `AirtelConfig.__repr__`, `AirtelAuth.__repr__`, and `AsyncAirtelAuth.__repr__` (#169).

### Fixed
- Adapted cross-provider `reference_id` values in `PaymentRouter` and `AsyncPaymentRouter` (`<=30` chars for Orange `order_id`, deterministic RFC 4122 UUID v4 for MTN MoMo, `16` to `50` lowercase `[a-z0-9_-]` chars for Paystack transfers, `<=64` chars for Airtel Money) while preserving caller merchant references in `external_id`, and compacted 36-char UUIDs in `OrangeMoneyProvider` (#159).
- Auto-populated `client_reference` in `WaveProvider` with fallback reconciliation via `search_checkout_sessions()` and `search_payouts()`, and wired `FlutterwaveProvider.get_status(..., kind="disbursement")` to `get_transfer_by_reference()` for non-numeric merchant references (#160).
- Normalized Kenyan local MSISDNs (`07...`, `01...`, `7...`, `1...`, `2540...`) to `254XXXXXXXXX` and validated `Remarks` (`2` to `100` chars) and `Occasion` (`0` to `100` chars) in `MpesaClient` and `AsyncMpesaClient` (#162).
- Checked Airtel HTTP `200` error envelopes on `get_payment_status()` and `get_transfer_status()` when `data.transaction` is absent, enforced zero-decimal currency validation across Airtel collections and disbursements, and added `GHS`, `CDF`, `USD`, `MGA`, and `SCR` to `_AIRTEL_CAPABILITIES.currencies` (#163).
- Enforced integer amounts for `GNF` and `MGA` in Orange Money, exported `OrangePaymentContextStore`, and added `set_notif_token()` and `get_notif_token()` for multi-worker webhook verification (#164).
- Enabled UTF-8 JSON delivery notifications in MTN `send_delivery_notification()` (attaching the optional HTTP header only when printable ASCII), validated `Party.party_id_type` against `MSISDN`, `EMAIL`, and `PARTY_CODE`, and added `USD` to `_MTN_CAPABILITIES.currencies` (#166).
- Added `do_DELETE`, Orange `notif_token` tracking, and deterministic mock routes for all v1.3.2 endpoints across MTN, Airtel, Wave, M-Pesa, Paystack, and Flutterwave in `mock_server.py` (#167).
- Enforced `_ZERO_DECIMAL_CURRENCIES` in Paystack `_to_minor_units()` while preserving `* 100` integer scaling, and added `tests/unit/test_architecture_invariants.py` to enforce cross-provider horizontal rules on every CI run (#169).

### Documentation
- Updated `docs/providers.md`, `docs/collection.md`, `docs/airtel.md`, `docs/webhooks.md`, and `docs/cli.md` with runnable examples for Paystack transfer recipients and valid `16` to `50` char transfer references, Wave request signing and search, M-Pesa MSISDN normalization and callback parsers, Flutterwave reference reconciliation, `OrangePaymentContextStore`, MTN PreApprovals and UTF-8 delivery notifications, and Base64 webhook verification (#168).

## 1.3.2 - 2026-11-27

### Security
- Rejected unknown keys, malformed hex digests, whitespace, and excess parts in timestamped webhook signatures (`WebhookHandler.verify_timestamped_hmac_signature`), and passed a canonical `t=<ts>,v1=<hex>` key to `replay_check` to prevent replay-deduplication bypasses (#120).
- Blocked `.localhost` subdomains, IPv4-mapped IPv6 loopback, NAT64/6to4/Teredo/SIIT/deprecated IPv4-compatible/discard IPv6 prefixes, RFC 5737 TEST-NET-2/3, and RFC 3068 6to4 relay ranges in SSRF URL validation (#121).
- Propagated `allow_localhost` in `HttpClient` / `AsyncHttpClient`, enforced `allow_localhost=(environment == "sandbox")` in `OrangeMoneyConfig`, and added `environment` and live-key guards (`sk_live_`, `FLWSECK-`, `_prod_`) in `PaystackConfig`, `FlutterwaveConfig`, and `WaveConfig` (#122).
- Validated `client_id`, `client_secret`, `base_url`, and `max_response_bytes` directly in `AirtelAuth` and `AsyncAirtelAuth`, and propagated `allow_localhost` from `AirtelClient` / `AsyncAirtelClient` (#123).
- Normalized `_` and `-` before matching sensitive keys in `py_momo_sdk/exceptions.py`, redacting camelCase and kebab-case credentials alongside `pay_token`, `notif_token`, `signing_secret`, `verif_hash`, and `private_key` (#124).
- Protected CLI `sandbox provision --output-file` writes against symlink attacks and world-readable races using `os.lstat`, `os.O_NOFOLLOW`, `os.fstat`, and `os.fchmod(fd, 0o600)` (#125).
- Replaced string concatenation with structured `(namespace, product)` tuple keys in `TokenCache` to prevent cache-key collisions (#126).
- Normalized trailing-dot FQDNs and blocked both `proxy.momoapi.mtn.com` and `momoapi.momo.africa` in `SandboxProvisioner` and `AsyncSandboxProvisioner` (#127).
- Enforced cumulative read deadlines with HTTP `408` responses against slow-drip body DoS in `mock_server.py` (#128).
- Added optional outbound `Wave-Signature` request signing (`WaveConfig.signing_secret`) over exact raw bytes for Wave `POST /v1/payout` and `POST /v1/payout/{id}/reverse`, and aligned Wave's default `max_future_skew_seconds` in `verify_webhook` to `30` seconds (#136).
- Enforced zero-decimal currency precision validation (`validate_amount(..., currency=...)`) in `PaymentRequest`, `DisbursementRequest`, `WaveClient` / `AsyncWaveClient`, and `FlutterwaveClient` / `AsyncFlutterwaveClient` (#137).

### Added
- **MTN MoMo:** Exported `ONE_API_PRODUCTION_BASE_URL` (`https://momoapi.momo.africa`), added `get_user_info_with_consent()` (`/collection/oauth2/v1_0/userinfo`), `send_delivery_notification()`, and PreApproval endpoints (`create_preapproval`, `get_preapproval_status`, `cancel_preapproval`, `PreApprovalRequest`, `PreApprovalResult`) with sync/async parity (#130).
- **Airtel Money:** Added `collection.refund()`, `client.get_user_info()`, `client.verify_webhook()` (Base64 HMAC-SHA256 via `encoding="base64"` on `WebhookHandler.verify_hmac_signature`), and `sign_airtel_payload()`, and enabled `supports_webhook_hmac=True` (#131).
- **Safaricom M-Pesa (Daraja):** Added `encrypt_mpesa_security_credential()`, `query_transaction_status()`, `query_account_balance()`, `reverse_transaction()`, `parse_mpesa_stk_callback()`, and `parse_mpesa_b2c_callback()` with sync/async parity (#132).
- **Orange Money:** Persisted `notif_token` per `pay_token` and added constant-time `verify_webhook_notification()` (#133).
- **Paystack:** Added `channels` support on `initialize_transaction`, `create_transfer_recipient` (`POST /transferrecipient`), `list_banks` (`GET /bank`), `charge_mobile_money` (`POST /charge`), and `create_refund` (`POST /refund`) with sync/async parity (#134).
- **Flutterwave:** Added `beneficiary_name`, `destination_branch_code`, `debit_currency`, and `meta` on `create_transfer`, plus `charge_mobile_money` (`POST /v3/charges?type=mobile_money_*` / `mpesa`), `verify_transaction_by_id`, `refund_transaction`, and `get_transfer_by_reference` with sync/async parity (#135).
- **Wave:** Added `restrict_payer_mobile` on `create_checkout_session`, `refund_checkout_session`, `expire_checkout_session`, `reverse_payout`, `search_checkout_sessions`, and `search_payouts` with sync/async parity (#136).

### Fixed
- Disabled automatic transient retries (`idempotent=False`) on Paystack `POST /transfer` and `POST /transaction/initialize` (#129).
- Corrected MTN CIBA OAuth2 token endpoint path to `/collection/oauth2/token/` (#130).
- Switched Airtel balance queries to `GET /standard/v1/users/balance` with flat and nested payload parsing and included `country`/`currency` in Airtel disbursement `transaction` payloads (#131).
- Mapped Daraja HTTP `500` `errorCode == "500.001.1001"` to pending in `stk_query` and enforced the 13-character `TransactionDesc` limit (#132).
- Switched Orange Money default `order_id` to a compact 30-character token, enforced Orange length limits (`order_id <= 30`, `reference <= 30`, callback URLs `<= 120`), and mapped `txnid` to `PaymentResult.provider_transaction_id` (#133).
- Enforced Paystack's `^[a-z0-9_-]{16,50}$` transfer reference format prior to `POST /transfer` (#134).
- Serialized Flutterwave v3 transfer, charge, and refund amounts as JSON numbers (`int` / `float`) instead of strings (#135).
- Aligned `MTN_CAPABILITIES` (`RWF`, `NGN`), `ORANGE_CAPABILITIES` (`CDF`, `GNF`, `LRD`, `MGA`, `SLE`, `BWP`, `USD`), and `WAVE_CAPABILITIES` (`GMD`) currencies with carrier detection (#138).

## 1.3.1 - 2026-11-24

### Fixed
- Preserved the payment `reference_id` (both caller-supplied and auto-generated) on every failed request across all 7 payment rails (MTN MoMo, Airtel Money, Wave, Safaricom M-Pesa, Paystack, Flutterwave, and Orange Money) in both synchronous and asynchronous clients, including HTTP `4xx`/`5xx` errors, timeouts, connection errors, response-size rejections, OAuth2 token acquisition/refresh failures, and JSON/schema parsing errors.
- Surfaced clear, structured upstream failure diagnostics on `PyMomoSDKError` and all subclasses via `reference_id`, `status_code`, `error_code`, `reason`, secret-redacted `response_body`, `provider`, and `attempted_references` across all 7 gateway error schemas (including HTTP `422` validation errors mapped to `BadRequestError`, Airtel HTTP `200` `status.result_code` rejections, sanitized plain-text bodies with HTML suppression, and safe transport exception subtypes such as `(ReadTimeout)` and `(ConnectError)` without chaining raw request headers).
- Attached `attempted_references` on `PaymentRouter` and `AsyncPaymentRouter` failover exhaustion, added `reference_id` support to `wait_for_settlement()` and `async_wait_for_settlement()`, and included `(reference_id: ...)` in CLI error output.

## 1.3.0 - 2026-11-23

### Added
- Exported all 13 MTN environment constants (`SANDBOX`, `MTN_UGANDA`, `MTN_GHANA`, `MTN_RWANDA`, `MTN_CONGO`, `MTN_IVORY_COAST`, `MTN_CAMEROON`, `MTN_ZAMBIA`, `MTN_BENIN`, `MTN_SWAZILAND`, `MTN_GUINEA_CONAKRY`, `MTN_SOUTH_AFRICA`, `MTN_LIBERIA`), `detect_carrier_from_msisdn`, `wait_for_settlement`, `async_wait_for_settlement`, and `verify_static_token_webhook_request` from top-level `py_momo_sdk`.
- Added optional packaging extras in `pyproject.toml`: `[cli]`, `[airtel]`, `[fastapi]`, `[django]`, and `[all]`, PEP 639 SPDX license metadata, and build provenance attestation + SHA-256 checksums in release publishing.
- Added `OrangePaymentContextStore` pluggable store support and stateless `get_status(..., order_id, amount, currency)` on `OrangeMoneyProvider` / `AsyncOrangeMoneyProvider`, `PaymentRouter` / `AsyncPaymentRouter` `threading.RLock` safety, failover reconciliation (`prior_failed_attempts`), 18-market pan-African carrier prefix mapping with `custom_carrier_prefixes`, and context-managed lifecycle `close()` / `aclose()` across all providers and routers.
- Expanded CLI with `disbursement transfer`/`status`, `remittance transfer`/`status`, `airtel encrypt-pin`/`balance`, `webhook verify`, `--*-file` / stdin secret loading, `--output-file` (`0600`), `--redact-secret`, and resilience flags (`--timeout`, `--max-retries`, `--retry-backoff`); expanded `mock_server` with IPv6 `::1`, chunked decoding, bounded concurrency semaphore, MTN `409 Conflict`, and multi-provider routes.

### Security
- Blocked SSRF private/metadata/obfuscated IP hosts, percent-encoded path traversal, non-ASCII header injection, mismatched injected client origins, and localhost URLs in production environments; froze configuration dataclasses against post-init mutation.
- Extended secret redaction across telemetry paths (`/v1_0/apiuser/<redacted>`), `ProductConfig`, `BcAuthorizeResponse`, `ProvisionResult`, reference ID validators, and sanitized `BadRequestError` messages.
- Protected webhook and ASGI/Django verifiers against oversized header/timestamp/`Content-Length` DoS, duplicate multi-dict headers, non-short-circuiting multi-`v1` comparisons, replay delivery (`replay_check`), IPv6 zone IDs, and stream-consumption issues via Starlette `request._body` caching.

### Fixed
- Aligned provider contracts with live API specifications: MTN `ErrorReason` object parsing, strict E.164 MSISDN and zero-decimal currency amount validation, CIBA OAuth2 `refresh_token` grant, `wait_for_settlement` deadline accuracy, Airtel country-aware MSISDN and HTTP 200 business-error inspection, M-Pesa Daraja EAT (`UTC+3`) timestamps / whole-integer KES amounts / B2C v3 `OriginatorConversationID`, Wave live `receive_amount` and no-dot `Wave-Signature` (`timestamp_separator=""`), Flutterwave alphanumeric bank/IBAN preservation and currency balances, Paystack multi-currency balance selection and zero-decimal guards, and core transport explicit `idempotent` retry safety with CAS 401 token refresh and per-loop async locks.
- Fixed false-positive Airtel amount and webhook telemetry isolation tests, added genuine chunked-stream, real `cryptography`/`FastAPI`/`Django`, and multi-threaded/asyncio concurrency and stress tests (lifting total coverage to **95%**).
- Fixed MkDocs duplicate scroll-to-top button and `docs/javascripts/scroll.js` instant-navigation `scroll` listener leak, cleaned editorial wording, and updated all guides and `README.md`.

## 1.2.0 - 2026-11-21

### Added
- Exported `py_momo_sdk.__version__`, `encrypt_airtel_pin()`, per-request `callback_url` overrides across MTN Collection, Disbursement, and Remittance write methods, `payer_email` and `payee_bank_code` on unified provider DTOs, `verify_transfer()` on Paystack clients, `get_transfer()` on Flutterwave clients, and `verify_webhook()` / `verify_webhook_hash()` on async Wave, Paystack, and Flutterwave clients.
- Brought `AirtelClient` and `AsyncAirtelClient` to full transport parity with injectable `httpx` clients, `max_retries` and `retry_backoff`, `TelemetryHook` observability, bounded streaming response reads, and safe alphanumeric `reference_id` support.

### Security
- Prevented automatic `PaymentRouter` and `AsyncPaymentRouter` failover on ambiguous `5xx` or network write failures unless `allow_ambiguous_write_fallback=True` is explicitly set, while keeping safe pre-flight failover on authentication and missing-credential errors; enforced capability and currency filtering during candidate resolution.
- Rejected HTTP `3xx` redirects in `_raise_for_status` and Airtel clients, validated injected `httpx` client base URLs and per-request `follow_redirects=False`, and enforced a streaming `max_response_bytes` cap (`1 MiB` default) across sync and async HTTP clients.
- Protected `WebhookHandler`, `create_asgi_webhook_verifier`, `verify_django_webhook_request`, and `verify_constant_time_token` against non-ASCII `compare_digest` errors, oversized request bodies, spoofed or IPv4-mapped IPv6 addresses, duplicate `t=` or signature headers, non-finite `tolerance_seconds`, and future timestamp skew.
- Validated per-request callback/redirect URLs, `base_url`, `max_retries`, `retry_backoff`, and `"sandbox"` vs `"production"` environment names across all provider configurations and direct client write methods; removed `example.com` default callback URLs and production `"testapi"` initiator defaults; guarded Airtel production configurations against plaintext numeric PINs.
- Added `allowed_plugins` allowlisting and protocol validation to `discover_provider_plugins()`, secured `mock_server` with body-size and state-entry caps, socket timeouts, thread locking, and non-loopback bind protection, redacted `/accountholder/{type}/{id}` PII in logs and telemetry events, and isolated GitHub Actions `verify`, `build`, and `publish` / `deploy-pages` jobs without `contents: write`.

### Fixed
- Fixed Airtel disbursement payload schema (`{payee, transaction, reference, pin}`), Airtel currency validation, Orange Money country `api_path_prefix` and `(order_id, amount)` status tracking, Paystack minor-unit precision and envelope checks, Flutterwave explicit `email` and `account_bank` handling, `kind` validation across all 7 providers, status mappings (`REVERSED`, `EXPIRED`, `CANCELLED`, indeterminate `PENDING`), and documentation/CLI credential guidance.

## 1.1.0 - 2026-11-21

### Added
- Asynchronous Airtel Money client (`AsyncAirtelClient`, `AsyncAirtelAuth`, `AsyncAirtelCollection`, `AsyncAirtelDisbursement`).
- Unified multi-provider orchestration (`PaymentProvider`, `AsyncPaymentProvider`, `PaymentRouter`, `AsyncPaymentRouter`, normalized DTOs, and `py_momo_sdk.providers` entry-point plugin discovery).
- First-class provider clients and adapters for Wave, Safaricom M-Pesa (Daraja), Paystack, Flutterwave, and Orange Money alongside MTN MoMo and Airtel Money.
- Bounded idempotent retries with `Retry-After` and `secrets`-based jitter (`max_retries`, `retry_backoff`), injectable `httpx` clients, `wait_for_settlement()` and `async_wait_for_settlement()`, `detect_carrier_from_msisdn()`, and `TelemetryHook` observability events.
- Timestamped HMAC webhook verification (`WebhookHandler.verify_timestamped_hmac_signature`), FastAPI/Starlette and Django raw-body webhook verifiers, local mock gateway server (`start_mock_server_thread` and `py-momo-sdk mock`), and `py-momo-sdk carrier`.
- New documentation guides for multi-provider orchestration (`docs/providers.md`) and resilience and observability (`docs/resilience.md`).

## 1.0.6 - 2026-11-20

### Changed
- Renamed the brand, PyPI distribution, Python package, classes, CLI command, and environment variables from `Py MoMo API` / `py-momo-api` / `py_momo_api` / `PyMomoAPI` to **Py MoMo SDK** (`py-momo-sdk`, `py_momo_sdk`, `PyMomoSDK`, `AsyncPyMomoSDK`, `PyMomoSDKConfig`, `PyMomoSDKError`, `PyMomoSDKServerError`, CLI `py-momo-sdk`, and `PY_MOMO_SDK_*`).
- Updated documentation, tests, and GitHub Pages site links to reflect `Py MoMo SDK` and `https://wkambale.github.io/pymomo/`.

## 1.0.5 - 2026-11-20

### Changed
- Redesigned the MkDocs documentation site with semantic CSS design tokens, variable `Inter` and `JetBrains Mono` typography (`cv11`, `ss01`, `text-wrap: balance`, `text-wrap: pretty`, `tabular-nums`), alternating surface bands, horizontally aligned card grids, SVG brand geometry, and an accessible icon-only scroll-to-top control.
- Refined `README.md` and all documentation pages for strict editorial hygiene: sentence case throughout, zero ampersands in prose, zero em or en dashes, zero numbered headings or cards, and clear next-action navigation links.

## 1.0.4 - 2026-11-20

### Changed
- Rebranded the project to **Py MoMo SDK** (`py-momo-sdk` on PyPI, importable package `py_momo_sdk`, CLI command `py-momo-sdk`, and `PY_MOMO_SDK_*` environment variables).
- Renamed core client, config, and exception classes to `PyMomoSDK`, `AsyncPyMomoSDK`, `PyMomoSDKConfig`, `PyMomoSDKError`, and `PyMomoSDKServerError`.
- Switched project license to MIT License (Copyright (c) 2026 Wesley Kambale) across `LICENSE`, `pyproject.toml`, and `README.md`.
- Updated all documentation, CLI help text, tests, and CI workflows to match `py_momo_sdk`, `py-momo-sdk`, and `PyMomoSDK`.

## 1.0.3 - 2026-11-20

### Changed
- Aligned package license metadata in `pyproject.toml` and `README.md`.
- Updated package metadata, README, and documentation for `py-momo-sdk` 1.0.3 and Airtel Money coverage.
- Updated `SECURITY.md` supported versions to `1.0.x`.
- Cleaned up trailing whitespace, missing EOF newlines, and non-UUID `api_user` example placeholders across documentation.

## 1.0.2 - 2026-11-20

### Added
- Collection CIBA OAuth2 token exchange (`Collection.create_oauth2_token` in sync and async clients) with secret-redacting `OAuth2TokenResponse`.
- Webhook authenticity verification helpers: constant-time `WebhookHandler.verify_hmac_signature` (SHA-256 and SHA-512) and fail-closed `WebhookHandler.verify_source_ip`.
- Public sandbox provisioner factories `create_sandbox_provisioner(subscription_key)` on sync and async clients.
- CLI `--version` / `-V` flag, `collection status <reference_id>` command, and `--base-url` option across commands.
- Dedicated Airtel Money documentation (`docs/airtel.md`) and PEP 561 `py.typed` marker.

### Changed
- Enforced strict HTTPS base URL and relative request path validation, disabled automatic HTTP redirects (`follow_redirects=False`), and validated canonical UUID v4 reference IDs, ISO currency/country codes, positive finite amounts, timeouts, callback URLs, and header control characters.
- Validated response JSON and Pydantic model parsing across all MTN MoMo and Airtel endpoints via shared `parse_model` and `parse_json_dict` helpers.
- Added thread-safe and async-safe double-checked token refresh locking with conditional cache invalidation (`expected_token`) to prevent concurrent token storms and stale invalidations.
- Enforced secret redaction across configs, models, token caches, sandbox provisioners, HTTP error chains, and CLI error handling.
- Secured GitHub Actions workflows with SHA-pinned actions, least-privilege permissions, strict Hatch sdist/wheel packaging allowlists, and full Bandit scanning without global rule skips.

### Fixed
- Fixed `AirtelTransactionResponse.is_successful()`, `is_pending()`, and `is_failed()` to evaluate `data.transaction.status` rather than outer envelope result codes, and fixed the Airtel disbursement status endpoint path (`/standard/v1/disbursements/{id}`).
- Fixed Python 3.11+ enum string interpolation for `AccountHolderIdType` path segments.
- Fixed MkDocs root configuration and updated documentation examples to use valid UUID v4 values and public APIs.

## 0.1.0 - 2026-06-15

### Added
- First public release of the client library.
- Complete Collection product client (request to pay, request to withdraw, balances, consent queries).
- Complete Disbursement product client (transfers, deposits, refunds, balances).
- Complete Remittance product client (transfers, balances).
- Standard and asynchronous client implementations.
- Sandbox API user and API key provisioning helpers.
- Typer-based command-line interface tool.
- Webhook JSON payload parse utilities.
