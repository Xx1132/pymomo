from __future__ import annotations

import base64
import ssl
from typing import Any

import httpx
import pytest

from py_momo_sdk import (
    AirtelClient,
    AirtelConfig,
    AsyncAirtelClient,
    AsyncFlutterwaveClient,
    AsyncMpesaClient,
    AsyncOrangeMoneyClient,
    AsyncPaystackClient,
    AsyncPyMomoSDK,
    AsyncWaveClient,
    FlutterwaveClient,
    FlutterwaveConfig,
    MpesaClient,
    MpesaConfig,
    OrangeMoneyClient,
    OrangeMoneyConfig,
    PaystackClient,
    PaystackConfig,
    ProductConfig,
    PyMomoSDK,
    PyMomoSDKConfig,
    TlsConfig,
    TlsSecurityInfo,
    WaveClient,
    WaveConfig,
    build_ssl_context,
    get_tls_security_info,
)
from py_momo_sdk.tls import _has_cryptography_symbol, _parse_openssl_version_tuple


def test_tls_config_defaults_and_redaction() -> None:
    cfg = TlsConfig()
    assert cfg.minimum_version == "TLSv1.2"
    assert cfg.prefer_post_quantum is True
    assert cfg.ca_bundle is None
    assert cfg.client_cert is None
    assert cfg.client_key is None
    assert cfg.client_key_password is None

    mtls = TlsConfig(
        minimum_version="TLSv1.3",
        prefer_post_quantum=True,
        ca_bundle=" /etc/ssl/ca.pem ",
        client_cert=" /etc/ssl/client.pem ",
        client_key=" /etc/ssl/client-secret.key ",
        client_key_password="super-secret-passphrase",
    )
    assert mtls.ca_bundle == "/etc/ssl/ca.pem"
    assert mtls.client_cert == "/etc/ssl/client.pem"
    assert mtls.client_key == "/etc/ssl/client-secret.key"
    rendered = repr(mtls)
    assert str(mtls) == rendered
    assert "super-secret-passphrase" not in rendered
    assert "client-secret.key" not in rendered
    assert "<redacted>" in rendered


def test_tls_config_validation_rejects_invalid_inputs() -> None:
    with pytest.raises(ValueError, match=r"TLSv1\.2"):
        TlsConfig(minimum_version="TLSv1.1")
    with pytest.raises(TypeError, match="prefer_post_quantum"):
        TlsConfig(prefer_post_quantum="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="ca_bundle"):
        TlsConfig(ca_bundle="   ")
    with pytest.raises(ValueError, match="control characters"):
        TlsConfig(ca_bundle="/etc/ssl/ca\n.pem")
    with pytest.raises(ValueError, match="client_cert is required"):
        TlsConfig(client_key="/etc/ssl/client.key")
    with pytest.raises(ValueError, match="client_cert is required"):
        TlsConfig(client_key_password="secret")
    with pytest.raises(ValueError, match="client_key_password"):
        TlsConfig(client_cert="/etc/ssl/client.pem", client_key_password="")


def test_build_ssl_context_enforces_tls12_and_tls13() -> None:
    ctx12 = build_ssl_context()
    assert isinstance(ctx12, ssl.SSLContext)
    assert ctx12.verify_mode == ssl.CERT_REQUIRED
    assert ctx12.check_hostname is True
    assert ctx12.minimum_version == ssl.TLSVersion.TLSv1_2
    assert bool(ctx12.options & ssl.OP_NO_COMPRESSION)

    ctx13 = build_ssl_context(TlsConfig(minimum_version="TLSv1.3"))
    assert ctx13.verify_mode == ssl.CERT_REQUIRED
    assert ctx13.check_hostname is True
    assert ctx13.minimum_version == ssl.TLSVersion.TLSv1_3


def test_build_ssl_context_raises_when_tls13_unsupported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ssl, "HAS_TLSv1_3", False)
    with pytest.raises(RuntimeError, match=r"TLS 1\.3 is not supported"):
        build_ssl_context(TlsConfig(minimum_version="TLSv1.3"))


def test_build_ssl_context_invokes_load_cert_chain_for_mtls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []
    real_create = ssl.create_default_context

    def fake_create_default_context(*, cafile: str | None = None) -> ssl.SSLContext:
        ctx = real_create(cafile=cafile)

        def fake_load_cert_chain(
            certfile: str,
            keyfile: str | None = None,
            password: str | None = None,
        ) -> None:
            calls.append(
                {"certfile": certfile, "keyfile": keyfile, "password": password}
            )

        monkeypatch.setattr(ctx, "load_cert_chain", fake_load_cert_chain)
        return ctx

    monkeypatch.setattr(ssl, "create_default_context", fake_create_default_context)
    build_ssl_context(
        TlsConfig(
            client_cert="/etc/ssl/client.pem",
            client_key="/etc/ssl/client.key",
            client_key_password="pw",
        )
    )
    assert calls == [
        {
            "certfile": "/etc/ssl/client.pem",
            "keyfile": "/etc/ssl/client.key",
            "password": "pw",
        }
    ]


def test_parse_openssl_version_tuple_variants() -> None:
    assert _parse_openssl_version_tuple("OpenSSL 3.5.1 1 Jul 2025") == (3, 5, 1)
    assert _parse_openssl_version_tuple("OpenSSL 3.0.15 3 Sep 2024") == (3, 0, 15)
    assert _parse_openssl_version_tuple("LibreSSL", (3, 4, 0, 2, 0)) == (3, 4, 2)
    assert _parse_openssl_version_tuple("CustomTLS", (3, 5, 0)) == (3, 5, 0)
    assert _parse_openssl_version_tuple("Unknown", ()) == (0, 0, 0)


def test_get_tls_security_info_and_pqc_detection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    info = get_tls_security_info()
    assert isinstance(info, TlsSecurityInfo)
    assert info.openssl_version == ssl.OPENSSL_VERSION
    assert len(info.openssl_version_tuple) == 3
    assert isinstance(info.supports_tls_1_3, bool)
    assert isinstance(info.supports_hybrid_pqc_tls, bool)
    assert isinstance(info.supports_aes_256_gcm, bool)
    assert isinstance(info.supports_ml_kem, bool)
    assert isinstance(info.supports_ml_dsa, bool)

    assert _has_cryptography_symbol("nonexistent.module.name", "Missing") is False

    monkeypatch.setattr(ssl, "OPENSSL_VERSION", "OpenSSL 3.5.0 8 Apr 2025")
    monkeypatch.setattr(ssl, "HAS_TLSv1_3", True)
    pqc_info = get_tls_security_info()
    assert pqc_info.openssl_version_tuple == (3, 5, 0)
    assert pqc_info.supports_hybrid_pqc_tls is True
    assert pqc_info.default_pqc_group == "X25519MLKEM768"

    monkeypatch.setattr(ssl, "OPENSSL_VERSION", "OpenSSL 3.0.15 3 Sep 2024")
    classic_info = get_tls_security_info()
    assert classic_info.supports_hybrid_pqc_tls is False
    assert classic_info.default_pqc_group is None


def test_mpesa_production_validates_encrypted_security_credential() -> None:
    # Plaintext password rejected in production
    with pytest.raises(ValueError, match="RSA-encrypted Base64 security_credential"):
        MpesaConfig(
            consumer_key="ck",
            consumer_secret="cs",
            short_code="174379",
            passkey="pk",
            environment="production",
            security_credential="not-base64!@#$",
        )

    # Short base64 rejected in production
    short_b64 = base64.b64encode(b"too-short-secret").decode("ascii")
    with pytest.raises(ValueError, match="too short"):
        MpesaConfig(
            consumer_key="ck",
            consumer_secret="cs",
            short_code="174379",
            passkey="pk",
            environment="production",
            security_credential=short_b64,
        )

    # Valid RSA-sized ciphertext accepted in production
    rsa_like_b64 = base64.b64encode(b"\xab" * 256).decode("ascii")
    prod_cfg = MpesaConfig(
        consumer_key="ck",
        consumer_secret="cs",
        short_code="174379",
        passkey="pk",
        environment="production",
        security_credential=rsa_like_b64,
    )
    assert prod_cfg.security_credential == rsa_like_b64

    # Sandbox continues to accept arbitrary mock credentials for local testing
    sandbox_cfg = MpesaConfig(
        consumer_key="ck",
        consumer_secret="cs",
        short_code="174379",
        passkey="pk",
        environment="sandbox",
        security_credential="sandbox-mock-credential",
    )
    assert sandbox_cfg.security_credential == "sandbox-mock-credential"


def test_all_sync_and_async_clients_accept_tls_config() -> None:
    tls = TlsConfig(minimum_version="TLSv1.3")
    sync_clients: list[Any] = [
        PyMomoSDK(
            PyMomoSDKConfig(
                environment="sandbox",
                collection=ProductConfig(
                    "sub", "550e8400-e29b-41d4-a716-446655440000", "key"
                ),
            ),
            tls=tls,
        ),
        AirtelClient(
            AirtelConfig(
                client_id="cid", client_secret="csec", country="UG", currency="UGX"
            ),
            tls=tls,
        ),
        WaveClient(WaveConfig(api_key="wave_sn_test_123"), tls=tls),
        MpesaClient(
            MpesaConfig(
                consumer_key="ck",
                consumer_secret="cs",
                short_code="174379",
                passkey="pk",
            ),
            tls=tls,
        ),
        PaystackClient(PaystackConfig(secret_key="sk_test_123"), tls=tls),
        FlutterwaveClient(FlutterwaveConfig(secret_key="FLWSECK_TEST-123"), tls=tls),
        OrangeMoneyClient(
            OrangeMoneyConfig(client_id="cid", client_secret="csec", merchant_key="mk"),
            tls=tls,
        ),
    ]
    for client in sync_clients:
        client.close()

    async_clients: list[Any] = [
        AsyncPyMomoSDK(
            PyMomoSDKConfig(
                environment="sandbox",
                collection=ProductConfig(
                    "sub", "550e8400-e29b-41d4-a716-446655440000", "key"
                ),
            ),
            tls=tls,
        ),
        AsyncAirtelClient(
            AirtelConfig(
                client_id="cid", client_secret="csec", country="UG", currency="UGX"
            ),
            tls=tls,
        ),
        AsyncWaveClient(WaveConfig(api_key="wave_sn_test_123"), tls=tls),
        AsyncMpesaClient(
            MpesaConfig(
                consumer_key="ck",
                consumer_secret="cs",
                short_code="174379",
                passkey="pk",
            ),
            tls=tls,
        ),
        AsyncPaystackClient(PaystackConfig(secret_key="sk_test_123"), tls=tls),
        AsyncFlutterwaveClient(
            FlutterwaveConfig(secret_key="FLWSECK_TEST-123"), tls=tls
        ),
        AsyncOrangeMoneyClient(
            OrangeMoneyConfig(client_id="cid", client_secret="csec", merchant_key="mk"),
            tls=tls,
        ),
    ]
    assert len(async_clients) == 7

    # Also verify explicit httpx.Client injection skips SSL context building
    with (
        httpx.Client() as custom_http,
        WaveClient(WaveConfig(api_key="wave_sn_test_123"), client=custom_http, tls=tls),
    ):
        pass
