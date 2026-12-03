from __future__ import annotations

import hashlib
import hmac
import importlib
import json
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any

import pytest

from py_momo_sdk import (
    AesGcmEnvelope,
    CryptoError,
    EncryptedOrangeContextStore,
    NormalizedStatus,
    ObservationSource,
    PaymentResult,
    PqcEnvelope,
    PqcKeyPair,
    PqcSignature,
    SignedPaymentEvent,
    StatusFinality,
    generate_aes256_key,
    generate_ml_dsa_keypair,
    generate_ml_kem_keypair,
    is_pqc_supported,
    open_aes256_gcm,
    open_pqc_envelope,
    seal_aes256_gcm,
    seal_pqc_envelope,
    sign_payment_result,
    sign_pqc_payload,
    verify_payment_result,
    verify_pqc_payload,
)
from py_momo_sdk.pqc import (
    _b64url_decode,
    _b64url_encode,
    _hkdf_sha256,
)
from py_momo_sdk.providers.orange import _InMemoryOrangeContextStore


def test_hkdf_sha256_matches_rfc5869_test_case_1() -> None:
    """RFC 5869 Appendix A.1 Test Case 1 for HKDF-SHA256."""
    ikm = bytes.fromhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    expected_okm = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )
    assert _hkdf_sha256(ikm, salt=salt, info=info, length=42) == expected_okm


def test_b64url_and_envelope_parsing_rejects_malformed_inputs() -> None:
    encoded = _b64url_encode(b"\xff\x00\xfe")
    assert "=" not in encoded
    assert _b64url_decode(encoded, field_name="x") == b"\xff\x00\xfe"

    with pytest.raises(CryptoError, match="Invalid base64url"):
        _b64url_decode("invalid+base64=", field_name="ct")

    for bad_json in (
        "not-json",
        "[]",
        '{"v":2,"alg":"AES-256-GCM","nonce":"a","ct":"b"}',
    ):
        with pytest.raises(CryptoError):
            AesGcmEnvelope.from_json(bad_json)
    with pytest.raises(CryptoError):
        AesGcmEnvelope.from_json('{"v":1,"alg":"AES-256-GCM","nonce":1,"ct":"b"}')
    with pytest.raises(CryptoError):
        AesGcmEnvelope.from_json(
            '{"v":1,"alg":"AES-256-GCM","nonce":"a","ct":"b","kid":123}'
        )

    for bad_pqc in (
        "[]",
        '{"v":1,"alg":"RSA-OAEP","kem_ct":"a","salt":"b","nonce":"c","ct":"d"}',
        '{"v":1,"alg":"ML-KEM-768+HKDF-SHA256+AES-256-GCM","kem_ct":1,"salt":"b","nonce":"c","ct":"d"}',
        '{"v":1,"alg":"ML-KEM-768+HKDF-SHA256+AES-256-GCM","kem_ct":"a","salt":"b","nonce":"c","ct":"d","kid":1}',
    ):
        with pytest.raises(CryptoError):
            PqcEnvelope.from_json(bad_pqc)

    for bad_sig in (
        '{"v":1,"alg":"ED25519","sig":"a","ctx":"b"}',
        '{"v":1,"alg":"ML-DSA-65","sig":1,"ctx":"b"}',
        '{"v":1,"alg":"ML-DSA-65","sig":"a","ctx":"b","kid":1}',
    ):
        with pytest.raises(CryptoError):
            PqcSignature.from_json(bad_sig)

    with pytest.raises(CryptoError):
        SignedPaymentEvent.from_json('{"v":2,"payload":"{}","signature":{}}')


def test_keypair_and_validation_guards() -> None:
    kp = PqcKeyPair(
        algorithm="ML-KEM-768",
        public_key_pem="PUB",
        private_key_pem="TOP_SECRET_PEM",
        key_id="k1",
    )
    assert "TOP_SECRET_PEM" not in repr(kp)
    assert "TOP_SECRET_PEM" not in str(kp)
    assert "<redacted>" in repr(kp)

    key = generate_aes256_key()
    assert len(key) == 32

    with pytest.raises(ValueError, match="32 bytes"):
        seal_aes256_gcm(b"hello", b"short-key")
    with pytest.raises(ValueError, match="key_id"):
        seal_aes256_gcm(b"hello", key, key_id="   ")
    with pytest.raises(ValueError, match="control characters"):
        seal_aes256_gcm(b"hello", key, key_id="bad\nkid")
    with pytest.raises(ValueError, match="128 characters"):
        seal_aes256_gcm(b"hello", key, key_id="k" * 129)
    with pytest.raises(TypeError, match="bytes or str"):
        seal_aes256_gcm(123, key)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="ML-KEM-768"):
        generate_ml_kem_keypair("ML-KEM-512")
    with pytest.raises(ValueError, match="ML-DSA-65"):
        generate_ml_dsa_keypair("ML-DSA-44")
    with pytest.raises(ValueError, match="recipient_public_key_pem"):
        seal_pqc_envelope(b"hi", "  ")
    with pytest.raises(ValueError, match="recipient_private_key_pem"):
        open_pqc_envelope(
            PqcEnvelope(
                alg="ML-KEM-768+HKDF-SHA256+AES-256-GCM",
                kem_ct="a",
                salt="b",
                nonce="c",
                ct="d",
            ),
            "",
        )
    with pytest.raises(ValueError, match="private_key_pem"):
        sign_pqc_payload(b"hi", "")
    with pytest.raises(ValueError, match="public_key_pem"):
        verify_pqc_payload(b"hi", PqcSignature(alg="ML-DSA-65", sig="a", ctx="b"), "")
    with pytest.raises(ValueError, match="255 bytes"):
        sign_pqc_payload(b"hi", "PEM", context=b"x" * 256)
    with pytest.raises(TypeError, match="PaymentResult"):
        sign_payment_result("not-a-result", "PEM")  # type: ignore[arg-type]


def test_missing_cryptography_raises_clear_runtime_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_import = importlib.import_module

    def fake_import(name: str, package: str | None = None) -> Any:
        if name.startswith("cryptography"):
            raise ModuleNotFoundError("No module named 'cryptography'")
        return real_import(name, package)

    monkeypatch.setattr(importlib, "import_module", fake_import)
    assert is_pqc_supported() is False

    key = generate_aes256_key()
    with pytest.raises(RuntimeError, match=r"py-momo-sdk\[pqc\]"):
        seal_aes256_gcm(b"hello", key)
    with pytest.raises(RuntimeError, match=r"py-momo-sdk\[pqc\]"):
        generate_ml_kem_keypair("ML-KEM-768")
    with pytest.raises(RuntimeError, match=r"py-momo-sdk\[pqc\]"):
        generate_ml_dsa_keypair("ML-DSA-65")


def test_mocked_backend_exercises_full_pqc_workflow(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise all PQC & AES-GCM workflows deterministically even without cryptography."""

    class FakeAESGCM:
        def __init__(self, key: bytes) -> None:
            self._key = key

        def encrypt(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
            stream = _hkdf_sha256(
                self._key, salt=nonce, info=b"stream", length=len(data)
            )
            ct = bytes(a ^ b for a, b in zip(data, stream, strict=True))
            tag = hmac.new(self._key, nonce + aad + ct, hashlib.sha256).digest()[:16]
            return ct + tag

        def decrypt(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
            ct, tag = data[:-16], data[-16:]
            expected = hmac.new(self._key, nonce + aad + ct, hashlib.sha256).digest()[
                :16
            ]
            if not hmac.compare_digest(tag, expected):
                raise ValueError("bad tag")
            stream = _hkdf_sha256(self._key, salt=nonce, info=b"stream", length=len(ct))
            return bytes(a ^ b for a, b in zip(ct, stream, strict=True))

    class FakeKeyBase:
        def __init__(self, alg: str, seed: bytes) -> None:
            self.alg = alg
            self.seed = seed

        def public_bytes(self, *_args: Any) -> bytes:
            return f"FAKE-PUB:{self.alg}:{self.seed.hex()}".encode("ascii")

        def private_bytes(self, *_args: Any) -> bytes:
            return f"FAKE-PRIV:{self.alg}:{self.seed.hex()}".encode("ascii")

    class FakeKEM768Pub(FakeKeyBase):
        def encapsulate(self) -> tuple[bytes, bytes]:
            ct = b"ct768:" + self.seed
            ss = hashlib.sha256(self.seed + ct).digest()
            return ss, ct

    class FakeKEM768Priv(FakeKeyBase):
        @classmethod
        def generate(cls) -> FakeKEM768Priv:
            return cls("ML-KEM-768", b"\x11" * 16)

        def public_key(self) -> FakeKEM768Pub:
            return FakeKEM768Pub(self.alg, self.seed)

        def decapsulate(self, ct: bytes) -> bytes:
            return hashlib.sha256(self.seed + ct).digest()

    class FakeKEM1024Pub(FakeKeyBase):
        def encapsulate(self) -> tuple[bytes, bytes]:
            ct = b"ct1024:" + self.seed
            ss = hashlib.sha256(self.seed + ct).digest()
            return ss, ct

    class FakeKEM1024Priv(FakeKeyBase):
        @classmethod
        def generate(cls) -> FakeKEM1024Priv:
            return cls("ML-KEM-1024", b"\x22" * 16)

        def public_key(self) -> FakeKEM1024Pub:
            return FakeKEM1024Pub(self.alg, self.seed)

        def decapsulate(self, ct: bytes) -> bytes:
            return hashlib.sha256(self.seed + ct).digest()

    class FakeDSA65Pub(FakeKeyBase):
        def verify(self, sig: bytes, data: bytes) -> None:
            expected = hmac.new(self.seed, data, hashlib.sha256).digest()
            if not hmac.compare_digest(sig, expected):
                raise ValueError("invalid sig")

    class FakeDSA65Priv(FakeKeyBase):
        @classmethod
        def generate(cls) -> FakeDSA65Priv:
            return cls("ML-DSA-65", b"\x33" * 16)

        def public_key(self) -> FakeDSA65Pub:
            return FakeDSA65Pub(self.alg, self.seed)

        def sign(self, data: bytes) -> bytes:
            return hmac.new(self.seed, data, hashlib.sha256).digest()

    class FakeDSA87Pub(FakeKeyBase):
        def verify(self, sig: bytes, data: bytes) -> None:
            expected = hmac.new(self.seed, data, hashlib.sha256).digest()
            if not hmac.compare_digest(sig, expected):
                raise ValueError("invalid sig")

    class FakeDSA87Priv(FakeKeyBase):
        @classmethod
        def generate(cls) -> FakeDSA87Priv:
            return cls("ML-DSA-87", b"\x44" * 16)

        def public_key(self) -> FakeDSA87Pub:
            return FakeDSA87Pub(self.alg, self.seed)

        def sign(self, data: bytes) -> bytes:
            return hmac.new(self.seed, data, hashlib.sha256).digest()

    def fake_load_pub(raw: bytes) -> Any:
        kind, alg, hex_seed = raw.decode("ascii").split(":")
        assert kind == "FAKE-PUB"
        seed = bytes.fromhex(hex_seed)
        mapping: dict[str, type[FakeKeyBase]] = {
            "ML-KEM-768": FakeKEM768Pub,
            "ML-KEM-1024": FakeKEM1024Pub,
            "ML-DSA-65": FakeDSA65Pub,
            "ML-DSA-87": FakeDSA87Pub,
        }
        return mapping[alg](alg, seed)

    def fake_load_priv(raw: bytes, password: Any = None) -> Any:
        kind, alg, hex_seed = raw.decode("ascii").split(":")
        assert kind == "FAKE-PRIV"
        seed = bytes.fromhex(hex_seed)
        mapping: dict[str, type[FakeKeyBase]] = {
            "ML-KEM-768": FakeKEM768Priv,
            "ML-KEM-1024": FakeKEM1024Priv,
            "ML-DSA-65": FakeDSA65Priv,
            "ML-DSA-87": FakeDSA87Priv,
        }
        return mapping[alg](alg, seed)

    fake_serialization = SimpleNamespace(
        Encoding=SimpleNamespace(PEM="PEM"),
        PublicFormat=SimpleNamespace(SubjectPublicKeyInfo="SPKI"),
        PrivateFormat=SimpleNamespace(PKCS8="PKCS8"),
        NoEncryption=lambda: None,
        load_pem_public_key=fake_load_pub,
        load_pem_private_key=fake_load_priv,
    )
    fake_mlkem = SimpleNamespace(
        MLKEM768PublicKey=FakeKEM768Pub,
        MLKEM768PrivateKey=FakeKEM768Priv,
        MLKEM1024PublicKey=FakeKEM1024Pub,
        MLKEM1024PrivateKey=FakeKEM1024Priv,
    )
    fake_mldsa = SimpleNamespace(
        MLDSA65PublicKey=FakeDSA65Pub,
        MLDSA65PrivateKey=FakeDSA65Priv,
        MLDSA87PublicKey=FakeDSA87Pub,
        MLDSA87PrivateKey=FakeDSA87Priv,
    )
    monkeypatch.setattr(
        "py_momo_sdk.pqc._load_cryptography_aead",
        lambda: SimpleNamespace(AESGCM=FakeAESGCM),
    )
    monkeypatch.setattr(
        "py_momo_sdk.pqc._load_cryptography_pqc",
        lambda: (fake_serialization, fake_mlkem, fake_mldsa),
    )

    # AES-256-GCM + EncryptedOrangeContextStore rotation
    k1 = generate_aes256_key()
    k2 = generate_aes256_key()
    inner = _InMemoryOrangeContextStore()
    store1 = EncryptedOrangeContextStore(inner, k1, key_id="v1")
    store1.set("pt-1", "ord-1", "5000", "XOF")
    store1.set_notif_token("pt-1", "secret-notif-1")
    # Inner store must NOT contain plaintext values
    raw_stored = inner.get("pt-1")
    assert raw_stored is not None and "ord-1" not in raw_stored[1]
    assert inner.get_notif_token("pt-1") != "secret-notif-1"
    # Rotate to k2 while keeping k1 in previous_keys
    store2 = EncryptedOrangeContextStore(
        inner, k2, key_id="v2", previous_keys={"v1": k1}
    )
    assert store2.get("pt-1") == ("ord-1", "5000", "XOF")
    assert store2.get_notif_token("pt-1") == "secret-notif-1"
    assert store2.get("missing") is None
    assert store2.get_notif_token("missing") is None

    # Ciphertext transplantation to another pay_token fails AAD check
    inner.set("pt-2", raw_stored[0], raw_stored[1], raw_stored[2])
    with pytest.raises(CryptoError, match="Failed to decrypt"):
        store2.get("pt-2")

    # Non-encrypted record fails cleanly
    inner.set("pt-plain", "ord-raw", "100", "XOF")
    with pytest.raises(CryptoError, match="not a valid encrypted envelope"):
        store2.get("pt-plain")

    # ML-KEM-768 and ML-KEM-1024 envelopes
    for kem_alg in ("ML-KEM-768", "ML-KEM-1024"):
        kp = generate_ml_kem_keypair(kem_alg, key_id="kem-1")
        env = seal_pqc_envelope(
            "hello pqc", kp.public_key_pem, aad="ctx", key_id="kem-1"
        )
        assert (
            open_pqc_envelope(env.to_json(), kp.private_key_pem, aad="ctx")
            == b"hello pqc"
        )
        with pytest.raises(CryptoError):
            open_pqc_envelope(env, kp.private_key_pem, aad="wrong-ctx")

    # Algorithm mismatch rejected
    kp768 = generate_ml_kem_keypair("ML-KEM-768")
    kp1024 = generate_ml_kem_keypair("ML-KEM-1024")
    env768 = seal_pqc_envelope(b"secret", kp768.public_key_pem)
    with pytest.raises(CryptoError, match="does not match"):
        open_pqc_envelope(env768, kp1024.private_key_pem)

    # ML-DSA-65 & ML-DSA-87 + SignedPaymentEvent
    for dsa_alg in ("ML-DSA-65", "ML-DSA-87"):
        skp = generate_ml_dsa_keypair(dsa_alg, key_id="sig-1")
        sig = sign_pqc_payload("event-data", skp.private_key_pem, key_id="sig-1")
        assert (
            verify_pqc_payload("event-data", sig.to_json(), skp.public_key_pem) is True
        )
        with pytest.raises(CryptoError, match="context does not match"):
            verify_pqc_payload(
                "event-data", sig, skp.public_key_pem, expected_context=b"other"
            )
        with pytest.raises(CryptoError, match="verification failed"):
            verify_pqc_payload("tampered", sig, skp.public_key_pem)

        res = PaymentResult(
            provider="mtn_momo",
            reference_id="ref-123",
            status=NormalizedStatus.SUCCEEDED,
            amount="1500",
            currency="UGX",
            provider_transaction_id="fin-99",
            external_id="inv-99",
            raw_status="SUCCESSFUL",
            source=ObservationSource.WEBHOOK,
            finality=StatusFinality.FINAL,
            supports_status_polling=True,
            observed_at=datetime(2026, 12, 3, 8, 0, 0, 123456, tzinfo=timezone.utc),
        )
        signed_evt = sign_payment_result(res, skp.private_key_pem, key_id="sig-1")
        verified = verify_payment_result(signed_evt.to_json(), skp.public_key_pem)
        assert verified.provider == "mtn_momo"
        assert verified.reference_id == "ref-123"
        assert verified.status == NormalizedStatus.SUCCEEDED
        assert verified.amount == "1500"
        assert verified.currency == "UGX"
        assert verified.finality == StatusFinality.FINAL


@pytest.mark.skipif(not is_pqc_supported(), reason="cryptography>=50.0.2 not installed")
def test_real_aes256_gcm_and_encrypted_orange_store() -> None:
    key = generate_aes256_key()
    other_key = generate_aes256_key()

    env = seal_aes256_gcm(
        b"sensitive payment payload", key, aad=b"tenant:1", key_id="k1"
    )
    serialized = env.to_json()
    assert (
        open_aes256_gcm(serialized, key, aad=b"tenant:1")
        == b"sensitive payment payload"
    )

    # Wrong key, wrong AAD, tampered kid, tampered ct all fail closed
    with pytest.raises(CryptoError):
        open_aes256_gcm(env, other_key, aad=b"tenant:1")
    with pytest.raises(CryptoError):
        open_aes256_gcm(env, key, aad=b"tenant:2")
    tampered_kid = AesGcmEnvelope(nonce=env.nonce, ct=env.ct, kid="k2")
    with pytest.raises(CryptoError):
        open_aes256_gcm(tampered_kid, key, aad=b"tenant:1")
    with pytest.raises(CryptoError, match="nonce length"):
        open_aes256_gcm(AesGcmEnvelope(nonce=_b64url_encode(b"short"), ct=env.ct), key)
    with pytest.raises(CryptoError, match="ciphertext length"):
        open_aes256_gcm(
            AesGcmEnvelope(nonce=env.nonce, ct=_b64url_encode(b"tiny")), key
        )

    # Real EncryptedOrangeContextStore with sequence previous_keys rotation
    inner = _InMemoryOrangeContextStore()
    store_v1 = EncryptedOrangeContextStore(inner, key, key_id="k1")
    store_v1.set("pay_tok_1", "ord_1", "1000", "XOF")
    store_v1.set_notif_token("pay_tok_1", "notif_secret_123")
    store_v2 = EncryptedOrangeContextStore(
        inner, other_key, key_id="k2", previous_keys=[key]
    )
    assert store_v2.get("pay_tok_1") == ("ord_1", "1000", "XOF")
    assert store_v2.get_notif_token("pay_tok_1") == "notif_secret_123"


@pytest.mark.skipif(not is_pqc_supported(), reason="cryptography>=50.0.2 not installed")
@pytest.mark.parametrize("algorithm", ["ML-KEM-768", "ML-KEM-1024"])
def test_real_ml_kem_envelope_roundtrip_and_tamper_detection(algorithm: str) -> None:
    kp = generate_ml_kem_keypair(algorithm, key_id="kem-prod-1")
    wrong_kp = generate_ml_kem_keypair(algorithm, key_id="kem-prod-2")
    assert "BEGIN PUBLIC KEY" in kp.public_key_pem
    assert "BEGIN PRIVATE KEY" in kp.private_key_pem

    envelope = seal_pqc_envelope(
        b'{"order":"inv-42","amount":"50000"}',
        kp.public_key_pem,
        aad=b"merchant:m1",
        key_id=kp.key_id,
    )
    assert envelope.alg == f"{algorithm}+HKDF-SHA256+AES-256-GCM"
    opened = open_pqc_envelope(
        envelope.to_json(), kp.private_key_pem, aad=b"merchant:m1"
    )
    assert opened == b'{"order":"inv-42","amount":"50000"}'

    # Wrong private key, wrong AAD, tampered salt, tampered kem_ct all fail
    with pytest.raises(CryptoError):
        open_pqc_envelope(envelope, wrong_kp.private_key_pem, aad=b"merchant:m1")
    with pytest.raises(CryptoError):
        open_pqc_envelope(envelope, kp.private_key_pem, aad=b"merchant:other")
    bad_salt = PqcEnvelope(
        alg=envelope.alg,
        kem_ct=envelope.kem_ct,
        salt=_b64url_encode(b"x" * 32),
        nonce=envelope.nonce,
        ct=envelope.ct,
        kid=envelope.kid,
    )
    with pytest.raises(CryptoError):
        open_pqc_envelope(bad_salt, kp.private_key_pem, aad=b"merchant:m1")
    with pytest.raises(CryptoError, match="salt length"):
        open_pqc_envelope(
            PqcEnvelope(
                alg=envelope.alg,
                kem_ct=envelope.kem_ct,
                salt=_b64url_encode(b"short"),
                nonce=envelope.nonce,
                ct=envelope.ct,
            ),
            kp.private_key_pem,
        )
    with pytest.raises(CryptoError, match="Invalid recipient ML-KEM public key"):
        seal_pqc_envelope(b"x", "not-a-pem")
    with pytest.raises(CryptoError, match="Invalid recipient ML-KEM private key"):
        open_pqc_envelope(envelope, "not-a-pem")


@pytest.mark.skipif(not is_pqc_supported(), reason="cryptography>=50.0.2 not installed")
@pytest.mark.parametrize("algorithm", ["ML-DSA-65", "ML-DSA-87"])
def test_real_ml_dsa_signatures_and_payment_result_signing(algorithm: str) -> None:
    kp = generate_ml_dsa_keypair(algorithm, key_id="signer-2026")
    other_kp = generate_ml_dsa_keypair(algorithm)
    sig = sign_pqc_payload(
        b"settlement-ledger-entry",
        kp.private_key_pem,
        context=b"momo-sdk:ledger:v1",
        key_id=kp.key_id,
    )
    assert sig.alg == algorithm
    assert (
        verify_pqc_payload(
            b"settlement-ledger-entry",
            sig.to_json(),
            kp.public_key_pem,
            expected_context=b"momo-sdk:ledger:v1",
        )
        is True
    )
    with pytest.raises(CryptoError):
        verify_pqc_payload(b"settlement-ledger-entry", sig, other_kp.public_key_pem)
    with pytest.raises(CryptoError):
        verify_pqc_payload(b"modified-entry", sig, kp.public_key_pem)

    # Wrong key type rejected (ML-KEM key passed to ML-DSA)
    kem_kp = generate_ml_kem_keypair("ML-KEM-768")
    with pytest.raises(CryptoError, match="ML-DSA-65 or ML-DSA-87 private key"):
        sign_pqc_payload(b"x", kem_kp.private_key_pem)
    with pytest.raises(CryptoError, match="ML-DSA-65 or ML-DSA-87 public key"):
        verify_pqc_payload(b"x", sig, kem_kp.public_key_pem)
    with pytest.raises(CryptoError, match="ML-KEM-768 or ML-KEM-1024 public key"):
        seal_pqc_envelope(b"x", kp.public_key_pem)

    # PaymentResult signing & verification roundtrip
    result = PaymentResult(
        provider="paystack",
        reference_id="ps-ref-1001",
        status=NormalizedStatus.SUCCEEDED,
        amount="250.00",
        currency="NGN",
        provider_transaction_id="302961",
        external_id="order-1001",
        raw_status="success",
        source=ObservationSource.WEBHOOK,
        finality=StatusFinality.FINAL,
        supports_status_polling=True,
        observed_at=datetime(2026, 12, 3, 9, 30, 0, 500000, tzinfo=timezone.utc),
    )
    signed = sign_payment_result(result, kp.private_key_pem, key_id=kp.key_id)
    verified = verify_payment_result(signed.to_json(), kp.public_key_pem)
    assert verified.provider == "paystack"
    assert verified.reference_id == "ps-ref-1001"
    assert verified.status == NormalizedStatus.SUCCEEDED
    assert verified.amount == "250.00"
    assert verified.currency == "NGN"
    assert verified.finality == StatusFinality.FINAL

    # Tampered payment payload rejected
    tampered = json.loads(signed.to_json())
    tampered["payload"] = tampered["payload"].replace("250.00", "999999.00")
    with pytest.raises(CryptoError, match="verification failed"):
        verify_payment_result(json.dumps(tampered), kp.public_key_pem)
