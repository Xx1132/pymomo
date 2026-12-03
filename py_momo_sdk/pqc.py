from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import importlib
import json
import os
import re
import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from py_momo_sdk.exceptions import CryptoError
from py_momo_sdk.providers.models import (
    NormalizedStatus,
    ObservationSource,
    PaymentResult,
    StatusFinality,
)
from py_momo_sdk.providers.orange import OrangePaymentContextStore

_AES_256_KEY_BYTES = 32
_AES_GCM_NONCE_BYTES = 12
_AES_GCM_TAG_BYTES = 16
_HKDF_SALT_BYTES = 32
_MAX_KEY_ID_LEN = 128
_MAX_CONTEXT_BYTES = 255

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")

_AES_GCM_ALG = "AES-256-GCM"
_ML_KEM_ALGORITHMS = frozenset({"ML-KEM-768", "ML-KEM-1024"})
_ML_DSA_ALGORITHMS = frozenset({"ML-DSA-65", "ML-DSA-87"})
_PQC_ENVELOPE_ALG_TO_KEM: dict[str, str] = {
    "ML-KEM-768+HKDF-SHA256+AES-256-GCM": "ML-KEM-768",
    "ML-KEM-1024+HKDF-SHA256+AES-256-GCM": "ML-KEM-1024",
}
_KEM_TO_PQC_ENVELOPE_ALG: dict[str, str] = {
    v: k for k, v in _PQC_ENVELOPE_ALG_TO_KEM.items()
}

_DEFAULT_SIGNATURE_CONTEXT = b"momo-sdk:event:v1"
_PAYMENT_RESULT_CONTEXT = b"momo-sdk:payment-result:v1"
_ORANGE_ENC_MARKER = "__enc_v1__"
_ORANGE_ENC_CURRENCY = "ENC"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str, *, field_name: str) -> bytes:
    if not isinstance(value, str) or not _B64URL_RE.fullmatch(value):
        raise CryptoError(f"Invalid base64url encoding in '{field_name}'")
    padding = "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode((value + padding).encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise CryptoError(f"Invalid base64url encoding in '{field_name}'") from exc


def _to_bytes(value: bytes | bytearray | str, *, field_name: str) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    raise TypeError(f"{field_name} must be bytes or str")


def _validate_aes_key(key: bytes, *, field_name: str = "key") -> bytes:
    if isinstance(key, bytearray):
        key = bytes(key)
    if not isinstance(key, bytes) or len(key) != _AES_256_KEY_BYTES:
        raise ValueError(
            f"{field_name} must be exactly {_AES_256_KEY_BYTES} bytes (256 bits)"
        )
    return key


def _validate_key_id(key_id: str | None) -> str | None:
    if key_id is None:
        return None
    if not isinstance(key_id, str) or not key_id.strip():
        raise ValueError("key_id must be a non-empty string")
    if any(ch in key_id for ch in ("\x00", "\r", "\n")):
        raise ValueError("key_id must not contain control characters")
    cleaned = key_id.strip()
    if len(cleaned) > _MAX_KEY_ID_LEN:
        raise ValueError(f"key_id must not exceed {_MAX_KEY_ID_LEN} characters")
    return cleaned


def _validate_context(context: bytes | str) -> bytes:
    raw = _to_bytes(context, field_name="context")
    if len(raw) > _MAX_CONTEXT_BYTES:
        raise ValueError(f"context must not exceed {_MAX_CONTEXT_BYTES} bytes")
    return raw


def _hkdf_sha256(ikm: bytes, *, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """Derive key material using RFC 5869 HKDF-SHA256 (pure stdlib)."""
    actual_salt = salt if salt else b"\x00" * 32
    prk = hmac.new(actual_salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def _aes_gcm_aad(key_id: str | None, aad: bytes) -> bytes:
    kid_bytes = key_id.encode("utf-8") if key_id else b""
    return b"momo-sdk:aes256gcm:v1\x00" + kid_bytes + b"\x00" + aad


def _pqc_envelope_aad(alg: str, key_id: str | None, aad: bytes) -> bytes:
    kid_bytes = key_id.encode("utf-8") if key_id else b""
    return (
        b"momo-sdk:pqc-envelope:v1\x00"
        + alg.encode("ascii")
        + b"\x00"
        + kid_bytes
        + b"\x00"
        + aad
    )


def _pqc_envelope_hkdf_info(alg: str, kem_ct: bytes) -> bytes:
    return b"momo-sdk:pqc-envelope:v1:" + alg.encode("ascii") + b":" + kem_ct


def _mldsa_signing_input(context: bytes, payload: bytes) -> bytes:
    return (
        b"momo-sdk:mldsa:v1\x00" + struct.pack(">I", len(context)) + context + payload
    )


def _parse_json_object(raw: str | bytes, *, label: str) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
        parsed = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError) as exc:
        raise CryptoError(f"Malformed {label} JSON") from exc
    if not isinstance(parsed, dict):
        raise CryptoError(f"{label} must be a JSON object")
    return parsed


def _load_cryptography_aead() -> Any:
    try:
        return importlib.import_module("cryptography.hazmat.primitives.ciphers.aead")
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "Install 'cryptography>=50.0.2' (pip install py-momo-sdk[pqc]) "
            "to use AES-256-GCM and post-quantum cryptography helpers"
        ) from exc


def _load_cryptography_pqc() -> tuple[Any, Any, Any]:
    try:
        serialization = importlib.import_module(
            "cryptography.hazmat.primitives.serialization"
        )
        mlkem = importlib.import_module(
            "cryptography.hazmat.primitives.asymmetric.mlkem"
        )
        mldsa = importlib.import_module(
            "cryptography.hazmat.primitives.asymmetric.mldsa"
        )
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "Install 'cryptography>=50.0.2' (pip install py-momo-sdk[pqc]) "
            "to use ML-KEM and ML-DSA post-quantum cryptography"
        ) from exc
    return serialization, mlkem, mldsa


def _aes256_gcm_encrypt_raw(
    key: bytes, nonce: bytes, plaintext: bytes, aad: bytes
) -> bytes:
    aead_mod = _load_cryptography_aead()
    try:
        ct: bytes = aead_mod.AESGCM(key).encrypt(nonce, plaintext, aad)
        return ct
    except Exception as exc:
        raise CryptoError("AES-256-GCM encryption failed") from exc


def _aes256_gcm_decrypt_raw(
    key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes
) -> bytes:
    aead_mod = _load_cryptography_aead()
    try:
        pt: bytes = aead_mod.AESGCM(key).decrypt(nonce, ciphertext, aad)
        return pt
    except Exception as exc:
        raise CryptoError("AES-256-GCM authentication or decryption failed") from exc


def is_pqc_supported() -> bool:
    """Return True if the runtime has AES-256-GCM, ML-KEM, and ML-DSA support."""
    try:
        aead_mod = importlib.import_module(
            "cryptography.hazmat.primitives.ciphers.aead"
        )
        mlkem_mod = importlib.import_module(
            "cryptography.hazmat.primitives.asymmetric.mlkem"
        )
        mldsa_mod = importlib.import_module(
            "cryptography.hazmat.primitives.asymmetric.mldsa"
        )
    except Exception:
        return False
    return (
        getattr(aead_mod, "AESGCM", None) is not None
        and getattr(mlkem_mod, "MLKEM768PrivateKey", None) is not None
        and getattr(mldsa_mod, "MLDSA65PrivateKey", None) is not None
    )


@dataclass(frozen=True)
class PqcKeyPair:
    """PEM-encoded post-quantum key pair with redacted secret representation."""

    algorithm: str
    public_key_pem: str
    private_key_pem: str
    key_id: str | None = None

    def __repr__(self) -> str:
        return (
            f"PqcKeyPair(algorithm={self.algorithm!r}, "
            f"key_id={self.key_id!r}, "
            f"public_key_pem='<configured>', "
            f"private_key_pem='<redacted>')"
        )

    def __str__(self) -> str:
        return self.__repr__()


@dataclass(frozen=True)
class AesGcmEnvelope:
    """Versioned AES-256-GCM authenticated ciphertext envelope."""

    nonce: str
    ct: str
    v: int = 1
    alg: str = _AES_GCM_ALG
    kid: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "v": self.v,
            "alg": self.alg,
            "nonce": self.nonce,
            "ct": self.ct,
        }
        if self.kid is not None:
            out["kid"] = self.kid
        return out

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, raw: str | bytes) -> AesGcmEnvelope:
        data = _parse_json_object(raw, label="AesGcmEnvelope")
        version = data.get("v")
        alg = data.get("alg")
        nonce = data.get("nonce")
        ct = data.get("ct")
        kid = data.get("kid")
        if version != 1 or alg != _AES_GCM_ALG:
            raise CryptoError("Unsupported AesGcmEnvelope version or algorithm")
        if not isinstance(nonce, str) or not isinstance(ct, str):
            raise CryptoError("AesGcmEnvelope missing required nonce or ct fields")
        if kid is not None and not isinstance(kid, str):
            raise CryptoError("AesGcmEnvelope kid must be a string")
        return cls(v=1, alg=_AES_GCM_ALG, nonce=nonce, ct=ct, kid=kid)


@dataclass(frozen=True)
class PqcEnvelope:
    """Versioned ML-KEM + HKDF-SHA256 + AES-256-GCM authenticated envelope."""

    alg: str
    kem_ct: str
    salt: str
    nonce: str
    ct: str
    v: int = 1
    kid: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "v": self.v,
            "alg": self.alg,
            "kem_ct": self.kem_ct,
            "salt": self.salt,
            "nonce": self.nonce,
            "ct": self.ct,
        }
        if self.kid is not None:
            out["kid"] = self.kid
        return out

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, raw: str | bytes) -> PqcEnvelope:
        data = _parse_json_object(raw, label="PqcEnvelope")
        version = data.get("v")
        alg = data.get("alg")
        kem_ct = data.get("kem_ct")
        salt = data.get("salt")
        nonce = data.get("nonce")
        ct = data.get("ct")
        kid = data.get("kid")
        if (
            version != 1
            or not isinstance(alg, str)
            or alg not in _PQC_ENVELOPE_ALG_TO_KEM
        ):
            raise CryptoError("Unsupported PqcEnvelope version or algorithm")
        if not all(isinstance(x, str) for x in (kem_ct, salt, nonce, ct)):
            raise CryptoError("PqcEnvelope missing required ciphertext fields")
        if kid is not None and not isinstance(kid, str):
            raise CryptoError("PqcEnvelope kid must be a string")
        return cls(
            v=1,
            alg=alg,
            kem_ct=str(kem_ct),
            salt=str(salt),
            nonce=str(nonce),
            ct=str(ct),
            kid=kid,
        )


@dataclass(frozen=True)
class PqcSignature:
    """Versioned ML-DSA detached digital signature with domain-separation context."""

    alg: str
    sig: str
    ctx: str
    v: int = 1
    kid: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "v": self.v,
            "alg": self.alg,
            "sig": self.sig,
            "ctx": self.ctx,
        }
        if self.kid is not None:
            out["kid"] = self.kid
        return out

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, raw: str | bytes) -> PqcSignature:
        data = _parse_json_object(raw, label="PqcSignature")
        version = data.get("v")
        alg = data.get("alg")
        sig = data.get("sig")
        ctx = data.get("ctx")
        kid = data.get("kid")
        if version != 1 or not isinstance(alg, str) or alg not in _ML_DSA_ALGORITHMS:
            raise CryptoError("Unsupported PqcSignature version or algorithm")
        if not isinstance(sig, str) or not isinstance(ctx, str):
            raise CryptoError("PqcSignature missing required sig or ctx fields")
        if kid is not None and not isinstance(kid, str):
            raise CryptoError("PqcSignature kid must be a string")
        return cls(v=1, alg=alg, sig=sig, ctx=ctx, kid=kid)


@dataclass(frozen=True)
class SignedPaymentEvent:
    """Canonical PaymentResult snapshot signed with ML-DSA for cross-service verification."""

    payload: str
    signature: PqcSignature
    v: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "v": self.v,
            "payload": self.payload,
            "signature": self.signature.to_dict(),
        }

    def to_json(self) -> str:
        return json.dumps(
            self.to_dict(), separators=(",", ":"), sort_keys=True, ensure_ascii=False
        )

    @classmethod
    def from_json(cls, raw: str | bytes) -> SignedPaymentEvent:
        data = _parse_json_object(raw, label="SignedPaymentEvent")
        version = data.get("v")
        payload = data.get("payload")
        sig_obj = data.get("signature")
        if (
            version != 1
            or not isinstance(payload, str)
            or not isinstance(sig_obj, dict)
        ):
            raise CryptoError("Malformed SignedPaymentEvent structure")
        sig = PqcSignature.from_json(json.dumps(sig_obj))
        return cls(v=1, payload=payload, signature=sig)


def generate_aes256_key() -> bytes:
    """Generate a cryptographically random 32-byte (256-bit) AES key."""
    return os.urandom(_AES_256_KEY_BYTES)


def seal_aes256_gcm(
    plaintext: bytes | str,
    key: bytes,
    *,
    aad: bytes | str = b"",
    key_id: str | None = None,
) -> AesGcmEnvelope:
    """Encrypt and authenticate data with AES-256-GCM and a fresh 96-bit nonce."""
    validated_key = _validate_aes_key(key)
    validated_kid = _validate_key_id(key_id)
    pt_bytes = _to_bytes(plaintext, field_name="plaintext")
    aad_bytes = _to_bytes(aad, field_name="aad")

    nonce = os.urandom(_AES_GCM_NONCE_BYTES)
    eff_aad = _aes_gcm_aad(validated_kid, aad_bytes)
    ct = _aes256_gcm_encrypt_raw(validated_key, nonce, pt_bytes, eff_aad)
    return AesGcmEnvelope(
        v=1,
        alg=_AES_GCM_ALG,
        nonce=_b64url_encode(nonce),
        ct=_b64url_encode(ct),
        kid=validated_kid,
    )


def open_aes256_gcm(
    envelope: AesGcmEnvelope | str | bytes,
    key: bytes,
    *,
    aad: bytes | str = b"",
) -> bytes:
    """Authenticate and decrypt an ``AesGcmEnvelope`` with AES-256-GCM."""
    validated_key = _validate_aes_key(key)
    aad_bytes = _to_bytes(aad, field_name="aad")
    env = (
        envelope
        if isinstance(envelope, AesGcmEnvelope)
        else AesGcmEnvelope.from_json(envelope)
    )
    if env.v != 1 or env.alg != _AES_GCM_ALG:
        raise CryptoError("Unsupported AesGcmEnvelope version or algorithm")
    nonce = _b64url_decode(env.nonce, field_name="nonce")
    ct = _b64url_decode(env.ct, field_name="ct")
    if len(nonce) != _AES_GCM_NONCE_BYTES:
        raise CryptoError("Invalid AES-256-GCM nonce length")
    if len(ct) < _AES_GCM_TAG_BYTES:
        raise CryptoError("Invalid AES-256-GCM ciphertext length")
    eff_aad = _aes_gcm_aad(env.kid, aad_bytes)
    return _aes256_gcm_decrypt_raw(validated_key, nonce, ct, eff_aad)


class EncryptedOrangeContextStore:
    """AES-256-GCM encrypting decorator for any ``OrangePaymentContextStore``.

    Protects persisted Orange Money payment context and ``notif_token`` values
    against plaintext database or cache exposure, binds every ciphertext to its
    ``pay_token`` via AAD to prevent record-swap attacks, and supports zero-downtime
    key rotation via ``previous_keys``.
    """

    def __init__(
        self,
        inner: OrangePaymentContextStore,
        key: bytes,
        *,
        key_id: str | None = None,
        previous_keys: Sequence[bytes] | Mapping[str, bytes] = (),
    ) -> None:
        self._inner = inner
        self._primary_key = _validate_aes_key(key)
        self._key_id = _validate_key_id(key_id)
        self._previous_by_id: dict[str, bytes] = {}
        self._fallback_keys: list[bytes] = []
        if isinstance(previous_keys, Mapping):
            for kid, prev_key in previous_keys.items():
                clean_kid = _validate_key_id(kid)
                valid_key = _validate_aes_key(
                    prev_key, field_name=f"previous_keys[{kid!r}]"
                )
                if clean_kid is not None:
                    self._previous_by_id[clean_kid] = valid_key
                self._fallback_keys.append(valid_key)
        else:
            for idx, prev_key in enumerate(previous_keys):
                self._fallback_keys.append(
                    _validate_aes_key(prev_key, field_name=f"previous_keys[{idx}]")
                )

    def __repr__(self) -> str:
        return (
            f"EncryptedOrangeContextStore(key_id={self._key_id!r}, "
            f"key='<redacted>', previous_keys_count={len(self._fallback_keys)})"
        )

    def __str__(self) -> str:
        return self.__repr__()

    def _decrypt_with_rotation(self, encoded_envelope: str, aad: bytes) -> bytes:
        env = AesGcmEnvelope.from_json(encoded_envelope)
        candidates: list[bytes] = []
        if env.kid is not None:
            if self._key_id == env.kid:
                candidates.append(self._primary_key)
            if env.kid in self._previous_by_id:
                candidates.append(self._previous_by_id[env.kid])
        if self._primary_key not in candidates:
            candidates.append(self._primary_key)
        for fallback in self._fallback_keys:
            if fallback not in candidates:
                candidates.append(fallback)
        for candidate_key in candidates:
            try:
                return open_aes256_gcm(env, candidate_key, aad=aad)
            except CryptoError:
                continue
        raise CryptoError("Failed to decrypt stored Orange payment context")

    def set(self, pay_token: str, order_id: str, amount: str, currency: str) -> None:
        payload = json.dumps(
            {"order_id": order_id, "amount": amount, "currency": currency},
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        aad = f"momo-sdk:orange-ctx:v1:{pay_token}".encode()
        envelope = seal_aes256_gcm(
            payload, self._primary_key, aad=aad, key_id=self._key_id
        )
        self._inner.set(
            pay_token, _ORANGE_ENC_MARKER, envelope.to_json(), _ORANGE_ENC_CURRENCY
        )

    def get(self, pay_token: str) -> tuple[str, str, str] | None:
        stored = self._inner.get(pay_token)
        if stored is None:
            return None
        marker, encoded_envelope, currency_marker = stored
        if marker != _ORANGE_ENC_MARKER or currency_marker != _ORANGE_ENC_CURRENCY:
            raise CryptoError(
                "Stored Orange payment context is not a valid encrypted envelope"
            )
        aad = f"momo-sdk:orange-ctx:v1:{pay_token}".encode()
        plaintext = self._decrypt_with_rotation(encoded_envelope, aad)
        data = _parse_json_object(plaintext, label="OrangePaymentContext")
        order_id = data.get("order_id")
        amount = data.get("amount")
        currency = data.get("currency")
        if not all(isinstance(v, str) for v in (order_id, amount, currency)):
            raise CryptoError("Decrypted Orange payment context is malformed")
        return str(order_id), str(amount), str(currency)

    def set_notif_token(self, pay_token: str, notif_token: str) -> None:
        aad = f"momo-sdk:orange-notif:v1:{pay_token}".encode()
        envelope = seal_aes256_gcm(
            notif_token.encode("utf-8"),
            self._primary_key,
            aad=aad,
            key_id=self._key_id,
        )
        self._inner.set_notif_token(pay_token, envelope.to_json())

    def get_notif_token(self, pay_token: str) -> str | None:
        stored = self._inner.get_notif_token(pay_token)
        if stored is None:
            return None
        aad = f"momo-sdk:orange-notif:v1:{pay_token}".encode()
        plaintext = self._decrypt_with_rotation(stored, aad)
        try:
            return plaintext.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CryptoError(
                "Decrypted Orange notif_token is not valid UTF-8"
            ) from exc


def generate_ml_kem_keypair(
    algorithm: str = "ML-KEM-768", *, key_id: str | None = None
) -> PqcKeyPair:
    """Generate a NIST FIPS 203 ML-KEM-768 or ML-KEM-1024 key pair in SPKI/PKCS8 PEM format."""
    if algorithm not in _ML_KEM_ALGORITHMS:
        raise ValueError("algorithm must be 'ML-KEM-768' or 'ML-KEM-1024'")
    validated_kid = _validate_key_id(key_id)
    serialization, mlkem, _ = _load_cryptography_pqc()
    cls = (
        mlkem.MLKEM768PrivateKey
        if algorithm == "ML-KEM-768"
        else mlkem.MLKEM1024PrivateKey
    )
    priv = cls.generate()
    pub_pem = (
        priv.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return PqcKeyPair(
        algorithm=algorithm,
        public_key_pem=pub_pem,
        private_key_pem=priv_pem,
        key_id=validated_kid,
    )


def seal_pqc_envelope(
    plaintext: bytes | str,
    recipient_public_key_pem: str,
    *,
    aad: bytes | str = b"",
    key_id: str | None = None,
) -> PqcEnvelope:
    """Seal data to a recipient's ML-KEM public key using ML-KEM + HKDF-SHA256 + AES-256-GCM."""
    if (
        not isinstance(recipient_public_key_pem, str)
        or not recipient_public_key_pem.strip()
    ):
        raise ValueError("recipient_public_key_pem must be a non-empty PEM string")
    validated_kid = _validate_key_id(key_id)
    pt_bytes = _to_bytes(plaintext, field_name="plaintext")
    aad_bytes = _to_bytes(aad, field_name="aad")

    serialization, mlkem, _ = _load_cryptography_pqc()
    try:
        pub_key = serialization.load_pem_public_key(
            recipient_public_key_pem.encode("utf-8")
        )
    except Exception as exc:
        raise CryptoError("Invalid recipient ML-KEM public key PEM") from exc

    if isinstance(pub_key, mlkem.MLKEM768PublicKey):
        kem_alg = "ML-KEM-768"
    elif isinstance(pub_key, mlkem.MLKEM1024PublicKey):
        kem_alg = "ML-KEM-1024"
    else:
        raise CryptoError(
            "recipient_public_key_pem must be an ML-KEM-768 or ML-KEM-1024 public key"
        )

    alg = _KEM_TO_PQC_ENVELOPE_ALG[kem_alg]
    # Note: cryptography's MLKEM*.encapsulate() returns (shared_secret, ciphertext).
    shared_secret, kem_ct = pub_key.encapsulate()
    salt = os.urandom(_HKDF_SALT_BYTES)
    dek = _hkdf_sha256(
        shared_secret,
        salt=salt,
        info=_pqc_envelope_hkdf_info(alg, kem_ct),
        length=_AES_256_KEY_BYTES,
    )
    nonce = os.urandom(_AES_GCM_NONCE_BYTES)
    eff_aad = _pqc_envelope_aad(alg, validated_kid, aad_bytes)
    ct = _aes256_gcm_encrypt_raw(dek, nonce, pt_bytes, eff_aad)

    return PqcEnvelope(
        v=1,
        alg=alg,
        kem_ct=_b64url_encode(kem_ct),
        salt=_b64url_encode(salt),
        nonce=_b64url_encode(nonce),
        ct=_b64url_encode(ct),
        kid=validated_kid,
    )


def open_pqc_envelope(
    envelope: PqcEnvelope | str | bytes,
    recipient_private_key_pem: str,
    *,
    aad: bytes | str = b"",
) -> bytes:
    """Open a ``PqcEnvelope`` using the recipient's ML-KEM private key."""
    if (
        not isinstance(recipient_private_key_pem, str)
        or not recipient_private_key_pem.strip()
    ):
        raise ValueError("recipient_private_key_pem must be a non-empty PEM string")
    aad_bytes = _to_bytes(aad, field_name="aad")
    env = (
        envelope
        if isinstance(envelope, PqcEnvelope)
        else PqcEnvelope.from_json(envelope)
    )
    expected_kem_alg = _PQC_ENVELOPE_ALG_TO_KEM.get(env.alg)
    if env.v != 1 or expected_kem_alg is None:
        raise CryptoError("Unsupported PqcEnvelope version or algorithm")

    kem_ct = _b64url_decode(env.kem_ct, field_name="kem_ct")
    salt = _b64url_decode(env.salt, field_name="salt")
    nonce = _b64url_decode(env.nonce, field_name="nonce")
    ct = _b64url_decode(env.ct, field_name="ct")
    if len(salt) != _HKDF_SALT_BYTES:
        raise CryptoError("Invalid PqcEnvelope salt length")
    if len(nonce) != _AES_GCM_NONCE_BYTES:
        raise CryptoError("Invalid PqcEnvelope nonce length")
    if len(ct) < _AES_GCM_TAG_BYTES:
        raise CryptoError("Invalid PqcEnvelope ciphertext length")

    serialization, mlkem, _ = _load_cryptography_pqc()
    try:
        priv_key = serialization.load_pem_private_key(
            recipient_private_key_pem.encode("utf-8"), password=None
        )
    except Exception as exc:
        raise CryptoError("Invalid recipient ML-KEM private key PEM") from exc

    if isinstance(priv_key, mlkem.MLKEM768PrivateKey):
        actual_kem_alg = "ML-KEM-768"
    elif isinstance(priv_key, mlkem.MLKEM1024PrivateKey):
        actual_kem_alg = "ML-KEM-1024"
    else:
        raise CryptoError(
            "recipient_private_key_pem must be an ML-KEM-768 or ML-KEM-1024 private key"
        )
    if actual_kem_alg != expected_kem_alg:
        raise CryptoError(
            "Envelope algorithm does not match recipient private key algorithm"
        )

    try:
        shared_secret: bytes = priv_key.decapsulate(kem_ct)
    except Exception as exc:
        raise CryptoError("ML-KEM decapsulation failed") from exc

    dek = _hkdf_sha256(
        shared_secret,
        salt=salt,
        info=_pqc_envelope_hkdf_info(env.alg, kem_ct),
        length=_AES_256_KEY_BYTES,
    )
    eff_aad = _pqc_envelope_aad(env.alg, env.kid, aad_bytes)
    return _aes256_gcm_decrypt_raw(dek, nonce, ct, eff_aad)


def generate_ml_dsa_keypair(
    algorithm: str = "ML-DSA-65", *, key_id: str | None = None
) -> PqcKeyPair:
    """Generate a NIST FIPS 204 ML-DSA-65 or ML-DSA-87 key pair in SPKI/PKCS8 PEM format."""
    if algorithm not in _ML_DSA_ALGORITHMS:
        raise ValueError("algorithm must be 'ML-DSA-65' or 'ML-DSA-87'")
    validated_kid = _validate_key_id(key_id)
    serialization, _, mldsa = _load_cryptography_pqc()
    cls = (
        mldsa.MLDSA65PrivateKey if algorithm == "ML-DSA-65" else mldsa.MLDSA87PrivateKey
    )
    priv = cls.generate()
    pub_pem = (
        priv.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return PqcKeyPair(
        algorithm=algorithm,
        public_key_pem=pub_pem,
        private_key_pem=priv_pem,
        key_id=validated_kid,
    )


def sign_pqc_payload(
    payload: bytes | str,
    private_key_pem: str,
    *,
    context: bytes | str = _DEFAULT_SIGNATURE_CONTEXT,
    key_id: str | None = None,
) -> PqcSignature:
    """Sign arbitrary payload bytes with ML-DSA-65 or ML-DSA-87 and domain separation."""
    if not isinstance(private_key_pem, str) or not private_key_pem.strip():
        raise ValueError("private_key_pem must be a non-empty PEM string")
    validated_kid = _validate_key_id(key_id)
    payload_bytes = _to_bytes(payload, field_name="payload")
    ctx_bytes = _validate_context(context)

    serialization, _, mldsa = _load_cryptography_pqc()
    try:
        priv_key = serialization.load_pem_private_key(
            private_key_pem.encode("utf-8"), password=None
        )
    except Exception as exc:
        raise CryptoError("Invalid ML-DSA private key PEM") from exc

    if isinstance(priv_key, mldsa.MLDSA65PrivateKey):
        alg = "ML-DSA-65"
    elif isinstance(priv_key, mldsa.MLDSA87PrivateKey):
        alg = "ML-DSA-87"
    else:
        raise CryptoError(
            "private_key_pem must be an ML-DSA-65 or ML-DSA-87 private key"
        )

    signing_input = _mldsa_signing_input(ctx_bytes, payload_bytes)
    sig_bytes: bytes = priv_key.sign(signing_input)
    return PqcSignature(
        v=1,
        alg=alg,
        sig=_b64url_encode(sig_bytes),
        ctx=_b64url_encode(ctx_bytes),
        kid=validated_kid,
    )


def verify_pqc_payload(
    payload: bytes | str,
    signature: PqcSignature | str | bytes,
    public_key_pem: str,
    *,
    expected_context: bytes | str | None = None,
) -> bool:
    """Verify an ML-DSA signature over ``payload``; raises ``CryptoError`` on failure."""
    if not isinstance(public_key_pem, str) or not public_key_pem.strip():
        raise ValueError("public_key_pem must be a non-empty PEM string")
    payload_bytes = _to_bytes(payload, field_name="payload")
    sig_obj = (
        signature
        if isinstance(signature, PqcSignature)
        else PqcSignature.from_json(signature)
    )
    if sig_obj.v != 1 or sig_obj.alg not in _ML_DSA_ALGORITHMS:
        raise CryptoError("Unsupported PqcSignature version or algorithm")

    sig_bytes = _b64url_decode(sig_obj.sig, field_name="sig")
    ctx_bytes = _b64url_decode(sig_obj.ctx, field_name="ctx")
    if len(ctx_bytes) > _MAX_CONTEXT_BYTES:
        raise CryptoError("Signature context exceeds maximum length")
    if expected_context is not None:
        exp_ctx = _validate_context(expected_context)
        if not hmac.compare_digest(ctx_bytes, exp_ctx):
            raise CryptoError("Signature context does not match expected context")

    serialization, _, mldsa = _load_cryptography_pqc()
    try:
        pub_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    except Exception as exc:
        raise CryptoError("Invalid ML-DSA public key PEM") from exc

    if isinstance(pub_key, mldsa.MLDSA65PublicKey):
        actual_alg = "ML-DSA-65"
    elif isinstance(pub_key, mldsa.MLDSA87PublicKey):
        actual_alg = "ML-DSA-87"
    else:
        raise CryptoError("public_key_pem must be an ML-DSA-65 or ML-DSA-87 public key")
    if actual_alg != sig_obj.alg:
        raise CryptoError("Signature algorithm does not match public key algorithm")

    signing_input = _mldsa_signing_input(ctx_bytes, payload_bytes)
    try:
        pub_key.verify(sig_bytes, signing_input)
    except Exception as exc:
        raise CryptoError("ML-DSA signature verification failed") from exc
    return True


def _format_utc_iso_millis(dt: datetime) -> str:
    utc_dt = (
        dt.replace(tzinfo=timezone.utc)
        if dt.tzinfo is None
        else dt.astimezone(timezone.utc)
    )
    millis = utc_dt.microsecond // 1000
    return f"{utc_dt.strftime('%Y-%m-%dT%H:%M:%S')}.{millis:03d}Z"


def _canonicalize_payment_result(result: PaymentResult) -> str:
    body = {
        "amount": result.amount,
        "checkout_url": result.checkout_url,
        "currency": result.currency,
        "external_id": result.external_id,
        "finality": result.finality.value,
        "observed_at": _format_utc_iso_millis(result.observed_at),
        "provider": result.provider,
        "provider_transaction_id": result.provider_transaction_id,
        "raw_status": result.raw_status,
        "reason": result.reason,
        "reference_id": result.reference_id,
        "source": result.source.value,
        "status": result.status.value,
        "supports_status_polling": result.supports_status_polling,
    }
    return json.dumps(body, separators=(",", ":"), sort_keys=True, ensure_ascii=False)


def sign_payment_result(
    result: PaymentResult,
    private_key_pem: str,
    *,
    key_id: str | None = None,
) -> SignedPaymentEvent:
    """Sign a normalized ``PaymentResult`` with ML-DSA for cross-service verification."""
    if not isinstance(result, PaymentResult):
        raise TypeError("result must be a PaymentResult instance")
    canonical_payload = _canonicalize_payment_result(result)
    signature = sign_pqc_payload(
        canonical_payload.encode("utf-8"),
        private_key_pem,
        context=_PAYMENT_RESULT_CONTEXT,
        key_id=key_id,
    )
    return SignedPaymentEvent(v=1, payload=canonical_payload, signature=signature)


def verify_payment_result(
    event: SignedPaymentEvent | str | bytes,
    public_key_pem: str,
) -> PaymentResult:
    """Verify a ``SignedPaymentEvent`` with ML-DSA and return its ``PaymentResult``."""
    signed_event = (
        event
        if isinstance(event, SignedPaymentEvent)
        else SignedPaymentEvent.from_json(event)
    )
    verify_pqc_payload(
        signed_event.payload.encode("utf-8"),
        signed_event.signature,
        public_key_pem,
        expected_context=_PAYMENT_RESULT_CONTEXT,
    )
    data = _parse_json_object(signed_event.payload, label="SignedPaymentEvent payload")
    try:
        return PaymentResult(
            provider=str(data["provider"]),
            reference_id=str(data["reference_id"]),
            status=NormalizedStatus(data["status"]),
            amount=data.get("amount"),
            currency=data.get("currency"),
            provider_transaction_id=data.get("provider_transaction_id"),
            external_id=data.get("external_id"),
            checkout_url=data.get("checkout_url"),
            reason=data.get("reason"),
            raw_status=data.get("raw_status"),
            source=ObservationSource(data["source"]),
            finality=StatusFinality(data["finality"]),
            supports_status_polling=bool(data["supports_status_polling"]),
            observed_at=data["observed_at"],
        )
    except Exception as exc:
        raise CryptoError("Signed payment result payload is malformed") from exc
