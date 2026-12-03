from __future__ import annotations

import importlib
import re
import ssl
from dataclasses import dataclass

_VALID_TLS_VERSIONS = frozenset({"TLSv1.2", "TLSv1.3"})
_TLS12_AEAD_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL:!MD5:!DSS:!3DES:!RC4"
_OPENSSL_SEMVER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def _validate_tls_path(value: str, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty file path string")
    if any(ch in value for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"{field_name} must not contain control characters")
    return value.strip()


def _parse_openssl_version_tuple(
    version_str: str | None = None,
    version_info: tuple[int, ...] | None = None,
) -> tuple[int, int, int]:
    """Parse an OpenSSL semantic ``(major, minor, patch)`` tuple reliably."""
    raw_str = ssl.OPENSSL_VERSION if version_str is None else version_str
    match = _OPENSSL_SEMVER_RE.search(raw_str)
    if match:
        return int(match.group(1)), int(match.group(2)), int(match.group(3))
    info = ssl.OPENSSL_VERSION_INFO if version_info is None else version_info
    if len(info) >= 4:
        return int(info[0]), int(info[1]), int(info[3])
    if len(info) >= 3:
        return int(info[0]), int(info[1]), int(info[2])
    return (0, 0, 0)


def _has_cryptography_symbol(module_name: str, attr_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except Exception:
        return False
    return getattr(mod, attr_name, None) is not None


@dataclass(frozen=True)
class TlsConfig:
    """Outbound TLS and optional mTLS configuration for SDK HTTP clients.

    Enforces TLS 1.2 minimum (or strict TLS 1.3), strict certificate and
    hostname verification, ``OP_NO_COMPRESSION``, and AEAD-only TLS 1.2
    cipher suites. On Python runtimes linked against OpenSSL 3.5+, TLS 1.3
    automatically negotiates hybrid post-quantum ``X25519MLKEM768`` key
    exchange with compatible gateways and falls back cleanly otherwise.
    """

    minimum_version: str = "TLSv1.2"
    prefer_post_quantum: bool = True
    ca_bundle: str | None = None
    client_cert: str | None = None
    client_key: str | None = None
    client_key_password: str | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.minimum_version, str)
            or self.minimum_version not in _VALID_TLS_VERSIONS
        ):
            raise ValueError("minimum_version must be 'TLSv1.2' or 'TLSv1.3'")
        if not isinstance(self.prefer_post_quantum, bool):
            raise TypeError("prefer_post_quantum must be a bool")
        if self.ca_bundle is not None:
            object.__setattr__(
                self,
                "ca_bundle",
                _validate_tls_path(self.ca_bundle, field_name="ca_bundle"),
            )
        if self.client_cert is not None:
            object.__setattr__(
                self,
                "client_cert",
                _validate_tls_path(self.client_cert, field_name="client_cert"),
            )
        if self.client_key is not None:
            if self.client_cert is None:
                raise ValueError("client_cert is required when client_key is provided")
            object.__setattr__(
                self,
                "client_key",
                _validate_tls_path(self.client_key, field_name="client_key"),
            )
        if self.client_key_password is not None:
            if self.client_cert is None:
                raise ValueError(
                    "client_cert is required when client_key_password is provided"
                )
            if (
                not isinstance(self.client_key_password, str)
                or not self.client_key_password
            ):
                raise ValueError("client_key_password must be a non-empty string")

    def __repr__(self) -> str:
        return (
            f"TlsConfig(minimum_version={self.minimum_version!r}, "
            f"prefer_post_quantum={self.prefer_post_quantum!r}, "
            f"ca_bundle={'<configured>' if self.ca_bundle else None}, "
            f"client_cert={'<configured>' if self.client_cert else None}, "
            f"client_key={'<redacted>' if self.client_key else None}, "
            f"client_key_password={'<redacted>' if self.client_key_password else None})"
        )

    def __str__(self) -> str:
        return self.__repr__()


@dataclass(frozen=True)
class TlsSecurityInfo:
    """Runtime TLS and post-quantum cryptography capability summary."""

    openssl_version: str
    openssl_version_tuple: tuple[int, int, int]
    supports_tls_1_3: bool
    supports_hybrid_pqc_tls: bool
    default_pqc_group: str | None
    supports_aes_256_gcm: bool
    supports_ml_kem: bool
    supports_ml_dsa: bool


def build_ssl_context(config: TlsConfig | None = None) -> ssl.SSLContext:
    """Build a hardened ``ssl.SSLContext`` enforcing TLS 1.2+ and AEAD ciphers."""
    cfg = config if config is not None else TlsConfig()
    ctx = ssl.create_default_context(cafile=cfg.ca_bundle)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED

    if cfg.minimum_version == "TLSv1.3":
        if not getattr(ssl, "HAS_TLSv1_3", False):
            raise RuntimeError("TLS 1.3 is not supported by this Python OpenSSL build")
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(_TLS12_AEAD_CIPHERS)

    ctx.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)

    if cfg.client_cert is not None:
        ctx.load_cert_chain(
            certfile=cfg.client_cert,
            keyfile=cfg.client_key,
            password=cfg.client_key_password,
        )
    return ctx


def get_tls_security_info() -> TlsSecurityInfo:
    """Inspect runtime OpenSSL and optional post-quantum cryptography capabilities."""
    ver_tuple = _parse_openssl_version_tuple()
    has_tls13 = bool(getattr(ssl, "HAS_TLSv1_3", False))
    has_hybrid_pqc = has_tls13 and ver_tuple >= (3, 5, 0)
    return TlsSecurityInfo(
        openssl_version=ssl.OPENSSL_VERSION,
        openssl_version_tuple=ver_tuple,
        supports_tls_1_3=has_tls13,
        supports_hybrid_pqc_tls=has_hybrid_pqc,
        default_pqc_group="X25519MLKEM768" if has_hybrid_pqc else None,
        supports_aes_256_gcm=_has_cryptography_symbol(
            "cryptography.hazmat.primitives.ciphers.aead", "AESGCM"
        ),
        supports_ml_kem=_has_cryptography_symbol(
            "cryptography.hazmat.primitives.asymmetric.mlkem", "MLKEM768PrivateKey"
        ),
        supports_ml_dsa=_has_cryptography_symbol(
            "cryptography.hazmat.primitives.asymmetric.mldsa", "MLDSA65PrivateKey"
        ),
    )
