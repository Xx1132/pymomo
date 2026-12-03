from __future__ import annotations

import asyncio
import base64
import binascii
import importlib
import threading
import weakref
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import TYPE_CHECKING, Any

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

from py_momo_sdk._async.http import AsyncHttpClient
from py_momo_sdk.auth import TokenCache
from py_momo_sdk.exceptions import (
    PyMomoSDKError,
    PyMomoSDKServerError,
    WebhookVerificationError,
)
from py_momo_sdk.http import DEFAULT_MAX_RESPONSE_BYTES, HttpClient, parse_model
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
    build_basic_auth_header,
    generate_reference_id,
    normalise_msisdn,
    validate_amount,
    validate_base_url,
    validate_callback_url,
    validate_header_value,
    validate_max_retries,
    validate_retry_backoff,
    validate_timeout,
)

if TYPE_CHECKING:
    from typing_extensions import Self

MPESA_SANDBOX_BASE_URL = "https://sandbox.safaricom.co.ke"
MPESA_PRODUCTION_BASE_URL = "https://api.safaricom.co.ke"
_EAT_TZ = timezone(timedelta(hours=3))

_MPESA_CAPABILITIES = ProviderCapabilities(
    provider_id="mpesa",
    supports_collection=True,
    supports_disbursement=True,
    supports_balance=False,
    supports_webhook_hmac=False,
    currencies=("KES",),
)

_VALID_MPESA_ENVIRONMENTS = frozenset({"sandbox", "production"})
_VALID_MPESA_TRANSACTION_TYPES = frozenset(
    {"CustomerPayBillOnline", "CustomerBuyGoodsOnline"}
)
_VALID_MPESA_COMMAND_IDS = frozenset(
    {"BusinessPayment", "SalaryPayment", "PromotionPayment"}
)
_MAX_MPESA_ACCOUNT_REFERENCE_LEN = 12
_MAX_MPESA_TRANSACTION_DESC_LEN = 13
_MIN_MPESA_REMARKS_LEN = 2
_MAX_MPESA_REMARKS_LEN = 100
_MAX_MPESA_OCCASION_LEN = 100
_DARAJA_STK_PROCESSING_CODE = "500.001.1001"


def _normalise_mpesa_msisdn(phone_number: str) -> str:
    """Normalise a Kenyan phone number to Daraja's 12-digit ``254XXXXXXXXX`` format."""
    digits = normalise_msisdn(phone_number)
    if len(digits) == 12 and digits.startswith("254"):
        return digits
    if len(digits) == 13 and digits.startswith("2540"):
        return f"254{digits[4:]}"
    if len(digits) == 10 and digits.startswith("0"):
        return f"254{digits[1:]}"
    if len(digits) == 9 and digits[0] in ("7", "1"):
        return f"254{digits}"
    raise ValueError(
        "M-Pesa phone_number must be a valid Kenyan MSISDN (e.g. 2547XXXXXXXX or 07XXXXXXXX)"
    )


def _validate_mpesa_remarks(remarks: str) -> str:
    if not isinstance(remarks, str):
        raise ValueError("remarks must be a string")
    cleaned = validate_header_value(remarks.strip(), field_name="remarks")
    if not (_MIN_MPESA_REMARKS_LEN <= len(cleaned) <= _MAX_MPESA_REMARKS_LEN):
        raise ValueError(
            f"remarks must be between {_MIN_MPESA_REMARKS_LEN} and {_MAX_MPESA_REMARKS_LEN} characters"
        )
    return cleaned


def _validate_mpesa_occasion(occasion: str) -> str:
    if not isinstance(occasion, str):
        raise ValueError("occasion must be a string")
    cleaned = validate_header_value(occasion.strip(), field_name="occasion")
    if len(cleaned) > _MAX_MPESA_OCCASION_LEN:
        raise ValueError(
            f"occasion must not exceed {_MAX_MPESA_OCCASION_LEN} characters"
        )
    return cleaned


def _to_mpesa_int_amount(amount: str) -> int:
    """Validate and convert an amount string to a whole integer for Daraja."""
    validated = validate_amount(amount)
    dec = Decimal(validated)
    if dec != dec.to_integral_value():
        raise ValueError(
            "M-Pesa amount must be a whole integer without fractional minor units"
        )
    return int(dec)


def _validate_account_reference(account_reference: str) -> str:
    if not isinstance(account_reference, str) or not account_reference.strip():
        raise ValueError("account_reference must be a non-empty string")
    cleaned = validate_header_value(
        account_reference.strip(), field_name="account_reference"
    )
    if len(cleaned) > _MAX_MPESA_ACCOUNT_REFERENCE_LEN:
        raise ValueError(
            f"account_reference must not exceed {_MAX_MPESA_ACCOUNT_REFERENCE_LEN} characters"
        )
    return cleaned


def _validate_transaction_desc(transaction_desc: str) -> str:
    if not isinstance(transaction_desc, str) or not transaction_desc.strip():
        raise ValueError("transaction_desc must be a non-empty string")
    cleaned = validate_header_value(
        transaction_desc.strip(), field_name="transaction_desc"
    )
    if len(cleaned) > _MAX_MPESA_TRANSACTION_DESC_LEN:
        raise ValueError(
            f"transaction_desc must not exceed {_MAX_MPESA_TRANSACTION_DESC_LEN} characters"
        )
    return cleaned


def _validate_encrypted_security_credential(credential: str) -> None:
    """Verify that a production M-Pesa SecurityCredential is RSA-encrypted Base64 ciphertext."""
    stripped = credential.strip()
    try:
        decoded = base64.b64decode(stripped, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(
            "M-Pesa production requires an RSA-encrypted Base64 security_credential; "
            "use encrypt_mpesa_security_credential() rather than a plaintext password"
        ) from exc
    if len(decoded) < 64:
        raise ValueError(
            "M-Pesa production security_credential ciphertext is too short; "
            "expected RSA-encrypted Base64 ciphertext"
        )


def encrypt_mpesa_security_credential(
    initiator_password: str, certificate_pem: str
) -> str:
    """Encrypt an M-Pesa Daraja initiator password with Safaricom's X.509 certificate (RSA PKCS#1 v1.5).

    Accepts either a PEM-encoded X.509 certificate (``-----BEGIN CERTIFICATE-----``)
    or a PEM-encoded RSA public key. Requires the optional ``cryptography`` package.
    """
    if not isinstance(initiator_password, str) or not initiator_password.strip():
        raise ValueError("initiator_password must be a non-empty string")
    validate_header_value(initiator_password, field_name="initiator_password")
    if not isinstance(certificate_pem, str) or not certificate_pem.strip():
        raise ValueError("certificate_pem must be a non-empty PEM string")

    try:
        x509_mod = importlib.import_module("cryptography.x509")
        serialization = importlib.import_module(
            "cryptography.hazmat.primitives.serialization"
        )
        padding_mod = importlib.import_module(
            "cryptography.hazmat.primitives.asymmetric.padding"
        )
        rsa_mod = importlib.import_module(
            "cryptography.hazmat.primitives.asymmetric.rsa"
        )
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "Install 'cryptography' (pip install py-momo-sdk[airtel]) to encrypt M-Pesa SecurityCredential"
        ) from exc

    pem_bytes = certificate_pem.encode("utf-8")
    if "BEGIN CERTIFICATE" in certificate_pem:
        pub_key = x509_mod.load_pem_x509_certificate(pem_bytes).public_key()
    else:
        pub_key = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(pub_key, rsa_mod.RSAPublicKey):
        raise TypeError("certificate_pem must contain an RSA public key")
    ciphertext: bytes = pub_key.encrypt(
        initiator_password.encode("utf-8"),
        padding_mod.PKCS1v15(),
    )
    return base64.b64encode(ciphertext).decode("ascii")


def parse_mpesa_stk_callback(payload: dict[str, Any]) -> PaymentResult:
    """Parse a Daraja STK Push callback (``Body.stkCallback``) into a ``PaymentResult``."""
    if not isinstance(payload, dict):
        raise ValueError("STK callback payload must be a dict")
    body = payload.get("Body")
    callback = body.get("stkCallback") if isinstance(body, dict) else None
    if not isinstance(callback, dict):
        raise ValueError("STK callback payload missing Body.stkCallback object")

    checkout_id = str(callback.get("CheckoutRequestID") or "").strip()
    merchant_id = str(callback.get("MerchantRequestID") or "").strip()
    result_code = callback.get("ResultCode")
    result_desc = str(callback.get("ResultDesc") or "").strip() or None

    code_str = "" if result_code is None else str(result_code).strip()
    if code_str == "0":
        status = NormalizedStatus.SUCCEEDED
    elif not code_str:
        status = NormalizedStatus.PENDING
    else:
        status = NormalizedStatus.FAILED

    amount: str | None = None
    receipt: str | None = None
    metadata = callback.get("CallbackMetadata")
    items = metadata.get("Item") if isinstance(metadata, dict) else None
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                continue
            name = str(item.get("Name") or "")
            val = item.get("Value")
            if val is None:
                continue
            if name == "Amount":
                amount = str(val)
            elif name == "MpesaReceiptNumber":
                receipt = str(val)

    return PaymentResult(
        provider="mpesa",
        reference_id=checkout_id or merchant_id,
        status=status,
        amount=amount,
        currency="KES" if amount is not None else None,
        provider_transaction_id=receipt,
        external_id=merchant_id or None,
        reason=result_desc,
        raw_status=code_str or None,
        source=ObservationSource.WEBHOOK,
        finality=StatusFinality.NON_FINAL if not code_str else StatusFinality.FINAL,
        supports_status_polling=True,
        raw=payload,
    )


def parse_mpesa_b2c_callback(payload: dict[str, Any]) -> PaymentResult:
    """Parse a Daraja B2C / async ResultURL callback (``Result``) into a ``PaymentResult``."""
    if not isinstance(payload, dict):
        raise ValueError("B2C callback payload must be a dict")
    result_obj = payload.get("Result")
    if not isinstance(result_obj, dict):
        raise ValueError("B2C callback payload missing Result object")

    conv_id = str(result_obj.get("ConversationID") or "").strip()
    orig_id = str(result_obj.get("OriginatorConversationID") or "").strip()
    tx_id = str(result_obj.get("TransactionID") or "").strip() or None
    result_code = result_obj.get("ResultCode")
    result_desc = str(result_obj.get("ResultDesc") or "").strip() or None

    code_str = "" if result_code is None else str(result_code).strip()
    if code_str == "0":
        status = NormalizedStatus.SUCCEEDED
    elif not code_str:
        status = NormalizedStatus.PENDING
    else:
        status = NormalizedStatus.FAILED

    amount: str | None = None
    receipt: str | None = tx_id
    params_obj = result_obj.get("ResultParameters")
    param_list = (
        params_obj.get("ResultParameter") if isinstance(params_obj, dict) else None
    )
    if isinstance(param_list, list):
        for entry in param_list:
            if not isinstance(entry, dict):
                continue
            key = str(entry.get("Key") or "")
            val = entry.get("Value")
            if val is None:
                continue
            if key in {"TransactionAmount", "Amount"}:
                amount = str(val)
            elif key == "TransactionReceipt":
                receipt = str(val)

    return PaymentResult(
        provider="mpesa",
        reference_id=conv_id or orig_id,
        status=status,
        amount=amount,
        currency="KES" if amount is not None else None,
        provider_transaction_id=receipt,
        external_id=orig_id or None,
        reason=result_desc,
        raw_status=code_str or None,
        source=ObservationSource.WEBHOOK,
        finality=StatusFinality.NON_FINAL if not code_str else StatusFinality.FINAL,
        supports_status_polling=False,
        raw=payload,
    )


def parse_mpesa_webhook(
    payload: dict[str, Any], *, reference_id: str | None = None
) -> PaymentResult:
    """Parse an M-Pesa STK Push or B2C ResultURL webhook payload into ``PaymentResult``."""
    if not isinstance(payload, dict):
        raise WebhookVerificationError("M-Pesa webhook payload must be a JSON object")
    body = payload.get("Body")
    if isinstance(body, dict) and isinstance(body.get("stkCallback"), dict):
        result = parse_mpesa_stk_callback(payload)
    elif isinstance(payload.get("Result"), dict):
        result = parse_mpesa_b2c_callback(payload)
    else:
        raise WebhookVerificationError(
            "Unrecognized M-Pesa webhook payload: expected 'Body.stkCallback' or 'Result'"
        )
    if not result.reference_id:
        if reference_id and reference_id.strip():
            result = result.model_copy(update={"reference_id": reference_id.strip()})
        else:
            raise WebhookVerificationError(
                "M-Pesa webhook payload is missing a transaction identifier"
            )
    return result


def _is_daraja_processing_error(exc: PyMomoSDKServerError) -> bool:
    if exc.status_code != 500:
        return False
    if exc.error_code == _DARAJA_STK_PROCESSING_CODE:
        return True
    raw_code = exc.response_body.get("errorCode")
    return isinstance(raw_code, str) and raw_code.strip() == _DARAJA_STK_PROCESSING_CODE


@dataclass
class MpesaConfig:
    """Credentials and settings for Safaricom M-Pesa Daraja API."""

    consumer_key: str
    consumer_secret: str
    short_code: str
    passkey: str
    callback_url: str | None = None
    queue_timeout_url: str | None = None
    initiator_name: str | None = None
    security_credential: str | None = None
    transaction_type: str = "CustomerPayBillOnline"
    party_b: str | None = None
    command_id: str = "BusinessPayment"
    environment: str = "sandbox"
    base_url: str | None = None
    timeout: float = 30.0
    max_retries: int = 0
    retry_backoff: float = 0.5
    telemetry: TelemetryHook | None = None

    def __post_init__(self) -> None:
        for fname, fval in (
            ("consumer_key", self.consumer_key),
            ("consumer_secret", self.consumer_secret),
            ("short_code", self.short_code),
            ("passkey", self.passkey),
        ):
            if not isinstance(fval, str) or not fval.strip():
                raise ValueError(f"{fname} must be a non-empty string")
            validate_header_value(fval, field_name=fname)
        if ":" in self.consumer_key:
            raise ValueError("consumer_key must not contain ':'")
        if self.environment not in _VALID_MPESA_ENVIRONMENTS:
            raise ValueError("environment must be 'sandbox' or 'production'")
        if self.transaction_type not in _VALID_MPESA_TRANSACTION_TYPES:
            raise ValueError(
                "transaction_type must be 'CustomerPayBillOnline' or 'CustomerBuyGoodsOnline'"
            )
        if self.command_id not in _VALID_MPESA_COMMAND_IDS:
            raise ValueError(
                "command_id must be 'BusinessPayment', 'SalaryPayment', or 'PromotionPayment'"
            )
        if self.party_b is not None:
            if not isinstance(self.party_b, str) or not self.party_b.strip():
                raise ValueError("party_b must not be blank")
            self.party_b = validate_header_value(
                self.party_b.strip(), field_name="party_b"
            )
        allow_localhost = self.environment == "sandbox"
        if self.callback_url is not None:
            validate_callback_url(self.callback_url, allow_localhost=allow_localhost)
        if self.queue_timeout_url is not None:
            validate_callback_url(
                self.queue_timeout_url, allow_localhost=allow_localhost
            )
        if self.initiator_name is None and self.environment == "sandbox":
            self.initiator_name = "testapi"
        if self.initiator_name is not None:
            if not self.initiator_name.strip():
                raise ValueError("initiator_name must not be blank")
            validate_header_value(self.initiator_name, field_name="initiator_name")
        if self.security_credential is not None:
            if not self.security_credential.strip():
                raise ValueError("security_credential must not be blank")
            validate_header_value(
                self.security_credential, field_name="security_credential"
            )
            if self.environment == "production":
                _validate_encrypted_security_credential(self.security_credential)
        self.timeout = validate_timeout(self.timeout)
        self.max_retries = validate_max_retries(self.max_retries)
        self.retry_backoff = validate_retry_backoff(self.retry_backoff)
        if self.base_url is None:
            self.base_url = (
                MPESA_SANDBOX_BASE_URL
                if self.environment == "sandbox"
                else MPESA_PRODUCTION_BASE_URL
            )
        else:
            validate_base_url(self.base_url, allow_localhost=allow_localhost)

    def __repr__(self) -> str:
        return (
            f"MpesaConfig(short_code={self.short_code!r}, "
            f"consumer_key=<redacted>, consumer_secret=<redacted>, "
            f"passkey=<redacted>, environment={self.environment!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()


class MpesaTokenResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    access_token: str
    expires_in: int = Field(gt=0)

    @field_validator("access_token")
    @classmethod
    def _check_access_token(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("access_token must not be empty")
        return validate_header_value(value, field_name="access_token")

    @field_validator("expires_in", mode="before")
    @classmethod
    def _check_expires_in(cls, value: object) -> object:
        if type(value) in (bool, float):
            raise ValueError("expires_in must be a positive integer")
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped.isascii() or not stripped.isdigit():
                raise ValueError("expires_in must be a positive integer")
        return value

    def __repr__(self) -> str:
        return f"MpesaTokenResponse(access_token=<redacted>, expires_in={self.expires_in!r})"

    def __str__(self) -> str:
        return self.__repr__()


class MpesaStkPushResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    merchant_request_id: str = Field(default="", alias="MerchantRequestID")
    checkout_request_id: str = Field(default="", alias="CheckoutRequestID")
    response_code: str = Field(default="", alias="ResponseCode")
    response_description: str = Field(default="", alias="ResponseDescription")


class MpesaStkQueryResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    checkout_request_id: str = Field(default="", alias="CheckoutRequestID")
    result_code: str | int | None = Field(default=None, alias="ResultCode")
    result_desc: str = Field(default="", alias="ResultDesc")
    error_code: str | None = Field(default=None, alias="errorCode")


class MpesaB2CResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    conversation_id: str = Field(default="", alias="ConversationID")
    originator_conversation_id: str = Field(
        default="", alias="OriginatorConversationID"
    )
    response_code: str = Field(default="", alias="ResponseCode")
    response_description: str = Field(default="", alias="ResponseDescription")


def _build_stk_password(short_code: str, passkey: str) -> tuple[str, str]:
    timestamp = datetime.now(_EAT_TZ).strftime("%Y%m%d%H%M%S")
    raw = f"{short_code}{passkey}{timestamp}".encode()
    return base64.b64encode(raw).decode("ascii"), timestamp


class MpesaClient:
    """Synchronous Safaricom M-Pesa Daraja API client."""

    def __init__(
        self,
        config: MpesaConfig,
        *,
        client: httpx.Client | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        telemetry: TelemetryHook | None = None,
        tls: TlsConfig | None = None,
    ) -> None:
        self._config = config
        self._cache = TokenCache()
        self._token_lock = threading.Lock()
        self._http = HttpClient(
            base_url=config.base_url or MPESA_SANDBOX_BASE_URL,
            timeout=config.timeout,
            max_retries=config.max_retries,
            retry_backoff=config.retry_backoff,
            max_response_bytes=max_response_bytes,
            client=client,
            telemetry=telemetry if telemetry is not None else config.telemetry,
            provider_name="M-Pesa",
            allow_localhost=(config.environment == "sandbox"),
            tls=tls,
        )

    def _get_token(self) -> str:
        cached = self._cache.get("mpesa")
        if cached:
            return cached
        with self._token_lock:
            cached = self._cache.get("mpesa")
            if cached:
                return cached
            response = self._http.request(
                "GET",
                "/oauth/v1/generate?grant_type=client_credentials",
                headers={
                    "Authorization": build_basic_auth_header(
                        self._config.consumer_key, self._config.consumer_secret
                    )
                },
                idempotent=True,
            )
            token_resp = parse_model(response, MpesaTokenResponse)
            self._cache.set("mpesa", token_resp.access_token, token_resp.expires_in)
            return token_resp.access_token

    def _auth_headers(self, *, reference_id: str | None = None) -> dict[str, str]:
        try:
            token = self._get_token()
        except PyMomoSDKError as exc:
            if exc.reference_id is None and reference_id is not None:
                exc.reference_id = reference_id
            raise
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }

    def stk_push(
        self,
        amount: str,
        phone_number: str,
        *,
        account_reference: str = "Payment",
        transaction_desc: str = "Payment",
        callback_url: str | None = None,
        transaction_type: str | None = None,
        party_b: str | None = None,
    ) -> MpesaStkPushResponse:
        """Initiate an M-Pesa STK Push (Lipa Na M-Pesa Online) prompt."""
        int_amount = _to_mpesa_int_amount(amount)
        validated_ref = _validate_account_reference(account_reference)
        validated_desc = _validate_transaction_desc(transaction_desc)
        resolved_tx_type = transaction_type or self._config.transaction_type
        if resolved_tx_type not in _VALID_MPESA_TRANSACTION_TYPES:
            raise ValueError(
                "transaction_type must be 'CustomerPayBillOnline' or 'CustomerBuyGoodsOnline'"
            )
        if party_b is not None:
            if not isinstance(party_b, str) or not party_b.strip():
                raise ValueError("party_b must not be blank")
            resolved_party_b = validate_header_value(
                party_b.strip(), field_name="party_b"
            )
        else:
            resolved_party_b = self._config.party_b or self._config.short_code
        allow_localhost = self._config.environment == "sandbox"
        if callback_url is not None:
            validate_callback_url(callback_url, allow_localhost=allow_localhost)
        cb = callback_url or self._config.callback_url
        if not cb:
            raise ValueError("callback_url is required for M-Pesa STK Push")
        password, timestamp = _build_stk_password(
            self._config.short_code, self._config.passkey
        )
        msisdn = _normalise_mpesa_msisdn(phone_number)
        response = self._http.request(
            "POST",
            "/mpesa/stkpush/v1/processrequest",
            headers=self._auth_headers(reference_id=validated_ref),
            json={
                "BusinessShortCode": self._config.short_code,
                "Password": password,
                "Timestamp": timestamp,
                "TransactionType": resolved_tx_type,
                "Amount": int_amount,
                "PartyA": msisdn,
                "PartyB": resolved_party_b,
                "PhoneNumber": msisdn,
                "CallBackURL": cb,
                "AccountReference": validated_ref,
                "TransactionDesc": validated_desc,
            },
            product_name="mpesa",
            token_cache=self._cache,
            token_refresher=self._get_token,
            reference_id=validated_ref,
        )
        return parse_model(response, MpesaStkPushResponse, reference_id=validated_ref)

    def stk_query(self, checkout_request_id: str) -> MpesaStkQueryResponse:
        """Query the status of an STK Push transaction."""
        if not isinstance(checkout_request_id, str) or not checkout_request_id.strip():
            raise ValueError("checkout_request_id must be a non-empty string")
        cleaned_id = validate_header_value(
            checkout_request_id.strip(), field_name="checkout_request_id"
        )
        password, timestamp = _build_stk_password(
            self._config.short_code, self._config.passkey
        )
        try:
            response = self._http.request(
                "POST",
                "/mpesa/stkpushquery/v1/query",
                headers=self._auth_headers(reference_id=cleaned_id),
                json={
                    "BusinessShortCode": self._config.short_code,
                    "Password": password,
                    "Timestamp": timestamp,
                    "CheckoutRequestID": cleaned_id,
                },
                product_name="mpesa",
                token_cache=self._cache,
                token_refresher=self._get_token,
                idempotent=True,
                reference_id=cleaned_id,
            )
        except PyMomoSDKServerError as exc:
            if _is_daraja_processing_error(exc):
                return MpesaStkQueryResponse(
                    CheckoutRequestID=cleaned_id,
                    ResultCode=None,
                    ResultDesc=exc.reason or "The transaction is being processed",
                    errorCode=_DARAJA_STK_PROCESSING_CODE,
                )
            raise
        return parse_model(response, MpesaStkQueryResponse, reference_id=cleaned_id)

    def b2c_transfer(
        self,
        amount: str,
        phone_number: str,
        *,
        remarks: str = "Payout",
        occasion: str = "Payout",
        callback_url: str | None = None,
        queue_timeout_url: str | None = None,
        command_id: str | None = None,
        originator_conversation_id: str | None = None,
    ) -> MpesaB2CResponse:
        """Initiate an M-Pesa B2C disbursement payout."""
        int_amount = _to_mpesa_int_amount(amount)
        if not self._config.security_credential:
            raise ValueError("security_credential is required for M-Pesa B2C payouts")
        if not self._config.initiator_name:
            raise ValueError("initiator_name is required for M-Pesa B2C payouts")
        resolved_cmd = command_id or self._config.command_id
        if resolved_cmd not in _VALID_MPESA_COMMAND_IDS:
            raise ValueError(
                "command_id must be 'BusinessPayment', 'SalaryPayment', or 'PromotionPayment'"
            )
        allow_localhost = self._config.environment == "sandbox"
        if callback_url is not None:
            validate_callback_url(callback_url, allow_localhost=allow_localhost)
        if queue_timeout_url is not None:
            validate_callback_url(queue_timeout_url, allow_localhost=allow_localhost)
        cb = callback_url or self._config.callback_url
        if not cb:
            raise ValueError("callback_url is required for M-Pesa B2C payouts")
        timeout_cb = queue_timeout_url or self._config.queue_timeout_url or cb
        if originator_conversation_id is not None:
            if (
                not isinstance(originator_conversation_id, str)
                or not originator_conversation_id.strip()
            ):
                raise ValueError("originator_conversation_id must not be blank")
            orig_id = validate_header_value(
                originator_conversation_id.strip(),
                field_name="originator_conversation_id",
            )
        else:
            orig_id = generate_reference_id()
        validated_remarks = _validate_mpesa_remarks(remarks)
        validated_occasion = _validate_mpesa_occasion(occasion)
        msisdn = _normalise_mpesa_msisdn(phone_number)
        response = self._http.request(
            "POST",
            "/mpesa/b2c/v3/paymentrequest",
            headers=self._auth_headers(reference_id=orig_id),
            json={
                "OriginatorConversationID": orig_id,
                "InitiatorName": self._config.initiator_name,
                "SecurityCredential": self._config.security_credential,
                "CommandID": resolved_cmd,
                "Amount": int_amount,
                "PartyA": self._config.short_code,
                "PartyB": msisdn,
                "Remarks": validated_remarks,
                "QueueTimeOutURL": timeout_cb,
                "ResultURL": cb,
                "Occasion": validated_occasion,
            },
            product_name="mpesa",
            token_cache=self._cache,
            token_refresher=self._get_token,
            reference_id=orig_id,
        )
        return parse_model(response, MpesaB2CResponse, reference_id=orig_id)

    def _resolve_async_daraja_params(
        self,
        *,
        callback_url: str | None,
        queue_timeout_url: str | None,
        operation: str,
    ) -> tuple[str, str, str, str]:
        if not self._config.security_credential:
            raise ValueError(f"security_credential is required for M-Pesa {operation}")
        if not self._config.initiator_name:
            raise ValueError(f"initiator_name is required for M-Pesa {operation}")
        allow_localhost = self._config.environment == "sandbox"
        if callback_url is not None:
            validate_callback_url(callback_url, allow_localhost=allow_localhost)
        if queue_timeout_url is not None:
            validate_callback_url(queue_timeout_url, allow_localhost=allow_localhost)
        cb = callback_url or self._config.callback_url
        if not cb:
            raise ValueError(f"callback_url is required for M-Pesa {operation}")
        timeout_cb = queue_timeout_url or self._config.queue_timeout_url or cb
        return (
            self._config.initiator_name,
            self._config.security_credential,
            cb,
            timeout_cb,
        )

    def query_transaction_status(
        self,
        transaction_id: str,
        *,
        identifier_type: str = "4",
        remarks: str = "Status query",
        occasion: str = "Status",
        callback_url: str | None = None,
        queue_timeout_url: str | None = None,
        originator_conversation_id: str | None = None,
    ) -> MpesaB2CResponse:
        """Query the status of any M-Pesa transaction via ``POST /mpesa/transactionstatus/v1/query``."""
        if not isinstance(transaction_id, str) or not transaction_id.strip():
            raise ValueError("transaction_id must be a non-empty string")
        cleaned_tx = validate_header_value(
            transaction_id.strip(), field_name="transaction_id"
        )
        validated_remarks = _validate_mpesa_remarks(remarks)
        validated_occasion = _validate_mpesa_occasion(occasion)
        initiator, sec_cred, cb, timeout_cb = self._resolve_async_daraja_params(
            callback_url=callback_url,
            queue_timeout_url=queue_timeout_url,
            operation="transaction status queries",
        )
        payload: dict[str, Any] = {
            "Initiator": initiator,
            "SecurityCredential": sec_cred,
            "CommandID": "TransactionStatusQuery",
            "TransactionID": cleaned_tx,
            "PartyA": self._config.short_code,
            "IdentifierType": identifier_type,
            "ResultURL": cb,
            "QueueTimeOutURL": timeout_cb,
            "Remarks": validated_remarks,
            "Occasion": validated_occasion,
        }
        if originator_conversation_id is not None:
            payload["OriginatorConversationID"] = validate_header_value(
                originator_conversation_id.strip(),
                field_name="originator_conversation_id",
            )
        response = self._http.request(
            "POST",
            "/mpesa/transactionstatus/v1/query",
            headers=self._auth_headers(reference_id=cleaned_tx),
            json=payload,
            product_name="mpesa",
            token_cache=self._cache,
            token_refresher=self._get_token,
            idempotent=True,
            reference_id=cleaned_tx,
        )
        return parse_model(response, MpesaB2CResponse, reference_id=cleaned_tx)

    def query_account_balance(
        self,
        *,
        identifier_type: str = "4",
        remarks: str = "Balance query",
        callback_url: str | None = None,
        queue_timeout_url: str | None = None,
    ) -> MpesaB2CResponse:
        """Initiate an async Daraja account balance query (``POST /mpesa/accountbalance/v1/query``)."""
        validated_remarks = _validate_mpesa_remarks(remarks)
        initiator, sec_cred, cb, timeout_cb = self._resolve_async_daraja_params(
            callback_url=callback_url,
            queue_timeout_url=queue_timeout_url,
            operation="account balance queries",
        )
        response = self._http.request(
            "POST",
            "/mpesa/accountbalance/v1/query",
            headers=self._auth_headers(),
            json={
                "Initiator": initiator,
                "SecurityCredential": sec_cred,
                "CommandID": "AccountBalance",
                "PartyA": self._config.short_code,
                "IdentifierType": identifier_type,
                "Remarks": validated_remarks,
                "QueueTimeOutURL": timeout_cb,
                "ResultURL": cb,
            },
            product_name="mpesa",
            token_cache=self._cache,
            token_refresher=self._get_token,
            idempotent=True,
        )
        return parse_model(response, MpesaB2CResponse)

    def reverse_transaction(
        self,
        transaction_id: str,
        amount: str,
        *,
        receiver_identifier_type: str = "11",
        remarks: str = "Reversal",
        occasion: str = "Reversal",
        callback_url: str | None = None,
        queue_timeout_url: str | None = None,
    ) -> MpesaB2CResponse:
        """Initiate an M-Pesa transaction reversal (``POST /mpesa/reversal/v1/request``)."""
        if not isinstance(transaction_id, str) or not transaction_id.strip():
            raise ValueError("transaction_id must be a non-empty string")
        cleaned_tx = validate_header_value(
            transaction_id.strip(), field_name="transaction_id"
        )
        int_amount = _to_mpesa_int_amount(amount)
        validated_remarks = _validate_mpesa_remarks(remarks)
        validated_occasion = _validate_mpesa_occasion(occasion)
        initiator, sec_cred, cb, timeout_cb = self._resolve_async_daraja_params(
            callback_url=callback_url,
            queue_timeout_url=queue_timeout_url,
            operation="reversals",
        )
        response = self._http.request(
            "POST",
            "/mpesa/reversal/v1/request",
            headers=self._auth_headers(reference_id=cleaned_tx),
            json={
                "Initiator": initiator,
                "SecurityCredential": sec_cred,
                "CommandID": "TransactionReversal",
                "TransactionID": cleaned_tx,
                "Amount": int_amount,
                "ReceiverParty": self._config.short_code,
                "RecieverIdentifierType": receiver_identifier_type,
                "ResultURL": cb,
                "QueueTimeOutURL": timeout_cb,
                "Remarks": validated_remarks,
                "Occasion": validated_occasion,
            },
            product_name="mpesa",
            token_cache=self._cache,
            token_refresher=self._get_token,
            reference_id=cleaned_tx,
        )
        return parse_model(response, MpesaB2CResponse, reference_id=cleaned_tx)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class AsyncMpesaClient:
    """Asynchronous Safaricom M-Pesa Daraja API client."""

    def __init__(
        self,
        config: MpesaConfig,
        *,
        client: httpx.AsyncClient | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        telemetry: TelemetryHook | None = None,
        tls: TlsConfig | None = None,
    ) -> None:
        self._config = config
        self._cache = TokenCache()
        self._loop_locks: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, asyncio.Lock
        ] = weakref.WeakKeyDictionary()
        self._loop_locks_guard = threading.Lock()
        self._http = AsyncHttpClient(
            base_url=config.base_url or MPESA_SANDBOX_BASE_URL,
            timeout=config.timeout,
            max_retries=config.max_retries,
            retry_backoff=config.retry_backoff,
            max_response_bytes=max_response_bytes,
            client=client,
            telemetry=telemetry if telemetry is not None else config.telemetry,
            provider_name="M-Pesa",
            allow_localhost=(config.environment == "sandbox"),
            tls=tls,
        )

    def _get_token_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        with self._loop_locks_guard:
            lock = self._loop_locks.get(loop)
            if lock is None:
                lock = asyncio.Lock()
                self._loop_locks[loop] = lock
            return lock

    async def _get_token(self) -> str:
        cached = self._cache.get("mpesa")
        if cached:
            return cached
        async with self._get_token_lock():
            cached = self._cache.get("mpesa")
            if cached:
                return cached
            response = await self._http.request(
                "GET",
                "/oauth/v1/generate?grant_type=client_credentials",
                headers={
                    "Authorization": build_basic_auth_header(
                        self._config.consumer_key, self._config.consumer_secret
                    )
                },
                idempotent=True,
            )
            token_resp = parse_model(response, MpesaTokenResponse)
            self._cache.set("mpesa", token_resp.access_token, token_resp.expires_in)
            return token_resp.access_token

    async def _auth_headers(self, *, reference_id: str | None = None) -> dict[str, str]:
        try:
            token = await self._get_token()
        except PyMomoSDKError as exc:
            if exc.reference_id is None and reference_id is not None:
                exc.reference_id = reference_id
            raise
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }

    async def stk_push(
        self,
        amount: str,
        phone_number: str,
        *,
        account_reference: str = "Payment",
        transaction_desc: str = "Payment",
        callback_url: str | None = None,
        transaction_type: str | None = None,
        party_b: str | None = None,
    ) -> MpesaStkPushResponse:
        int_amount = _to_mpesa_int_amount(amount)
        validated_ref = _validate_account_reference(account_reference)
        validated_desc = _validate_transaction_desc(transaction_desc)
        resolved_tx_type = transaction_type or self._config.transaction_type
        if resolved_tx_type not in _VALID_MPESA_TRANSACTION_TYPES:
            raise ValueError(
                "transaction_type must be 'CustomerPayBillOnline' or 'CustomerBuyGoodsOnline'"
            )
        if party_b is not None:
            if not isinstance(party_b, str) or not party_b.strip():
                raise ValueError("party_b must not be blank")
            resolved_party_b = validate_header_value(
                party_b.strip(), field_name="party_b"
            )
        else:
            resolved_party_b = self._config.party_b or self._config.short_code
        allow_localhost = self._config.environment == "sandbox"
        if callback_url is not None:
            validate_callback_url(callback_url, allow_localhost=allow_localhost)
        cb = callback_url or self._config.callback_url
        if not cb:
            raise ValueError("callback_url is required for M-Pesa STK Push")
        password, timestamp = _build_stk_password(
            self._config.short_code, self._config.passkey
        )
        msisdn = _normalise_mpesa_msisdn(phone_number)
        response = await self._http.request(
            "POST",
            "/mpesa/stkpush/v1/processrequest",
            headers=await self._auth_headers(reference_id=validated_ref),
            json={
                "BusinessShortCode": self._config.short_code,
                "Password": password,
                "Timestamp": timestamp,
                "TransactionType": resolved_tx_type,
                "Amount": int_amount,
                "PartyA": msisdn,
                "PartyB": resolved_party_b,
                "PhoneNumber": msisdn,
                "CallBackURL": cb,
                "AccountReference": validated_ref,
                "TransactionDesc": validated_desc,
            },
            product_name="mpesa",
            token_cache=self._cache,
            token_refresher=self._get_token,
            reference_id=validated_ref,
        )
        return parse_model(response, MpesaStkPushResponse, reference_id=validated_ref)

    async def stk_query(self, checkout_request_id: str) -> MpesaStkQueryResponse:
        if not isinstance(checkout_request_id, str) or not checkout_request_id.strip():
            raise ValueError("checkout_request_id must be a non-empty string")
        cleaned_id = validate_header_value(
            checkout_request_id.strip(), field_name="checkout_request_id"
        )
        password, timestamp = _build_stk_password(
            self._config.short_code, self._config.passkey
        )
        try:
            response = await self._http.request(
                "POST",
                "/mpesa/stkpushquery/v1/query",
                headers=await self._auth_headers(reference_id=cleaned_id),
                json={
                    "BusinessShortCode": self._config.short_code,
                    "Password": password,
                    "Timestamp": timestamp,
                    "CheckoutRequestID": cleaned_id,
                },
                product_name="mpesa",
                token_cache=self._cache,
                token_refresher=self._get_token,
                idempotent=True,
                reference_id=cleaned_id,
            )
        except PyMomoSDKServerError as exc:
            if _is_daraja_processing_error(exc):
                return MpesaStkQueryResponse(
                    CheckoutRequestID=cleaned_id,
                    ResultCode=None,
                    ResultDesc=exc.reason or "The transaction is being processed",
                    errorCode=_DARAJA_STK_PROCESSING_CODE,
                )
            raise
        return parse_model(response, MpesaStkQueryResponse, reference_id=cleaned_id)

    async def b2c_transfer(
        self,
        amount: str,
        phone_number: str,
        *,
        remarks: str = "Payout",
        occasion: str = "Payout",
        callback_url: str | None = None,
        queue_timeout_url: str | None = None,
        command_id: str | None = None,
        originator_conversation_id: str | None = None,
    ) -> MpesaB2CResponse:
        int_amount = _to_mpesa_int_amount(amount)
        if not self._config.security_credential:
            raise ValueError("security_credential is required for M-Pesa B2C payouts")
        if not self._config.initiator_name:
            raise ValueError("initiator_name is required for M-Pesa B2C payouts")
        resolved_cmd = command_id or self._config.command_id
        if resolved_cmd not in _VALID_MPESA_COMMAND_IDS:
            raise ValueError(
                "command_id must be 'BusinessPayment', 'SalaryPayment', or 'PromotionPayment'"
            )
        allow_localhost = self._config.environment == "sandbox"
        if callback_url is not None:
            validate_callback_url(callback_url, allow_localhost=allow_localhost)
        if queue_timeout_url is not None:
            validate_callback_url(queue_timeout_url, allow_localhost=allow_localhost)
        cb = callback_url or self._config.callback_url
        if not cb:
            raise ValueError("callback_url is required for M-Pesa B2C payouts")
        timeout_cb = queue_timeout_url or self._config.queue_timeout_url or cb
        if originator_conversation_id is not None:
            if (
                not isinstance(originator_conversation_id, str)
                or not originator_conversation_id.strip()
            ):
                raise ValueError("originator_conversation_id must not be blank")
            orig_id = validate_header_value(
                originator_conversation_id.strip(),
                field_name="originator_conversation_id",
            )
        else:
            orig_id = generate_reference_id()
        validated_remarks = _validate_mpesa_remarks(remarks)
        validated_occasion = _validate_mpesa_occasion(occasion)
        msisdn = _normalise_mpesa_msisdn(phone_number)
        response = await self._http.request(
            "POST",
            "/mpesa/b2c/v3/paymentrequest",
            headers=await self._auth_headers(reference_id=orig_id),
            json={
                "OriginatorConversationID": orig_id,
                "InitiatorName": self._config.initiator_name,
                "SecurityCredential": self._config.security_credential,
                "CommandID": resolved_cmd,
                "Amount": int_amount,
                "PartyA": self._config.short_code,
                "PartyB": msisdn,
                "Remarks": validated_remarks,
                "QueueTimeOutURL": timeout_cb,
                "ResultURL": cb,
                "Occasion": validated_occasion,
            },
            product_name="mpesa",
            token_cache=self._cache,
            token_refresher=self._get_token,
            reference_id=orig_id,
        )
        return parse_model(response, MpesaB2CResponse, reference_id=orig_id)

    def _resolve_async_daraja_params(
        self,
        *,
        callback_url: str | None,
        queue_timeout_url: str | None,
        operation: str,
    ) -> tuple[str, str, str, str]:
        if not self._config.security_credential:
            raise ValueError(f"security_credential is required for M-Pesa {operation}")
        if not self._config.initiator_name:
            raise ValueError(f"initiator_name is required for M-Pesa {operation}")
        allow_localhost = self._config.environment == "sandbox"
        if callback_url is not None:
            validate_callback_url(callback_url, allow_localhost=allow_localhost)
        if queue_timeout_url is not None:
            validate_callback_url(queue_timeout_url, allow_localhost=allow_localhost)
        cb = callback_url or self._config.callback_url
        if not cb:
            raise ValueError(f"callback_url is required for M-Pesa {operation}")
        timeout_cb = queue_timeout_url or self._config.queue_timeout_url or cb
        return (
            self._config.initiator_name,
            self._config.security_credential,
            cb,
            timeout_cb,
        )

    async def query_transaction_status(
        self,
        transaction_id: str,
        *,
        identifier_type: str = "4",
        remarks: str = "Status query",
        occasion: str = "Status",
        callback_url: str | None = None,
        queue_timeout_url: str | None = None,
        originator_conversation_id: str | None = None,
    ) -> MpesaB2CResponse:
        """Query the status of any M-Pesa transaction asynchronously."""
        if not isinstance(transaction_id, str) or not transaction_id.strip():
            raise ValueError("transaction_id must be a non-empty string")
        cleaned_tx = validate_header_value(
            transaction_id.strip(), field_name="transaction_id"
        )
        validated_remarks = _validate_mpesa_remarks(remarks)
        validated_occasion = _validate_mpesa_occasion(occasion)
        initiator, sec_cred, cb, timeout_cb = self._resolve_async_daraja_params(
            callback_url=callback_url,
            queue_timeout_url=queue_timeout_url,
            operation="transaction status queries",
        )
        payload: dict[str, Any] = {
            "Initiator": initiator,
            "SecurityCredential": sec_cred,
            "CommandID": "TransactionStatusQuery",
            "TransactionID": cleaned_tx,
            "PartyA": self._config.short_code,
            "IdentifierType": identifier_type,
            "ResultURL": cb,
            "QueueTimeOutURL": timeout_cb,
            "Remarks": validated_remarks,
            "Occasion": validated_occasion,
        }
        if originator_conversation_id is not None:
            payload["OriginatorConversationID"] = validate_header_value(
                originator_conversation_id.strip(),
                field_name="originator_conversation_id",
            )
        response = await self._http.request(
            "POST",
            "/mpesa/transactionstatus/v1/query",
            headers=await self._auth_headers(reference_id=cleaned_tx),
            json=payload,
            product_name="mpesa",
            token_cache=self._cache,
            token_refresher=self._get_token,
            idempotent=True,
            reference_id=cleaned_tx,
        )
        return parse_model(response, MpesaB2CResponse, reference_id=cleaned_tx)

    async def query_account_balance(
        self,
        *,
        identifier_type: str = "4",
        remarks: str = "Balance query",
        callback_url: str | None = None,
        queue_timeout_url: str | None = None,
    ) -> MpesaB2CResponse:
        """Initiate an async Daraja account balance query asynchronously."""
        validated_remarks = _validate_mpesa_remarks(remarks)
        initiator, sec_cred, cb, timeout_cb = self._resolve_async_daraja_params(
            callback_url=callback_url,
            queue_timeout_url=queue_timeout_url,
            operation="account balance queries",
        )
        response = await self._http.request(
            "POST",
            "/mpesa/accountbalance/v1/query",
            headers=await self._auth_headers(),
            json={
                "Initiator": initiator,
                "SecurityCredential": sec_cred,
                "CommandID": "AccountBalance",
                "PartyA": self._config.short_code,
                "IdentifierType": identifier_type,
                "Remarks": validated_remarks,
                "QueueTimeOutURL": timeout_cb,
                "ResultURL": cb,
            },
            product_name="mpesa",
            token_cache=self._cache,
            token_refresher=self._get_token,
            idempotent=True,
        )
        return parse_model(response, MpesaB2CResponse)

    async def reverse_transaction(
        self,
        transaction_id: str,
        amount: str,
        *,
        receiver_identifier_type: str = "11",
        remarks: str = "Reversal",
        occasion: str = "Reversal",
        callback_url: str | None = None,
        queue_timeout_url: str | None = None,
    ) -> MpesaB2CResponse:
        """Initiate an M-Pesa transaction reversal asynchronously."""
        if not isinstance(transaction_id, str) or not transaction_id.strip():
            raise ValueError("transaction_id must be a non-empty string")
        cleaned_tx = validate_header_value(
            transaction_id.strip(), field_name="transaction_id"
        )
        int_amount = _to_mpesa_int_amount(amount)
        validated_remarks = _validate_mpesa_remarks(remarks)
        validated_occasion = _validate_mpesa_occasion(occasion)
        initiator, sec_cred, cb, timeout_cb = self._resolve_async_daraja_params(
            callback_url=callback_url,
            queue_timeout_url=queue_timeout_url,
            operation="reversals",
        )
        response = await self._http.request(
            "POST",
            "/mpesa/reversal/v1/request",
            headers=await self._auth_headers(reference_id=cleaned_tx),
            json={
                "Initiator": initiator,
                "SecurityCredential": sec_cred,
                "CommandID": "TransactionReversal",
                "TransactionID": cleaned_tx,
                "Amount": int_amount,
                "ReceiverParty": self._config.short_code,
                "RecieverIdentifierType": receiver_identifier_type,
                "ResultURL": cb,
                "QueueTimeOutURL": timeout_cb,
                "Remarks": validated_remarks,
                "Occasion": validated_occasion,
            },
            product_name="mpesa",
            token_cache=self._cache,
            token_refresher=self._get_token,
            reference_id=cleaned_tx,
        )
        return parse_model(response, MpesaB2CResponse, reference_id=cleaned_tx)

    async def close(self) -> None:
        await self._http.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()


_MPESA_DEFINITIVE_FAILURE_CODES = frozenset(
    {"1", "1025", "1032", "1036", "2001", "2006"}
)


def _map_mpesa_query(reference_id: str, result: MpesaStkQueryResponse) -> PaymentResult:
    code = "" if result.result_code is None else str(result.result_code).strip()
    if not code:
        status = NormalizedStatus.PENDING
        finality = StatusFinality.NON_FINAL
        raw_status: str | None = result.error_code or None
    elif code == "0":
        status = NormalizedStatus.SUCCEEDED
        finality = StatusFinality.FINAL
        raw_status = code
    else:
        status = NormalizedStatus.FAILED
        finality = (
            StatusFinality.FINAL
            if code in _MPESA_DEFINITIVE_FAILURE_CODES
            else StatusFinality.PROVISIONAL
        )
        raw_status = code
    return PaymentResult(
        provider="mpesa",
        reference_id=reference_id,
        status=status,
        reason=result.result_desc or None,
        raw_status=raw_status,
        source=ObservationSource.POLL,
        finality=finality,
        supports_status_polling=True,
        raw=result.model_dump(mode="json"),
    )


class MpesaProvider:
    """Synchronous unified provider adapter for Safaricom M-Pesa."""

    def __init__(self, client: MpesaClient) -> None:
        self._client = client

    @property
    def name(self) -> str:
        return "mpesa"

    @property
    def capabilities(self) -> ProviderCapabilities:
        return _MPESA_CAPABILITIES

    def collect(self, request: PaymentRequest) -> PaymentResult:
        if request.currency.upper() != "KES":
            raise ValueError(
                f"Safaricom M-Pesa Daraja supports KES only, got {request.currency!r}"
            )
        acct_ref = ((request.external_id or "").strip() or "Payment")[
            :_MAX_MPESA_ACCOUNT_REFERENCE_LEN
        ]
        res = self._client.stk_push(
            amount=request.amount,
            phone_number=request.payer_msisdn,
            account_reference=acct_ref,
            transaction_desc=((request.payer_message or "").strip() or "Payment")[
                :_MAX_MPESA_TRANSACTION_DESC_LEN
            ],
            callback_url=request.callback_url,
        )
        status = (
            NormalizedStatus.PENDING
            if res.response_code == "0"
            else NormalizedStatus.FAILED
        )
        return PaymentResult(
            provider=self.name,
            reference_id=res.checkout_request_id or res.merchant_request_id,
            status=status,
            amount=request.amount,
            currency=request.currency,
            external_id=request.external_id or None,
            reason=res.response_description or None,
            raw_status=res.response_code or None,
            source=ObservationSource.INITIATION,
            finality=(
                StatusFinality.NON_FINAL
                if status == NormalizedStatus.PENDING
                else StatusFinality.FINAL
            ),
            supports_status_polling=(status == NormalizedStatus.PENDING),
            raw=res.model_dump(mode="json"),
        )

    def disburse(self, request: DisbursementRequest) -> PaymentResult:
        if request.currency.upper() != "KES":
            raise ValueError(
                f"Safaricom M-Pesa Daraja supports KES only, got {request.currency!r}"
            )
        res = self._client.b2c_transfer(
            amount=request.amount,
            phone_number=request.payee_msisdn,
            remarks=request.payer_message or "Payout",
            occasion=request.external_id or "Payout",
            callback_url=request.callback_url,
            originator_conversation_id=request.reference_id,
        )
        status = (
            NormalizedStatus.PENDING
            if res.response_code == "0"
            else NormalizedStatus.FAILED
        )
        return PaymentResult(
            provider=self.name,
            reference_id=res.conversation_id or res.originator_conversation_id,
            status=status,
            amount=request.amount,
            currency=request.currency,
            external_id=request.external_id or None,
            reason=res.response_description or None,
            raw_status=res.response_code or None,
            source=ObservationSource.INITIATION,
            finality=(
                StatusFinality.NON_FINAL
                if status == NormalizedStatus.PENDING
                else StatusFinality.FINAL
            ),
            supports_status_polling=False,
            raw=res.model_dump(mode="json"),
        )

    def get_status(
        self, reference_id: str, *, kind: str = "collection"
    ) -> PaymentResult:
        validate_operation_kind(kind)
        if kind == "disbursement":
            raise NotImplementedError(
                "M-Pesa B2C disbursement status uses asynchronous ResultURL callbacks"
            )
        return _map_mpesa_query(reference_id, self._client.stk_query(reference_id))

    def get_balance(
        self, *, kind: str = "collection", currency: str | None = None
    ) -> BalanceResult:
        del currency
        validate_operation_kind(kind)
        raise NotImplementedError("M-Pesa balance queries use asynchronous callbacks")

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class AsyncMpesaProvider:
    """Asynchronous unified provider adapter for Safaricom M-Pesa."""

    def __init__(self, client: AsyncMpesaClient) -> None:
        self._client = client

    @property
    def name(self) -> str:
        return "mpesa"

    @property
    def capabilities(self) -> ProviderCapabilities:
        return _MPESA_CAPABILITIES

    async def collect(self, request: PaymentRequest) -> PaymentResult:
        if request.currency.upper() != "KES":
            raise ValueError(
                f"Safaricom M-Pesa Daraja supports KES only, got {request.currency!r}"
            )
        acct_ref = ((request.external_id or "").strip() or "Payment")[
            :_MAX_MPESA_ACCOUNT_REFERENCE_LEN
        ]
        res = await self._client.stk_push(
            amount=request.amount,
            phone_number=request.payer_msisdn,
            account_reference=acct_ref,
            transaction_desc=((request.payer_message or "").strip() or "Payment")[
                :_MAX_MPESA_TRANSACTION_DESC_LEN
            ],
            callback_url=request.callback_url,
        )
        status = (
            NormalizedStatus.PENDING
            if res.response_code == "0"
            else NormalizedStatus.FAILED
        )
        return PaymentResult(
            provider=self.name,
            reference_id=res.checkout_request_id or res.merchant_request_id,
            status=status,
            amount=request.amount,
            currency=request.currency,
            external_id=request.external_id or None,
            reason=res.response_description or None,
            raw_status=res.response_code or None,
            source=ObservationSource.INITIATION,
            finality=(
                StatusFinality.NON_FINAL
                if status == NormalizedStatus.PENDING
                else StatusFinality.FINAL
            ),
            supports_status_polling=(status == NormalizedStatus.PENDING),
            raw=res.model_dump(mode="json"),
        )

    async def disburse(self, request: DisbursementRequest) -> PaymentResult:
        if request.currency.upper() != "KES":
            raise ValueError(
                f"Safaricom M-Pesa Daraja supports KES only, got {request.currency!r}"
            )
        res = await self._client.b2c_transfer(
            amount=request.amount,
            phone_number=request.payee_msisdn,
            remarks=request.payer_message or "Payout",
            occasion=request.external_id or "Payout",
            callback_url=request.callback_url,
            originator_conversation_id=request.reference_id,
        )
        status = (
            NormalizedStatus.PENDING
            if res.response_code == "0"
            else NormalizedStatus.FAILED
        )
        return PaymentResult(
            provider=self.name,
            reference_id=res.conversation_id or res.originator_conversation_id,
            status=status,
            amount=request.amount,
            currency=request.currency,
            external_id=request.external_id or None,
            reason=res.response_description or None,
            raw_status=res.response_code or None,
            source=ObservationSource.INITIATION,
            finality=(
                StatusFinality.NON_FINAL
                if status == NormalizedStatus.PENDING
                else StatusFinality.FINAL
            ),
            supports_status_polling=False,
            raw=res.model_dump(mode="json"),
        )

    async def get_status(
        self, reference_id: str, *, kind: str = "collection"
    ) -> PaymentResult:
        validate_operation_kind(kind)
        if kind == "disbursement":
            raise NotImplementedError(
                "M-Pesa B2C disbursement status uses asynchronous ResultURL callbacks"
            )
        res = await self._client.stk_query(reference_id)
        return _map_mpesa_query(reference_id, res)

    async def get_balance(
        self, *, kind: str = "collection", currency: str | None = None
    ) -> BalanceResult:
        del currency
        validate_operation_kind(kind)
        raise NotImplementedError("M-Pesa balance queries use asynchronous callbacks")

    async def aclose(self) -> None:
        await self._client.close()

    async def close(self) -> None:
        await self.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()
