"""Автономні юніт-тести мікросервісу CORPUS BANK: криптографія, HMAC, DTO й конфіг."""

import asyncio
import time
from decimal import Decimal

import pytest
from pydantic import ValidationError

from bank_api import (
    CreateInvoiceRequest,
    FreezeCardRequest,
    LoginRequest,
    PayInvoiceRequest,
    RefundInvoiceRequest,
    TopupAccountRequest,
    create_app,
)
from config import BankSettings, load_bank_settings
from crypto import (
    PBKDF2_ITERATIONS,
    generate_receipt_code,
    generate_session_token,
    hash_password,
    hash_session_token,
    sign_webhook_payload,
    verify_password,
    verify_password_dummy,
    verify_secret_equal,
    verify_timestamped_webhook_signature,
)


@pytest.mark.parametrize(
    ("provided", "expected", "outcome"),
    [
        ("cb_live_key_12345678", "cb_live_key_12345678", True),
        ("cb_live_key_12345678", "cb_live_key_12345679", False),
        ("", "", False),
        ("secret", "", False),
        ("", "secret", False),
    ],
)
def test_bank_verify_secret_equal_constant_time(
    provided: str, expected: str, outcome: bool
) -> None:
    """Порівняння секретів CORPUS BANK у constant-time відхиляє порожні рядки."""
    assert verify_secret_equal(provided, expected) is outcome


def test_bank_sign_webhook_timestamped_and_receipt_code() -> None:
    """Timestamp-HMAC детермінований, захищає від replay, а квитанція має 48-біт."""
    # 1. Перевіряємо детермінованість та верифікацію Timestamp-HMAC підпису
    payload = b'{"event":"invoice.paid","order_id":42,"amount":"14800.00"}'
    secret = "cb_whsec_test_secret_123456"
    now_ts = int(time.time())
    ts_str = str(now_ts)

    sig1 = sign_webhook_payload(payload, ts_str, secret)
    sig2 = sign_webhook_payload(payload, ts_str, secret)
    assert sig1 == sig2
    assert sig1.startswith("sha256=")
    assert len(sig1) == 71
    assert sig1 != sign_webhook_payload(payload, str(now_ts + 1), secret)

    # 2. Верифікація приймає свіжий підпис і відхиляє replay > 300с або підміну
    assert verify_timestamped_webhook_signature(
        payload, ts_str, sig1, secret, max_age_seconds=300, now_ts=now_ts + 120
    )
    assert not verify_timestamped_webhook_signature(
        payload, ts_str, sig1, secret, max_age_seconds=300, now_ts=now_ts + 301
    )
    assert not verify_timestamped_webhook_signature(
        b'{"event":"tampered"}', ts_str, sig1, secret, now_ts=now_ts
    )
    assert not verify_timestamped_webhook_signature(
        payload, "not-a-timestamp", sig1, secret, now_ts=now_ts
    )

    # 3. Перевіряємо 48-бітний формат квитанції (CB-2026-<12 hex> = 20 символів)
    code = generate_receipt_code("CB")
    assert code.startswith("CB-2026-")
    assert len(code) == 20


def test_bank_password_pbkdf2_and_session_tokens() -> None:
    """PBKDF2 працює на 600_000 ітераціях, dummy повертає False, токен має 64-hex."""
    # 1. Хешування та constant-time перевірка паролів
    hashed = hash_password("strongBankPass!2026")
    assert hashed.startswith(f"pbkdf2_sha256${PBKDF2_ITERATIONS}$")
    assert verify_password("strongBankPass!2026", hashed) is True
    assert verify_password("wrongPassword", hashed) is False
    assert verify_password("any", "invalid-hash-format") is False
    assert verify_password_dummy("any-password") is False

    # 2. Генерація сесійних токенів і 64-символьного SHA-256 хешу
    raw_token, token_hash = generate_session_token()
    assert len(raw_token) >= 40
    assert len(token_hash) == 64
    assert token_hash == hash_session_token(raw_token)


def test_bank_production_config_rejects_default_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BankSettings має __slots__ і блокує dev-секрети й слабкий пароль у prod."""
    assert hasattr(BankSettings, "__slots__")

    # 1. У production без власних merchant/webhook секретів — RuntimeError
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("BANK_MERCHANT_KEY", raising=False)
    monkeypatch.delenv("BANK_WEBHOOK_SECRET", raising=False)
    monkeypatch.delenv("BANK_ADMIN_PASSWORD", raising=False)
    with pytest.raises(RuntimeError, match="BANK_MERCHANT_KEY"):
        load_bank_settings()

    # 2. Зі стійкими ключами, але дефолтним/коротким admin паролем — помилка
    monkeypatch.setenv("BANK_MERCHANT_KEY", "prod_bank_merchant_key_secure_2026")
    monkeypatch.setenv("BANK_WEBHOOK_SECRET", "prod_bank_webhook_secret_secure_2026")
    monkeypatch.setenv("BANK_ADMIN_PASSWORD", "bank2026")
    with pytest.raises(RuntimeError, match="BANK_ADMIN_PASSWORD"):
        load_bank_settings()

    monkeypatch.setenv("BANK_ADMIN_PASSWORD", "short7")
    with pytest.raises(RuntimeError, match="BANK_ADMIN_PASSWORD"):
        load_bank_settings()

    # 3. Із надійними секретами й паролем адміна — конфіг валідний
    monkeypatch.setenv("BANK_ADMIN_PASSWORD", "ProdBankAdmin!2026")
    monkeypatch.setenv("STORE_PUBLIC_URL", "https://shop.corpusterrae.ua")
    monkeypatch.setenv("BANK_PUBLIC_URL", "https://pay.corpusbank.ua")
    settings = load_bank_settings()
    assert settings.app_env == "production"
    assert "shop.corpusterrae.ua" in settings.allowed_return_hosts
    assert "pay.corpusbank.ua" in settings.allowed_return_hosts
    assert "127.0.0.1" in settings.allowed_return_hosts
    assert "localhost" in settings.allowed_return_hosts


def test_bank_dtos_forbid_extra_fields_and_open_redirects() -> None:
    """Усі DTO мають extra=forbid, а return_url блокує сторонні домени."""
    # 1. Open Redirect і userinfo у return_url відхиляються
    with pytest.raises(ValidationError):
        CreateInvoiceRequest(
            external_order_id="101",
            idempotency_key="idem-open-redirect-1",
            amount=Decimal("100.00"),
            return_url="https://evil.example/steal",
        )
    with pytest.raises(ValidationError):
        CreateInvoiceRequest(
            external_order_id="102",
            idempotency_key="idem-open-redirect-2",
            amount=Decimal("100.00"),
            return_url="http://127.0.0.1@evil.example/steal",
        )

    # 2. Зайві поля (extra="forbid") відхиляються на всіх DTO
    with pytest.raises(ValidationError):
        LoginRequest(email="a@b.ua", password="secret", role="admin")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        PayInvoiceRequest(card_id=1, extra_field=True)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        RefundInvoiceRequest(reason="ok", unknown="x")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        TopupAccountRequest(amount=Decimal("500.00"), rogue=1)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        FreezeCardRequest(is_frozen=True, admin=True)  # type: ignore[call-arg]


def test_production_app_disables_openapi_docs_and_sets_hsts() -> None:
    """У production-профілі вимкнено /docs та /openapi.json і додано HSTS."""
    prod_settings = BankSettings(
        app_env="production",
        database_url="postgresql://bank_admin:x@127.0.0.1:5434/bank_db",
        merchant_api_key="prod_bank_merchant_key_secure_2026",
        webhook_secret="prod_bank_webhook_secret_secure_2026",
        store_webhook_url="https://shop.corpusterrae.ua/api/v1/webhooks/corpus-bank",
        public_bank_url="https://pay.corpusbank.ua",
        store_public_url="https://shop.corpusterrae.ua",
        log_sql=False,
        skip_startup_ddl=True,
        bank_admin_email="admin@corpusbank.ua",
        bank_admin_password="ProdBankAdmin!2026",
        allowed_return_hosts=("127.0.0.1", "localhost", "shop.corpusterrae.ua"),
    )
    prod_app = create_app(prod_settings)
    assert prod_app.docs_url is None
    assert prod_app.redoc_url is None
    assert prod_app.openapi_url is None

    # Перевіряємо через ASGI: /docs -> 404 та наявність Strict-Transport-Security
    status_code = 0
    resp_headers: dict[str, str] = {}

    async def _run() -> None:
        nonlocal status_code
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "https",
            "path": "/docs",
            "raw_path": b"/docs",
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 51000),
            "server": ("127.0.0.1", 8101),
        }
        sent = False

        async def receive() -> dict:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": b"", "more_body": False}
            return {"type": "http.disconnect"}

        async def send(msg: dict) -> None:
            nonlocal status_code
            if msg["type"] == "http.response.start":
                status_code = int(msg["status"])
                for k, v in msg.get("headers", []):
                    resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")

        await prod_app(scope, receive, send)

    asyncio.run(_run())
    assert status_code == 404
    assert "max-age=" in resp_headers.get("strict-transport-security", "")
