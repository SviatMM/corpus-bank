"""Автономні юніт-тести мікросервісу CORPUS BANK: криптографія, HMAC і конфіг."""

import pytest

from config import BankSettings, load_bank_settings
from crypto import generate_receipt_code, sign_webhook_payload, verify_secret_equal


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


def test_bank_sign_webhook_and_receipt_code() -> None:
    """HMAC-SHA256 підпис детермінований, а код квитанції відповідає формату CB-*."""
    # 1. Перевіряємо стабільність HMAC-підпису
    payload = b'{"event":"invoice.paid","order_id":42,"amount":"14800.00"}'
    sig1 = sign_webhook_payload(payload, "cb_whsec_test_secret_123456")
    sig2 = sign_webhook_payload(payload, "cb_whsec_test_secret_123456")
    assert sig1 == sig2
    assert sig1.startswith("sha256=")
    assert len(sig1) == 71

    # 2. Перевіряємо формат квитанції
    code = generate_receipt_code("CB")
    assert code.startswith("CB-2026-")
    assert len(code) == 16


def test_bank_production_config_rejects_default_secrets(monkeypatch) -> None:
    """BankSettings має __slots__ і блокує дефолтні секрети в APP_ENV=production."""
    assert hasattr(BankSettings, "__slots__")

    # 1. У production без власних секретів — RuntimeError
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("BANK_MERCHANT_KEY", raising=False)
    monkeypatch.delenv("BANK_WEBHOOK_SECRET", raising=False)
    with pytest.raises(RuntimeError, match="BANK_"):
        load_bank_settings()

    # 2. Із власними секретами — конфіг валідний
    monkeypatch.setenv("BANK_MERCHANT_KEY", "prod_bank_merchant_key_secure_2026")
    monkeypatch.setenv("BANK_WEBHOOK_SECRET", "prod_bank_webhook_secret_secure_2026")
    settings = load_bank_settings()
    assert settings.app_env == "production"
