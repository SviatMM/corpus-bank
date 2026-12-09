"""Криптографія CORPUS BANK: HMAC-SHA256 підписи вебхуків і коди квитанцій."""

import hashlib
import hmac
import secrets


def sign_webhook_payload(raw_body: bytes, secret: str) -> str:
    """Згенерувати HMAC-SHA256 підпис тіла вебхука для перевірки на стороні магазину."""
    # 1. Обчислюємо криптографічний дайджест HMAC-SHA256 у hex-форматі
    digest = hmac.new(
        secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    return f"sha256={digest}"


def verify_secret_equal(provided: str, expected: str) -> bool:
    """Порівняти два секрети в константному часі для захисту від timing-атак."""
    # 1. Забороняємо порожні секрети й виконуємо constant-time порівняння
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def generate_receipt_code(prefix: str = "CB") -> str:
    """Згенерувати унікальний код банківської квитанції (напр. CB-2026-8F4A1C9B)."""
    token = secrets.token_hex(4).upper()
    return f"{prefix}-2026-{token}"
