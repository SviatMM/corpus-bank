"""Криптографія CORPUS BANK: PBKDF2-паролі, сесії, Timestamp-HMAC і квитанції."""

import hashlib
import hmac
import secrets
import time
from datetime import UTC, datetime

PBKDF2_ITERATIONS = 600_000
_DUMMY_PASSWORD_HASH = f"pbkdf2_sha256${PBKDF2_ITERATIONS}${'0' * 32}${'0' * 64}"


def hash_password(plain_password: str) -> str:
    """Захешувати пароль користувача банку через PBKDF2-HMAC-SHA256 (600k ітерацій)."""
    # 1. Генеруємо криптографічну сіль і обчислюємо PBKDF2-HMAC-SHA256
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        plain_password.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS,
    ).hex()

    # 2. Повертаємо версіонований хеш у форматі pbkdf2_sha256$iterations$salt$digest
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${digest}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    """Перевірити пароль користувача банку у constant-time через hmac.compare_digest."""
    # 1. Валідуємо формат версіонованого хешу та кількість ітерацій
    parts = (stored_hash or "").split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
    except ValueError:
        return False
    if iterations <= 0:
        return False
    salt, expected = parts[2], parts[3]
    if not salt or not expected:
        return False

    # 2. Обчислюємо кандидатський дайджест і порівнюємо без витоку часу
    candidate = hashlib.pbkdf2_hmac(
        "sha256",
        plain_password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
    ).hex()
    return hmac.compare_digest(candidate, expected)


def verify_password_dummy(plain_password: str) -> bool:
    """Виконати фіктивну перевірку PBKDF2 для усунення email timing-оракула."""
    # 1. Витрачаємо той самий час PBKDF2-HMAC-SHA256, що й для реального користувача
    verify_password(plain_password, _DUMMY_PASSWORD_HASH)
    return False


def hash_session_token(raw_token: str) -> str:
    """Обчислити 64-символьний SHA-256 хеш сесійного токена CORPUS BANK."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_session_token() -> tuple[str, str]:
    """Згенерувати високоентропійний сесійний токен і його SHA-256 хеш (64 символи)."""
    # 1. Створюємо випадковий URL-safe токен (256 біт ентропії)
    raw_token = secrets.token_urlsafe(32)

    # 2. Повертаємо пару (сирий токен для клієнта, SHA-256 хеш для bank_sessions)
    return raw_token, hash_session_token(raw_token)


def sign_webhook_payload(raw_body: bytes, timestamp: str, secret: str) -> str:
    """Згенерувати Timestamp-bound HMAC-SHA256 підпис тіла вебхука для магазину."""
    # 1. Прив'язуємо мітку часу до сирих байтів тіла для захисту від Replay-атак
    signed_input = f"{timestamp}.".encode() + raw_body
    digest = hmac.new(
        secret.encode("utf-8"),
        signed_input,
        hashlib.sha256,
    ).hexdigest()
    return f"sha256={digest}"


def verify_timestamped_webhook_signature(
    raw_body: bytes,
    timestamp: str,
    signature: str,
    secret: str,
    max_age_seconds: int = 300,
    *,
    now_ts: int | None = None,
) -> bool:
    """Перевірити Timestamp-bound HMAC-SHA256 підпис і вікно свіжості вебхука."""
    # 1. Перевіряємо наявність обов'язкових параметрів і коректність формату підпису
    if not timestamp or not signature or not secret:
        return False
    clean_sig = signature.strip()
    if not clean_sig.startswith("sha256="):
        return False
    try:
        ts_val = int(timestamp.strip())
    except ValueError:
        return False

    # 2. Перевіряємо вікно свіжості timestamp для відсікання replay-запитів
    current_ts = int(time.time()) if now_ts is None else now_ts
    if abs(current_ts - ts_val) > max_age_seconds:
        return False

    # 3. Порівнюємо очікуваний і отриманий дайджести в константному часі
    expected = sign_webhook_payload(raw_body, str(ts_val), secret)
    return hmac.compare_digest(expected, clean_sig)


def verify_secret_equal(provided: str, expected: str) -> bool:
    """Порівняти два секрети в константному часі для захисту від timing-атак."""
    # 1. Забороняємо порожні секрети й виконуємо constant-time порівняння
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def generate_receipt_code(prefix: str = "CB") -> str:
    """Згенерувати код банківської квитанції з 48-бітною ентропією (12 hex)."""
    # 1. Формуємо унікальний код виду CB-2026-8F4A1C9B2E7D
    token = secrets.token_hex(6).upper()
    year = datetime.now(UTC).year
    return f"{prefix}-{year}-{token}"
