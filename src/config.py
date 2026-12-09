"""Конфігурація незалежного фінтех-сервісу CORPUS BANK із змінних середовища."""

import os
from dataclasses import dataclass

DEV_DEFAULT_MERCHANT_KEY = "cb_live_corpus_terrae_merchant_key_2026"
DEV_DEFAULT_WEBHOOK_SECRET = "cb_whsec_corpus_terrae_hmac_secret_2026"


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    """Перетворити рядкову змінну середовища в булеве значення."""
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True, slots=True)
class BankSettings:
    """Параметри підключення до bank_db, HMAC-секретів і URL магазину-мерчанта."""

    app_env: str
    database_url: str
    merchant_api_key: str
    webhook_secret: str
    store_webhook_url: str
    public_bank_url: str
    store_public_url: str
    log_sql: bool


def load_bank_settings() -> BankSettings:
    """Зчитати налаштування CORPUS BANK із змінних середовища."""
    # 1. Завантажуємо параметри оточення, bank_db, ключів мерчанта та URL-адрес
    app_env = os.getenv("APP_ENV", "development").strip().lower() or "development"
    merchant_api_key = os.getenv("BANK_MERCHANT_KEY", DEV_DEFAULT_MERCHANT_KEY)
    webhook_secret = os.getenv("BANK_WEBHOOK_SECRET", DEV_DEFAULT_WEBHOOK_SECRET)

    # 2. У production-режимі блокуємо старт із дефолтними або слабкими dev-секретами
    if app_env == "production" and (
        merchant_api_key == DEV_DEFAULT_MERCHANT_KEY
        or webhook_secret == DEV_DEFAULT_WEBHOOK_SECRET
        or len(merchant_api_key.strip()) < 16
        or len(webhook_secret.strip()) < 16
    ):
        raise RuntimeError(
            "У production-середовищі обов'язково задайте надійні "
            "BANK_MERCHANT_KEY та BANK_WEBHOOK_SECRET (не dev-дефолти, >= 16 символів)"
        )

    # 3. Повертаємо незмінний об'єкт конфігурації банку
    return BankSettings(
        app_env=app_env,
        database_url=os.getenv(
            "BANK_DATABASE_URL",
            "postgresql://bank_admin:bank_dev_super@127.0.0.1:5434/bank_db",
        ),
        merchant_api_key=merchant_api_key,
        webhook_secret=webhook_secret,
        store_webhook_url=os.getenv(
            "STORE_WEBHOOK_URL",
            "http://api:8000/api/v1/webhooks/corpus-bank",
        ),
        public_bank_url=os.getenv("BANK_PUBLIC_URL", "http://127.0.0.1:8101").rstrip(
            "/"
        ),
        store_public_url=os.getenv("STORE_PUBLIC_URL", "http://127.0.0.1:8000").rstrip(
            "/"
        ),
        log_sql=_parse_bool(os.getenv("LOG_SQL", "1"), default=True),
    )


bank_settings = load_bank_settings()
