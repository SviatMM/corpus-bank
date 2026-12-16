"""Конфігурація незалежного фінтех-сервісу CORPUS BANK із змінних середовища."""

import os
from dataclasses import dataclass
from urllib.parse import urlsplit

DEV_DEFAULT_MERCHANT_KEY = "cb_live_corpus_terrae_merchant_key_2026"
DEV_DEFAULT_WEBHOOK_SECRET = "cb_whsec_corpus_terrae_hmac_secret_2026"
DEV_DEFAULT_ADMIN_EMAIL = "bank.admin@corpusbank.ua"
DEV_DEFAULT_ADMIN_PASSWORD = "bank2026"


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    """Перетворити рядкову змінну середовища в булеве значення."""
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _build_allowed_return_hosts(
    store_public_url: str,
    public_bank_url: str,
    extra_hosts_raw: str = "",
) -> tuple[str, ...]:
    """Побудувати білий список дозволених хостів return_url без дублікатів."""
    # 1. Збираємо хости з публічних URL магазину, банку та локальних адрес
    candidates: list[str] = ["127.0.0.1", "localhost"]
    for url in (store_public_url, public_bank_url):
        host = (urlsplit(url).hostname or "").strip().lower()
        if host:
            candidates.append(host)

    # 2. Додаємо опційні домени з BANK_ALLOWED_RETURN_HOSTS
    for raw_item in extra_hosts_raw.split(","):
        item = raw_item.strip().lower()
        if item:
            candidates.append(item)

    # 3. Повертаємо незмінний кортеж унікальних хостів у стабільному порядку
    return tuple(dict.fromkeys(candidates))


@dataclass(frozen=True, slots=True)
class BankSettings:
    """Параметри підключення до bank_db, HMAC-секретів, адміна і URL мерчанта."""

    app_env: str
    database_url: str
    merchant_api_key: str
    webhook_secret: str
    store_webhook_url: str
    public_bank_url: str
    store_public_url: str
    log_sql: bool
    skip_startup_ddl: bool
    bank_admin_email: str
    bank_admin_password: str
    allowed_return_hosts: tuple[str, ...]
    log_http: bool = True
    log_format: str = "pretty"
    show_demo_hints: bool | None = None
    cron_secret: str = ""


def load_bank_settings() -> BankSettings:
    """Зчитати налаштування CORPUS BANK із змінних середовища."""
    # 1. Завантажуємо параметри оточення, bank_db, ключів мерчанта та адміністратора
    app_env = os.getenv("APP_ENV", "development").strip().lower() or "development"
    merchant_api_key = os.getenv("BANK_MERCHANT_KEY", DEV_DEFAULT_MERCHANT_KEY)
    webhook_secret = os.getenv("BANK_WEBHOOK_SECRET", DEV_DEFAULT_WEBHOOK_SECRET)
    bank_admin_email = (
        os.getenv("BANK_ADMIN_EMAIL", DEV_DEFAULT_ADMIN_EMAIL).strip().lower()
        or DEV_DEFAULT_ADMIN_EMAIL
    )
    bank_admin_password = os.getenv("BANK_ADMIN_PASSWORD", DEV_DEFAULT_ADMIN_PASSWORD)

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

    if app_env == "production" and (
        bank_admin_password == DEV_DEFAULT_ADMIN_PASSWORD
        or len(bank_admin_password.strip()) < 8
    ):
        raise RuntimeError(
            "У production-середовищі обов'язково задайте надійний "
            "BANK_ADMIN_PASSWORD (не dev-дефолт, >= 8 символів)"
        )

    # 3. Формуємо публічні URL-адреси та білий список хостів для return_url
    public_bank_url = os.getenv("BANK_PUBLIC_URL", "http://127.0.0.1:8101").rstrip("/")
    store_public_url = os.getenv("STORE_PUBLIC_URL", "http://127.0.0.1:8000").rstrip(
        "/"
    )
    allowed_return_hosts = _build_allowed_return_hosts(
        store_public_url,
        public_bank_url,
        os.getenv("BANK_ALLOWED_RETURN_HOSTS", ""),
    )

    # 4. Повертаємо незмінний об'єкт конфігурації банку
    raw_log_format = os.getenv("LOG_FORMAT", "pretty").strip().lower()
    log_format = "json" if raw_log_format == "json" else "pretty"
    raw_show_demo = os.getenv("SHOW_DEMO_HINTS")
    show_demo_hints = (
        _parse_bool(raw_show_demo, default=False)
        if raw_show_demo is not None and raw_show_demo.strip() != ""
        else None
    )
    cron_secret = os.getenv("CRON_SECRET", "").strip()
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
        public_bank_url=public_bank_url,
        store_public_url=store_public_url,
        log_sql=_parse_bool(os.getenv("LOG_SQL", "1"), default=True),
        skip_startup_ddl=_parse_bool(os.getenv("SKIP_STARTUP_DDL", "0"), default=False),
        bank_admin_email=bank_admin_email,
        bank_admin_password=bank_admin_password,
        allowed_return_hosts=allowed_return_hosts,
        log_http=_parse_bool(os.getenv("LOG_HTTP", "1"), default=True),
        log_format=log_format,
        show_demo_hints=show_demo_hints,
        cron_secret=cron_secret,
    )


bank_settings = load_bank_settings()
