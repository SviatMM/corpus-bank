"""Автономні юніт-тести мікросервісу CORPUS BANK: криптографія, HMAC, DTO й конфіг."""

import asyncio
import importlib.util
import re
import time
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from pydantic import ValidationError

import bank_api
import db as bank_db
import outbox_worker as bank_outbox_worker
import schemas
from bank_api import (
    BankLoginRequest,
    CreateInvoiceRequest,
    FreezeCardRequest,
    LoginRequest,
    PayInvoiceRequest,
    RefundInvoiceRequest,
    TopupAccountRequest,
    _resolve_request_id,
    app,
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


def test_schemas_module_owns_dtos_and_bank_api_reexports() -> None:
    """Модуль src/schemas.py володіє всіма DTO, а bank_api.py лише реекспортує їх."""
    # 1. Перевіряємо, що всі request DTO визначено виключно в schemas.py
    assert LoginRequest is BankLoginRequest
    request_models = (
        BankLoginRequest,
        CreateInvoiceRequest,
        PayInvoiceRequest,
        RefundInvoiceRequest,
        TopupAccountRequest,
        FreezeCardRequest,
    )
    for model_cls in request_models:
        assert model_cls.__module__ == "schemas"
        assert getattr(schemas, model_cls.__name__) is model_cls
        assert getattr(bank_api, model_cls.__name__) is model_cls

    # 2. Перевіряємо наявність усіх response DTO в schemas.py
    expected_response_models = (
        "HealthResponse",
        "BankUserOut",
        "AuthLoginResponse",
        "AuthMeResponse",
        "AuthSessionResponse",
        "LogoutResponse",
        "InvoiceCreatedResponse",
        "InvoiceDetailsResponse",
        "PayInvoiceResponse",
        "RefundInvoiceResponse",
        "TopupAccountResponse",
        "FreezeCardResponse",
        "RecentEventsResponse",
        "DashboardResponse",
        "OutboxDrainResponse",
    )
    for name in expected_response_models:
        cls = getattr(schemas, name)
        assert cls.__module__ == "schemas"

    # 3. У src/bank_api.py не залишилось inline-оголошень BaseModel
    bank_api_source = (
        Path(__file__).resolve().parents[2] / "src" / "bank_api.py"
    ).read_text(encoding="utf-8")
    assert "(BaseModel)" not in bank_api_source


def test_resolve_request_id_echo_sanitization_and_generation() -> None:
    """_resolve_request_id ехо-повертає безпечний ID і замінює невалідні на 16-hex."""
    # 1. Валідні ASCII-ідентифікатори (<= 64 символи) повертаються без змін
    assert _resolve_request_id("req-2026_abcDEF09") == "req-2026_abcDEF09"
    max_len_id = "A" * 64
    assert _resolve_request_id(max_len_id) == max_len_id

    # 2. Відсутні, задовгі або небезпечні значення замінюються на 16-hex UUID
    unsafe_values = [
        None,
        "",
        "a" * 65,
        "has space",
        "crlf\r\nX-Evil: 1",
        "trailing\n",
        "кирилиця-123",
        "bad/slash",
    ]
    for raw in unsafe_values:
        generated = _resolve_request_id(raw)
        assert re.fullmatch(r"[0-9a-f]{16}", generated) is not None
        assert generated != raw


def test_openapi_schema_has_typed_response_models_for_all_json_routes() -> None:
    """OpenAPI-схема підтверджує типізовані response_model на всіх JSON-маршрутах."""
    # 1. Будуємо OpenAPI-специфікацію dev-додатку та звіряємо кожен /api/v1/* маршрут
    spec = app.openapi()
    paths = spec["paths"]
    expected_refs = {
        ("/api/v1/health", "get", "200"): "#/components/schemas/HealthResponse",
        ("/api/v1/auth/login", "post", "200"): "#/components/schemas/AuthLoginResponse",
        (
            "/api/v1/auth/register",
            "post",
            "201",
        ): "#/components/schemas/AuthLoginResponse",
        ("/api/v1/auth/me", "get", "200"): "#/components/schemas/AuthMeResponse",
        (
            "/api/v1/auth/session",
            "get",
            "200",
        ): "#/components/schemas/AuthSessionResponse",
        ("/api/v1/auth/logout", "post", "200"): "#/components/schemas/LogoutResponse",
        ("/api/v1/dashboard", "get", "200"): "#/components/schemas/DashboardResponse",
        (
            "/api/v1/invoices",
            "post",
            "201",
        ): "#/components/schemas/InvoiceCreatedResponse",
        (
            "/api/v1/invoices/{invoice_id}",
            "get",
            "200",
        ): "#/components/schemas/InvoiceDetailsResponse",
        (
            "/api/v1/invoices/{invoice_id}/pay",
            "post",
            "200",
        ): "#/components/schemas/PayInvoiceResponse",
        (
            "/api/v1/invoices/{invoice_id}/refund",
            "post",
            "200",
        ): "#/components/schemas/RefundInvoiceResponse",
        (
            "/api/v1/admin/invoices/{invoice_id}/refund",
            "post",
            "200",
        ): "#/components/schemas/RefundInvoiceResponse",
        (
            "/api/v1/admin/webhooks/{delivery_id}/retry",
            "post",
            "200",
        ): "#/components/schemas/WebhookRetryResponse",
        (
            "/api/v1/accounts/{account_id}/topup",
            "post",
            "200",
        ): "#/components/schemas/TopupAccountResponse",
        (
            "/api/v1/cards/{card_id}/freeze",
            "patch",
            "200",
        ): "#/components/schemas/FreezeCardResponse",
        (
            "/api/v1/events/recent",
            "get",
            "200",
        ): "#/components/schemas/RecentEventsResponse",
        (
            "/api/v1/internal/outbox/drain",
            "get",
            "200",
        ): "#/components/schemas/OutboxDrainResponse",
        (
            "/api/v1/internal/outbox/drain",
            "post",
            "200",
        ): "#/components/schemas/OutboxDrainResponse",
    }

    # 2. Жоден /api/v1/* маршрут не може залишитись без перевіреної типізованої схеми
    discovered_api_ops = {
        (path, method)
        for path, methods in paths.items()
        if path.startswith("/api/v1/")
        for method in methods
    }
    expected_api_ops = {(p, m) for p, m, _code in expected_refs}
    assert discovered_api_ops == expected_api_ops

    for (path, method, status_str), expected_ref in expected_refs.items():
        schema_obj = paths[path][method]["responses"][status_str]["content"][
            "application/json"
        ]["schema"]
        assert schema_obj.get("$ref") == expected_ref

    # 3. Перевіряємо наявність BankUserOut у components.schemas
    assert "BankUserOut" in spec["components"]["schemas"]


def test_auth_session_endpoint_gates_dev_hints_by_app_env() -> None:
    """GET /api/v1/auth/session віддає 200 без 401 і ховає dev-підказки у production."""
    from conftest import asgi_request

    # 1. У development-профілі dev_hints_enabled=True, authenticated=False без 401
    st_dev, dev_body, _ = asgi_request("GET", "/api/v1/auth/session")
    assert st_dev == 200
    assert dev_body["authenticated"] is False
    assert dev_body["user"] is None
    assert dev_body["dev_hints_enabled"] is True
    assert dev_body["store_url"]

    # 2. У production-профілі dev_hints_enabled=False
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
    st_prod, prod_body, _ = asgi_request(
        "GET", "/api/v1/auth/session", app_override=prod_app
    )
    assert st_prod == 200
    assert prod_body["authenticated"] is False
    assert prod_body["user"] is None
    assert prod_body["dev_hints_enabled"] is False
    assert prod_body["store_url"] == "https://shop.corpusterrae.ua"


def test_vercel_main_entrypoint_exports_fastapi_app() -> None:
    """Кореневий main.py додає src у sys.path і реекспортує FastAPI app."""
    # 1. Завантажуємо кореневий main.py через importlib як Vercel Python Runtime
    repo_root = Path(__file__).resolve().parents[2]
    main_path = repo_root / "main.py"
    assert main_path.is_file()

    spec = importlib.util.spec_from_file_location("corpus_bank_vercel_main", main_path)
    assert spec is not None
    assert spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # 2. Перевіряємо експорт FastAPI-додатку та наявність маршруту health
    assert isinstance(mod.app, FastAPI)
    assert mod.app is bank_api.app


def test_supavisor_pooler_detection_and_vercel_pool_bounds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Supavisor Transaction Pooler вимикає prepared statements і startup -c options."""
    # 1. Прямий PostgreSQL (локальний Docker) зберігає DB_SESSION_OPTIONS
    monkeypatch.delenv("DB_TRANSACTION_POOLER", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)
    direct_kwargs = bank_db._build_connect_kwargs(
        "postgresql://bank_admin:secret@127.0.0.1:5434/bank_db"
    )
    assert direct_kwargs["options"] == bank_db.DB_SESSION_OPTIONS
    assert "prepare_threshold" not in direct_kwargs
    assert bank_db._resolve_pool_bounds() == (1, 20)

    # 2. Порт :6543, хост pooler.supabase.com та DB_TRANSACTION_POOLER=1 вмикають режим
    for pooler_url in (
        "postgresql://postgres.ref:pw@aws-0-eu-central-1.pooler.supabase.com:6543/postgres",
        "postgresql://postgres.ref:pw@aws-0-eu-central-1.pooler.supabase.com:5432/postgres",
        "postgresql://bank_admin:pw@db.internal:6543/bank_db",
    ):
        pooler_kwargs = bank_db._build_connect_kwargs(pooler_url)
        assert pooler_kwargs["prepare_threshold"] is None
        assert "options" not in pooler_kwargs

    monkeypatch.setenv("DB_TRANSACTION_POOLER", "1")
    env_kwargs = bank_db._build_connect_kwargs(
        "postgresql://bank_admin:secret@127.0.0.1:5434/bank_db"
    )
    assert env_kwargs["prepare_threshold"] is None
    assert "options" not in env_kwargs

    # 3. У середовищі VERCEL=1 ліміти пулу звужуються до (0, 4)
    monkeypatch.setenv("VERCEL", "1")
    assert bank_db._resolve_pool_bounds() == (0, 4)


def test_internal_outbox_drain_auth_and_batch_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GET/POST /api/v1/internal/outbox/drain fail-closed без секрету і приймає auth."""
    from conftest import asgi_request

    # 1. Готуємо ізольований app із відомим merchant_api_key та стаб relay_once
    called_limits: list[int] = []

    def _fake_relay_once(*, limit: int = 50, **_kwargs: Any) -> dict[str, Any]:
        called_limits.append(limit)
        return {
            "claimed": 3,
            "published": 2,
            "failed": 1,
            "dead_lettered": 0,
            "last_error": "HTTP 503",
        }

    monkeypatch.setattr(bank_outbox_worker, "relay_once", _fake_relay_once)
    monkeypatch.delenv("CRON_SECRET", raising=False)

    drain_settings = BankSettings(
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
    drain_app = create_app(drain_settings)

    # 2. Без заголовків авторизації — 401; із хибним токеном/ключем — 403
    for method in ("GET", "POST"):
        st_anon, _, _ = asgi_request(
            method, "/api/v1/internal/outbox/drain", app_override=drain_app
        )
        assert st_anon == 401

        st_bad_bearer, _, _ = asgi_request(
            method,
            "/api/v1/internal/outbox/drain",
            headers={"Authorization": "Bearer wrong-cron-secret"},
            app_override=drain_app,
        )
        assert st_bad_bearer == 403

        st_bad_key, _, _ = asgi_request(
            method,
            "/api/v1/internal/outbox/drain",
            headers={"X-Merchant-Key": "wrong-merchant-key"},
            app_override=drain_app,
        )
        assert st_bad_key == 403
    assert called_limits == []

    # 3. Валідний Bearer CRON_SECRET на GET запускає батч і повертає OutboxDrainResponse
    monkeypatch.setenv("CRON_SECRET", "vercel_cron_secret_2026_strong")
    st_cron, cron_body, _ = asgi_request(
        "GET",
        "/api/v1/internal/outbox/drain?limit=15",
        headers={"Authorization": "Bearer vercel_cron_secret_2026_strong"},
        app_override=drain_app,
    )
    assert st_cron == 200
    assert cron_body == {
        "ok": True,
        "claimed": 3,
        "processed": 3,
        "delivered": 2,
        "published": 2,
        "failed": 1,
        "dead_lettered": 0,
        "last_error": "HTTP 503",
    }

    # 4. Валідний X-Merchant-Key на POST також успішно запускає 1 батч
    st_merch, merch_body, _ = asgi_request(
        "POST",
        "/api/v1/internal/outbox/drain?limit=10",
        headers={"X-Merchant-Key": "prod_bank_merchant_key_secure_2026"},
        app_override=drain_app,
    )
    assert st_merch == 200
    assert merch_body["delivered"] == 2
    assert merch_body["processed"] == 3
    assert called_limits == [15, 10]


def test_cors_origins_and_show_demo_hints_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CORS включає STORE_PUBLIC_URL і BANK_PUBLIC_URL, а SHOW_DEMO_HINTS керує UI."""
    from conftest import asgi_request

    # 1. Перевіряємо включення публічних URL у білий список CORS без wildcard
    prod_settings = BankSettings(
        app_env="production",
        database_url="postgresql://bank_admin:x@127.0.0.1:5434/bank_db",
        merchant_api_key="prod_bank_merchant_key_secure_2026",
        webhook_secret="prod_bank_webhook_secret_secure_2026",
        store_webhook_url="https://shop.corpusterrae.ua/api/v1/webhooks/corpus-bank",
        public_bank_url="https://pay.corpusbank.ua/portal",
        store_public_url="https://shop.corpusterrae.ua/store",
        log_sql=False,
        skip_startup_ddl=True,
        bank_admin_email="admin@corpusbank.ua",
        bank_admin_password="ProdBankAdmin!2026",
        allowed_return_hosts=("127.0.0.1", "localhost", "shop.corpusterrae.ua"),
    )
    origins = bank_api._allowed_cors_origins(prod_settings)
    assert "https://shop.corpusterrae.ua" in origins
    assert "https://pay.corpusbank.ua" in origins
    assert "*" not in origins

    # 2. У production SHOW_DEMO_HINTS=true дозволяє показати demo-підказки портфоліо
    monkeypatch.setenv("SHOW_DEMO_HINTS", "true")
    prod_app = create_app(prod_settings)
    st_on, body_on, _ = asgi_request(
        "GET", "/api/v1/auth/session", app_override=prod_app
    )
    assert st_on == 200
    assert body_on["dev_hints_enabled"] is True

    monkeypatch.setenv("SHOW_DEMO_HINTS", "false")
    st_off, body_off, _ = asgi_request(
        "GET", "/api/v1/auth/session", app_override=prod_app
    )
    assert st_off == 200
    assert body_off["dev_hints_enabled"] is False
