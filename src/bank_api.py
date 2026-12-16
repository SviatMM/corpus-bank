"""Точка входу незалежного фінтех-сервісу CORPUS BANK (FastAPI, порт 8101)."""

import logging
import os
import re
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import psycopg
from fastapi import FastAPI, Header, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

import config as bank_config
import outbox_worker as bank_outbox_worker
import service as bank_service
from crypto import verify_secret_equal
from db import check_bank_db, close_bank_pool, init_bank_db
from logging_setup import (
    begin_request_context,
    configure_logging,
    end_request_context,
    install_health_check_filter,
)
from schemas import (
    AdminRefundRequest,
    AuthLoginResponse,
    AuthMeResponse,
    AuthSessionResponse,
    BankLoginRequest,
    BankRegisterRequest,
    CreateInvoiceRequest,
    DashboardResponse,
    FreezeCardRequest,
    FreezeCardResponse,
    HealthResponse,
    InvoiceCreatedResponse,
    InvoiceDetailsResponse,
    LoginRequest,
    LogoutResponse,
    OutboxDrainResponse,
    PayInvoiceRequest,
    PayInvoiceResponse,
    RecentEventsResponse,
    RefundInvoiceRequest,
    RefundInvoiceResponse,
    TopupAccountRequest,
    TopupAccountResponse,
    WebhookRetryResponse,
)

__all__ = [
    "SESSION_COOKIE_NAME",
    "AdminRefundRequest",
    "BankLoginRequest",
    "BankRegisterRequest",
    "CreateInvoiceRequest",
    "FreezeCardRequest",
    "LoginRequest",
    "PayInvoiceRequest",
    "RefundInvoiceRequest",
    "TopupAccountRequest",
    "app",
    "create_app",
    "lifespan",
]

STATIC_DIR = Path(__file__).parent / "static"
SESSION_COOKIE_NAME = "corpus_bank_session"
_SAFE_REQUEST_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{1,64}\Z")
http_logger = logging.getLogger("corpus.bank.http")

configure_logging(bank_config.bank_settings.log_format)


def _resolve_request_id(raw_value: str | None) -> str:
    """Перевірити безпечний вхідний X-Request-ID або згенерувати 16-hex UUID."""
    # 1. Приймаємо лише ASCII буквено-цифровий ID з дефісом/підкресленням (<= 64)
    if raw_value is not None and _SAFE_REQUEST_ID_RE.match(raw_value):
        return raw_value

    # 2. Інакше генеруємо новий трасувальний ідентифікатор запиту
    return uuid.uuid4().hex[:16]


def _extract_session_token(request: Request) -> str | None:
    """Дістати сесійний токен із заголовка Authorization Bearer або HttpOnly cookie."""
    # 1. Перевіряємо Bearer-заголовок як пріоритетний для API-клієнтів
    auth_header = request.headers.get("authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token:
            return token

    # 2. Інакше читаємо HttpOnly cookie браузерної сесії
    cookie_token = (request.cookies.get(SESSION_COOKIE_NAME) or "").strip()
    return cookie_token or None


def _require_bank_user(request: Request) -> dict[str, Any]:
    """Перевірити сесію користувача банку або повернути HTTP 401."""
    raw_token = _extract_session_token(request)
    if not raw_token:
        raise bank_service.BankError("Потрібна автентифікація CORPUS BANK", 401)
    return bank_service.authenticate_bank_session(raw_token)


def _set_session_cookie(response: Response, access_token: str, is_secure: bool) -> None:
    """Виставити HttpOnly сесійний cookie для CORPUS BANK."""
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=access_token,
        httponly=True,
        samesite="lax",
        secure=is_secure,
        max_age=bank_service.SESSION_TTL_HOURS * 3600,
        path="/",
    )


def _resolve_merchant_or_user(
    request: Request,
    x_merchant_key: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Авторизувати запит через X-Merchant-Key або сесію користувача банку."""
    # 1. Якщо передано X-Merchant-Key — автентифікуємо магазин-мерчант
    if x_merchant_key.strip():
        return bank_service.authenticate_merchant_key(x_merchant_key), None

    # 2. Інакше вимагаємо валідну сесію користувача CORPUS BANK
    return None, _require_bank_user(request)


def _extract_origin(raw_url: str) -> str:
    """Витягнути чистий CORS-оригін (scheme://netloc) без шляху та слеша."""
    cleaned = raw_url.strip().rstrip("/")
    if not cleaned:
        return ""
    parsed = urlsplit(cleaned)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return cleaned


def _allowed_cors_origins(settings: bank_config.BankSettings) -> list[str]:
    """Сформувати точний білий список CORS-оригінів без wildcard."""
    # 1. Включаємо локальні dev-оригіни та публічні STORE_PUBLIC_URL / BANK_PUBLIC_URL
    origins = [
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://127.0.0.1:8101",
        "http://localhost:8101",
        _extract_origin(settings.store_public_url),
        _extract_origin(settings.public_bank_url),
    ]
    return list(dict.fromkeys(o for o in origins if o))


def _require_internal_outbox_auth(
    request: Request,
    x_merchant_key: str,
    settings: bank_config.BankSettings,
) -> None:
    """Перевірити Bearer CRON_SECRET або X-Merchant-Key через hmac.compare_digest."""
    # 1. Дістаємо Bearer-токен із заголовка Authorization (Vercel Cron)
    auth_header = request.headers.get("authorization", "").strip()
    bearer_token = ""
    if auth_header.lower().startswith("bearer "):
        bearer_token = auth_header[7:].strip()

    # 2. Звіряємо CRON_SECRET у constant-time (лише коли секрет задано)
    raw_cron_env = os.getenv("CRON_SECRET")
    expected_cron = (
        raw_cron_env.strip()
        if raw_cron_env is not None
        else settings.cron_secret.strip()
    )
    if (
        expected_cron
        and bearer_token
        and verify_secret_equal(bearer_token, expected_cron)
    ):
        return

    # 3. Альтернативно звіряємо X-Merchant-Key із BANK_MERCHANT_KEY у constant-time
    provided_merchant_key = x_merchant_key.strip()
    expected_merchant_key = settings.merchant_api_key.strip()
    if (
        provided_merchant_key
        and expected_merchant_key
        and verify_secret_equal(provided_merchant_key, expected_merchant_key)
    ):
        return

    # 4. Fail-closed: 401 без облікових даних або 403 при хибному секреті
    if not bearer_token and not provided_merchant_key:
        raise bank_service.BankError("Потрібна авторизація internal outbox drain", 401)
    raise bank_service.BankError("Невірні облікові дані internal outbox drain", 403)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Ініціалізувати фільтр логів, bank_db у threadpool та закрити пул на виході."""
    # 1. Гарантуємо приглушення шуму /api/v1/health 200 у uvicorn.access
    install_health_check_filter()

    # 2. Виконуємо стартовий DDL/сідінг у threadpool, якщо не задано SKIP_STARTUP_DDL
    if not bank_config.bank_settings.skip_startup_ddl:
        await run_in_threadpool(init_bank_db)
    try:
        yield
    finally:
        # 3. Звільняємо пул з'єднань bank_db при коректному завершенні процесу
        await run_in_threadpool(close_bank_pool)


def create_app(settings: bank_config.BankSettings | None = None) -> FastAPI:
    """Створити екземпляр FastAPI CORPUS BANK з урахуванням профілю середовища."""
    active_settings = settings or bank_config.bank_settings
    is_production = active_settings.app_env == "production"

    # 1. Конфігуруємо FastAPI (у production ховаємо OpenAPI/Swagger документи)
    application = FastAPI(
        title="CORPUS BANK · Independent Virtual PSP & Ledger Service",
        version="0.2.0",
        lifespan=lifespan,
        docs_url=None if is_production else "/docs",
        redoc_url=None if is_production else "/redoc",
        openapi_url=None if is_production else "/openapi.json",
    )

    # 2. Налаштовуємо суворий CORS без wildcard для довірених origin-ів
    application.add_middleware(
        CORSMiddleware,
        allow_origins=_allowed_cors_origins(active_settings),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH"],
        allow_headers=[
            "Content-Type",
            "Authorization",
            "X-Merchant-Key",
            "Idempotency-Key",
            "X-Request-ID",
        ],
        expose_headers=["X-Request-ID"],
    )

    @application.middleware("http")
    async def bank_headers_and_logging(request: Request, call_next: Any) -> Any:
        """Прокинути X-Request-ID, порахувати SQL і додати заголовки безпеки."""
        # 1. Визначаємо безпечний X-Request-ID і відкриваємо ContextVar-контекст запиту
        request_id = _resolve_request_id(request.headers.get("x-request-id"))
        request.state.request_id = request_id
        path = request.url.path
        ctx_token = begin_request_context(
            request_id,
            suppress_sql_info=(path == "/api/v1/health"),
        )

        started = time.perf_counter()
        try:
            response = await call_next(request)
        finally:
            sql_count, sql_total_ms = end_request_context(ctx_token)
        elapsed_ms = (time.perf_counter() - started) * 1000.0

        # 2. Логуємо API-запити з X-Request-ID, часом і SQL-метриками (без /health 200)
        is_ok_health = path == "/api/v1/health" and response.status_code == 200
        if (
            bank_config.bank_settings.log_http
            and path.startswith("/api/")
            and not is_ok_health
        ):
            http_logger.info(
                "[BANK HTTP] [req=%s] %s %s -> %s (%.1fms | sql=%d | %.1fms)",
                request_id,
                request.method,
                path,
                response.status_code,
                elapsed_ms,
                sql_count,
                sql_total_ms,
                extra={
                    "request_id": request_id,
                    "method": request.method,
                    "path": path,
                    "status_code": response.status_code,
                    "elapsed_ms": round(elapsed_ms, 2),
                    "sql_count": sql_count,
                    "sql_ms": round(sql_total_ms, 2),
                },
            )

        # 3. Додаємо X-Request-ID і заголовки безпеки (вкл. Google Fonts і HSTS)
        response.headers["X-Request-ID"] = request_id
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Referrer-Policy", "strict-origin-when-cross-origin"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "img-src 'self' data:; "
            "font-src 'self' https://fonts.gstatic.com; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "object-src 'none'",
        )
        if active_settings.app_env == "production" or (
            bank_config.bank_settings.app_env == "production"
        ):
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
        return response

    @application.exception_handler(bank_service.BankError)
    async def handle_bank_error(
        _request: Request, exc: bank_service.BankError
    ) -> JSONResponse:
        """Перетворити доменний BankError у чисту JSON-відповідь HTTP."""
        return JSONResponse(
            status_code=exc.status_code, content={"detail": exc.message}
        )

    application.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    # 3. Системні маршрути та автентифікація користувачів CORPUS BANK
    @application.get("/api/v1/health", response_model=HealthResponse, tags=["system"])
    def bank_health_route(response: Response) -> dict[str, str]:
        """Перевірити стан CORPUS BANK та підключення до bank_db."""
        try:
            if check_bank_db():
                return {
                    "status": "ok",
                    "service": "corpus_bank",
                    "db": "connected",
                }
        except (psycopg.Error, OSError, TimeoutError):
            pass
        response.status_code = 503
        return {
            "status": "error",
            "service": "corpus_bank",
            "db": "disconnected",
        }

    @application.post(
        "/api/v1/auth/login", response_model=AuthLoginResponse, tags=["auth"]
    )
    def login_route(body: BankLoginRequest, response: Response) -> dict[str, Any]:
        """Автентифікувати користувача банку і виставити HttpOnly сесійний cookie."""
        result = bank_service.login_bank_user(body.email, body.password)
        is_secure = (
            active_settings.app_env == "production"
            or bank_config.bank_settings.app_env == "production"
        )
        _set_session_cookie(response, result["access_token"], is_secure)
        return result

    @application.post(
        "/api/v1/auth/register",
        status_code=201,
        response_model=AuthLoginResponse,
        tags=["auth"],
    )
    def register_route(body: BankRegisterRequest, response: Response) -> dict[str, Any]:
        """Зареєструвати нового клієнта банку й виставити HttpOnly сесійний cookie."""
        result = bank_service.register_bank_client(
            full_name=body.full_name,
            email=body.email,
            password=body.password,
        )
        is_secure = (
            active_settings.app_env == "production"
            or bank_config.bank_settings.app_env == "production"
        )
        _set_session_cookie(response, result["access_token"], is_secure)
        return result

    @application.get("/api/v1/auth/me", response_model=AuthMeResponse, tags=["auth"])
    def auth_me_route(request: Request) -> dict[str, Any]:
        """Повернути профіль поточного автентифікованого користувача банку."""
        user = _require_bank_user(request)
        return {
            "user": {
                "id": user["id"],
                "email": user["email"],
                "full_name": user["full_name"],
                "role": user["role"],
            }
        }

    @application.get(
        "/api/v1/auth/session",
        response_model=AuthSessionResponse,
        tags=["auth"],
    )
    def auth_session_route(request: Request, response: Response) -> dict[str, Any]:
        """Повернути стан сесії без HTTP 401 і несекретні параметри UI середовища."""
        # 1. Визначаємо режим середовища та опційний override SHOW_DEMO_HINTS
        is_prod = (
            active_settings.app_env == "production"
            or bank_config.bank_settings.app_env == "production"
        )
        raw_demo_override = os.getenv("SHOW_DEMO_HINTS")
        if active_settings.show_demo_hints is not None:
            dev_hints_enabled = active_settings.show_demo_hints
        elif raw_demo_override is not None and raw_demo_override.strip() != "":
            dev_hints_enabled = bank_config._parse_bool(
                raw_demo_override, default=False
            )
        else:
            dev_hints_enabled = not is_prod
        session_payload: dict[str, Any] = {
            "authenticated": False,
            "user": None,
            "dev_hints_enabled": dev_hints_enabled,
            "store_url": active_settings.store_public_url,
        }

        # 2. Валідуємо наявний токен/cookie без генерації помилки 401 для браузера
        raw_token = _extract_session_token(request)
        if not raw_token:
            return session_payload

        try:
            user = bank_service.authenticate_bank_session(raw_token)
        except bank_service.BankError:
            if SESSION_COOKIE_NAME in request.cookies:
                response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
            return session_payload

        session_payload["authenticated"] = True
        session_payload["user"] = {
            "id": user["id"],
            "email": user["email"],
            "full_name": user["full_name"],
            "role": user["role"],
        }
        return session_payload

    @application.post(
        "/api/v1/auth/logout", response_model=LogoutResponse, tags=["auth"]
    )
    def logout_route(request: Request, response: Response) -> dict[str, bool]:
        """Відкликати поточну сесію користувача й видалити HttpOnly cookie."""
        raw_token = _extract_session_token(request)
        payload = bank_service.logout_bank_session(raw_token)
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return payload

    # 4. Захищені банківські, checkout та мерчант-маршрути (закритий периметр)
    @application.get(
        "/api/v1/dashboard", response_model=DashboardResponse, tags=["bank"]
    )
    def dashboard_route(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        x_merchant_key: str = Header(default="", alias="X-Merchant-Key"),
    ) -> dict[str, Any]:
        """Повернути дашборд банку в межах ролі користувача або звірки мерчанта."""
        merchant, current_user = _resolve_merchant_or_user(request, x_merchant_key)
        return bank_service.get_bank_dashboard(
            current_user=current_user,
            merchant=merchant,
            limit=limit,
        )

    @application.post(
        "/api/v1/invoices",
        status_code=201,
        response_model=InvoiceCreatedResponse,
        tags=["merchant"],
    )
    def create_invoice_route(
        body: CreateInvoiceRequest,
        x_merchant_key: str = Header(default="", alias="X-Merchant-Key"),
    ) -> dict[str, Any]:
        """Створити платіжний інвойс від авторизованого магазину-мерчанта."""
        return bank_service.create_invoice(
            merchant_api_key=x_merchant_key,
            external_order_id=body.external_order_id,
            idempotency_key=body.idempotency_key,
            amount=body.amount,
            currency=body.currency,
            description=body.description,
            customer_email=body.customer_email,
            return_url=body.return_url,
        )

    @application.get(
        "/api/v1/invoices/{invoice_id}",
        response_model=InvoiceDetailsResponse,
        tags=["checkout"],
    )
    def get_invoice_route(invoice_id: str, request: Request) -> dict[str, Any]:
        """Отримати деталі інвойсу та власні картки користувача для оплати."""
        current_user = _require_bank_user(request)
        return bank_service.get_invoice_details(invoice_id, current_user=current_user)

    @application.post(
        "/api/v1/invoices/{invoice_id}/pay",
        response_model=PayInvoiceResponse,
        tags=["checkout"],
    )
    def pay_invoice_route(
        invoice_id: str,
        body: PayInvoiceRequest,
        request: Request,
    ) -> dict[str, Any]:
        """Списати кошти з власної картки, створити квитанцію та записати Outbox."""
        current_user = _require_bank_user(request)
        return bank_service.pay_invoice(
            invoice_id,
            body.card_id,
            current_user=current_user,
        )

    @application.post(
        "/api/v1/invoices/{invoice_id}/refund",
        response_model=RefundInvoiceResponse,
        tags=["merchant"],
    )
    def refund_invoice_route(
        invoice_id: str,
        body: RefundInvoiceRequest,
        x_merchant_key: str = Header(default="", alias="X-Merchant-Key"),
        idempotency_key_header: str | None = Header(
            default=None, alias="Idempotency-Key"
        ),
    ) -> dict[str, Any]:
        """Повернути кошти (частково або повністю) за запитом магазину-мерчанта."""
        effective_idem = body.idempotency_key or idempotency_key_header
        return bank_service.refund_invoice(
            merchant_api_key=x_merchant_key,
            invoice_id=invoice_id,
            reason=body.reason,
            amount=body.amount,
            idempotency_key=effective_idem,
        )

    @application.post(
        "/api/v1/admin/invoices/{invoice_id}/refund",
        response_model=RefundInvoiceResponse,
        tags=["admin"],
    )
    def admin_refund_invoice_route(
        invoice_id: str,
        body: AdminRefundRequest,
        request: Request,
        idempotency_key_header: str | None = Header(
            default=None, alias="Idempotency-Key"
        ),
    ) -> dict[str, Any]:
        """Повернути кошти (частково або повністю) через адмін-панель банку."""
        current_user = _require_bank_user(request)
        effective_idem = body.idempotency_key or idempotency_key_header
        return bank_service.admin_refund_invoice(
            invoice_id=invoice_id,
            reason=body.reason,
            amount=body.amount,
            idempotency_key=effective_idem,
            current_user=current_user,
        )

    @application.post(
        "/api/v1/admin/webhooks/{delivery_id}/retry",
        response_model=WebhookRetryResponse,
        tags=["admin"],
    )
    def admin_retry_webhook_route(
        delivery_id: int,
        request: Request,
    ) -> dict[str, Any]:
        """Повторно доставити HMAC-вебхук за delivery_id (лише admin)."""
        current_user = _require_bank_user(request)
        return bank_service.retry_webhook_delivery(
            delivery_id=delivery_id,
            current_user=current_user,
        )

    @application.post(
        "/api/v1/accounts/{account_id}/topup",
        response_model=TopupAccountResponse,
        tags=["bank"],
    )
    def topup_account_route(
        account_id: int,
        body: TopupAccountRequest,
        request: Request,
    ) -> dict[str, Any]:
        """Поповнити баланс віртуальної картки через казначейство (admin/operator)."""
        current_user = _require_bank_user(request)
        return bank_service.topup_account(
            account_id,
            body.amount,
            current_user=current_user,
        )

    @application.patch(
        "/api/v1/cards/{card_id}/freeze",
        response_model=FreezeCardResponse,
        tags=["bank"],
    )
    def freeze_card_route(
        card_id: int,
        body: FreezeCardRequest,
        request: Request,
    ) -> dict[str, Any]:
        """Заморозити або розморозити картку (власник або admin/operator)."""
        current_user = _require_bank_user(request)
        return bank_service.toggle_card_freeze(
            card_id,
            body.is_frozen,
            current_user=current_user,
        )

    @application.get(
        "/api/v1/events/recent",
        response_model=RecentEventsResponse,
        tags=["notifications"],
    )
    def recent_events_route(
        request: Request,
        since_id: int = Query(default=0, ge=0),
        latest_only: bool = Query(default=False),
        x_merchant_key: str = Header(default="", alias="X-Merchant-Key"),
    ) -> dict[str, Any]:
        """Віддати свіжі фінансові події лише для admin/operator або мерчанта."""
        merchant, current_user = _resolve_merchant_or_user(request, x_merchant_key)
        return bank_service.get_recent_events(
            since_id=since_id,
            latest_only=latest_only,
            current_user=current_user,
            merchant=merchant,
        )

    def _execute_outbox_drain(
        request: Request,
        limit: int,
        x_merchant_key: str,
    ) -> dict[str, Any]:
        """Авторизувати запит і виконати 1 обмежений батч bank_outbox_events."""
        # 1. Перевіряємо секрет Vercel Cron або ключ мерчанта (fail-closed)
        _require_internal_outbox_auth(request, x_merchant_key, active_settings)

        # 2. Виконуємо 1 обмежений батч 2-TX lease доставки Outbox
        stats = bank_outbox_worker.relay_once(limit=limit)
        return {
            "ok": True,
            "claimed": int(stats["claimed"]),
            "processed": int(stats["claimed"]),
            "delivered": int(stats["published"]),
            "published": int(stats["published"]),
            "failed": int(stats["failed"]),
            "dead_lettered": int(stats["dead_lettered"]),
            "last_error": stats["last_error"],
        }

    @application.get(
        "/api/v1/internal/outbox/drain",
        response_model=OutboxDrainResponse,
        tags=["internal"],
    )
    def outbox_drain_get_route(
        request: Request,
        limit: int = Query(default=25, ge=1, le=50),
        x_merchant_key: str = Header(default="", alias="X-Merchant-Key"),
    ) -> dict[str, Any]:
        """Виконати 1 обмежений батч доставки bank_outbox_events (Vercel Cron GET)."""
        return _execute_outbox_drain(request, limit, x_merchant_key)

    @application.post(
        "/api/v1/internal/outbox/drain",
        response_model=OutboxDrainResponse,
        tags=["internal"],
    )
    def outbox_drain_post_route(
        request: Request,
        limit: int = Query(default=25, ge=1, le=50),
        x_merchant_key: str = Header(default="", alias="X-Merchant-Key"),
    ) -> dict[str, Any]:
        """Виконати 1 обмежений батч доставки bank_outbox_events (API POST)."""
        return _execute_outbox_drain(request, limit, x_merchant_key)

    # 5. HTML-оболонки кабінету банку та hosted checkout
    @application.get("/")
    def bank_dashboard_page() -> FileResponse:
        """Віддати головну панель CORPUS BANK (баланси, картки, чеки, ledger)."""
        return FileResponse(STATIC_DIR / "index.html")

    @application.get("/pay/{invoice_id}")
    def bank_hosted_checkout_page(invoice_id: str) -> FileResponse:
        """Віддати hosted-сторінку оплати інвойсу CORPUS BANK."""
        _ = invoice_id
        return FileResponse(STATIC_DIR / "pay.html")

    return application


app = create_app()
