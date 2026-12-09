"""Точка входу незалежного фінтех-сервісу CORPUS BANK (FastAPI, порт 8101)."""

import logging
import time
from contextlib import asynccontextmanager
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, Header, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

import service as bank_service
from config import bank_settings
from db import check_bank_db, init_bank_db

STATIC_DIR = Path(__file__).parent / "static"
http_logger = logging.getLogger("corpus.bank.http")

if bank_settings.log_sql:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(message)s",
        datefmt="%H:%M:%S",
    )


class CreateInvoiceRequest(BaseModel):
    """Запит магазину-мерчанта на створення платіжного інвойсу в CORPUS BANK."""

    external_order_id: str = Field(min_length=1, max_length=80)
    idempotency_key: str = Field(min_length=4, max_length=120)
    amount: Decimal = Field(gt=0, allow_inf_nan=False)
    description: str = Field(default="", max_length=300)
    customer_email: str = Field(default="", max_length=254)
    return_url: str = Field(default="http://127.0.0.1:8000", max_length=500)

    @field_validator("return_url")
    @classmethod
    def validate_return_url(cls, value: str) -> str:
        """Перевірити, що return_url починається з http:// або https:// і має хост."""
        # 1. Очищуємо пробіли та перевіряємо безпечну схему й наявність хоста
        clean = value.strip()
        parsed = urlsplit(clean)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("return_url має починатися з http:// або https://")
        return clean


class PayInvoiceRequest(BaseModel):
    """Запит платника на списання коштів з обраної віртуальної картки."""

    card_id: int = Field(gt=0)


class RefundInvoiceRequest(BaseModel):
    """Запит магазину-мерчанта на повернення коштів покупцю."""

    reason: str = Field(default="Скасування замовлення", max_length=300)


class TopupAccountRequest(BaseModel):
    """Запит на поповнення віртуального рахунку через казначейство."""

    amount: Decimal = Field(ge=100, le=250000, allow_inf_nan=False)


class FreezeCardRequest(BaseModel):
    """Запит на заморожування або розморожування платіжної картки."""

    is_frozen: bool


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Підготувати 6 таблиць bank_db і стартові картки при старті сервісу."""
    init_bank_db()
    yield


app = FastAPI(
    title="CORPUS BANK · Independent Virtual PSP & Ledger Service",
    version="0.2.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ],
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Content-Type", "X-Merchant-Key"],
)


@app.middleware("http")
async def bank_headers_and_logging(request: Request, call_next):
    """Додати заголовки безпеки й залогувати HTTP-запити CORPUS BANK."""
    started = time.perf_counter()
    response = await call_next(request)
    elapsed_ms = (time.perf_counter() - started) * 1000.0

    path = request.url.path
    if bank_settings.log_sql and path.startswith("/api/") and path != "/api/v1/health":
        http_logger.info(
            "[BANK HTTP] %s %s -> %s (%.1fms)",
            request.method,
            path,
            response.status_code,
            elapsed_ms,
        )

    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "object-src 'none'",
    )
    return response


@app.exception_handler(bank_service.BankError)
async def handle_bank_error(
    _request: Request, exc: bank_service.BankError
) -> JSONResponse:
    """Перетворити доменний BankError у чисту JSON-відповідь HTTP."""
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/api/v1/health", tags=["system"])
def bank_health_route() -> JSONResponse:
    """Перевірити стан CORPUS BANK та підключення до bank_db."""
    try:
        if check_bank_db():
            return JSONResponse(
                status_code=200,
                content={"status": "ok", "service": "corpus_bank", "db": "connected"},
            )
    except Exception:
        pass
    return JSONResponse(
        status_code=503,
        content={"status": "error", "service": "corpus_bank", "db": "disconnected"},
    )


@app.get("/api/v1/dashboard", tags=["bank"])
def dashboard_route() -> dict:
    """Повернути баланси рахунків, картки, інвойси, ledger і вебхуки банку."""
    return bank_service.get_bank_dashboard()


@app.post("/api/v1/invoices", status_code=201, tags=["merchant"])
def create_invoice_route(
    body: CreateInvoiceRequest,
    x_merchant_key: str = Header(default="", alias="X-Merchant-Key"),
) -> dict:
    """Створити платіжний інвойс від авторизованого магазину-мерчанта."""
    return bank_service.create_invoice(
        merchant_api_key=x_merchant_key,
        external_order_id=body.external_order_id,
        idempotency_key=body.idempotency_key,
        amount=body.amount,
        description=body.description,
        customer_email=body.customer_email,
        return_url=body.return_url,
    )


@app.get("/api/v1/invoices/{invoice_id}", tags=["checkout"])
def get_invoice_route(invoice_id: str) -> dict:
    """Отримати деталі інвойсу та перелік карток для сторінки оплати."""
    return bank_service.get_invoice_details(invoice_id)


@app.post("/api/v1/invoices/{invoice_id}/pay", tags=["checkout"])
def pay_invoice_route(invoice_id: str, body: PayInvoiceRequest) -> dict:
    """Списати кошти з картки, створити квитанцію та надіслати HMAC-вебхук магазину."""
    return bank_service.pay_invoice(invoice_id, body.card_id)


@app.post("/api/v1/invoices/{invoice_id}/refund", tags=["merchant"])
def refund_invoice_route(
    invoice_id: str,
    body: RefundInvoiceRequest,
    x_merchant_key: str = Header(default="", alias="X-Merchant-Key"),
) -> dict:
    """Повернути кошти на картку покупця за запитом магазину-мерчанта."""
    return bank_service.refund_invoice(
        merchant_api_key=x_merchant_key,
        invoice_id=invoice_id,
        reason=body.reason,
    )


@app.post("/api/v1/accounts/{account_id}/topup", tags=["bank"])
def topup_account_route(account_id: int, body: TopupAccountRequest) -> dict:
    """Поповнити баланс віртуальної картки через казначейство."""
    return bank_service.topup_account(account_id, body.amount)


@app.patch("/api/v1/cards/{card_id}/freeze", tags=["bank"])
def freeze_card_route(card_id: int, body: FreezeCardRequest) -> dict:
    """Заморозити або розморозити картку клієнта."""
    return bank_service.toggle_card_freeze(card_id, body.is_frozen)


@app.get("/api/v1/events/recent", tags=["notifications"])
def recent_events_route(
    since_id: int = Query(default=0, ge=0),
    latest_only: bool = Query(default=False),
) -> dict:
    """Віддати останні фінансові події та курсор latest_id для macOS-демона."""
    return bank_service.get_recent_events(
        since_id=since_id,
        latest_only=latest_only,
    )


@app.get("/")
def bank_dashboard_page() -> FileResponse:
    """Віддати головну панель CORPUS BANK (баланси, картки, чеки, ledger)."""
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/pay/{invoice_id}")
def bank_hosted_checkout_page(invoice_id: str) -> FileResponse:
    """Віддати hosted-сторінку оплати інвойсу CORPUS BANK."""
    _ = invoice_id
    return FileResponse(STATIC_DIR / "pay.html")
