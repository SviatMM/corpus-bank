"""Pydantic v2 DTO запитів і типізованих відповідей REST API CORPUS BANK."""

from decimal import Decimal
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

import config as bank_config


class BankLoginRequest(BaseModel):
    """Запит на автентифікацію користувача або адміністратора CORPUS BANK."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=200)


class BankRegisterRequest(BaseModel):
    """Запит на самостійну реєстрацію клієнтського акаунта CORPUS BANK."""

    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(min_length=1, max_length=160)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=8, max_length=200)

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, value: str) -> str:
        """Нормалізувати ім'я та відхилити рядок із самих пробілів."""
        clean = value.strip()
        if not clean:
            raise ValueError("Повне ім'я не може бути порожнім")
        return clean

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        """Нормалізувати email до нижнього регістру й перевірити базовий формат."""
        clean = value.strip().lower()
        if len(clean) < 5 or "@" not in clean or " " in clean:
            raise ValueError("Некоректний формат email")
        local, _, domain = clean.partition("@")
        if not local or not domain or "." not in domain:
            raise ValueError("Некоректний формат email")
        return clean


LoginRequest = BankLoginRequest


class CreateInvoiceRequest(BaseModel):
    """Запит магазину-мерчанта на створення платіжного інвойсу в CORPUS BANK."""

    model_config = ConfigDict(extra="forbid")

    external_order_id: str = Field(min_length=1, max_length=80)
    idempotency_key: str = Field(min_length=4, max_length=120)
    amount: Decimal = Field(gt=0, allow_inf_nan=False)
    currency: Literal["UAH", "USD", "EUR"] = Field(default="UAH")
    description: str = Field(default="", max_length=300)
    customer_email: str = Field(default="", max_length=254)
    return_url: str = Field(
        default_factory=lambda: bank_config.bank_settings.store_public_url,
        max_length=500,
    )

    @field_validator("return_url")
    @classmethod
    def validate_return_url(cls, value: str) -> str:
        """Перевірити схему http/https і білий список хостів проти Open Redirect."""
        # 1. Валідуємо схему, відсутність userinfo та наявність хоста
        clean = value.strip()
        parsed = urlsplit(clean)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("return_url має починатися з http:// або https://")
        if parsed.username or parsed.password:
            raise ValueError("return_url не може містити облікові дані у URL")

        # 2. Перевіряємо хост за білим списком дозволених доменів банку/магазину
        hostname = (parsed.hostname or "").lower()
        allowed_hosts = bank_config.bank_settings.allowed_return_hosts
        if not hostname or hostname not in allowed_hosts:
            raise ValueError("Хост return_url не входить до списку дозволених")
        return clean


class PayInvoiceRequest(BaseModel):
    """Запит платника на списання коштів з обраної віртуальної картки."""

    model_config = ConfigDict(extra="forbid")

    card_id: int = Field(gt=0)


class RefundInvoiceRequest(BaseModel):
    """Запит магазину-мерчанта на часткове або повне повернення коштів покупцю."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="Скасування замовлення", max_length=300)
    amount: Decimal | None = Field(default=None, gt=0, allow_inf_nan=False)
    idempotency_key: str | None = Field(default=None, min_length=4, max_length=120)


class AdminRefundRequest(BaseModel):
    """Запит адміністратора CORPUS BANK на часткове або повне повернення коштів."""

    model_config = ConfigDict(extra="forbid")

    amount: Decimal | None = Field(default=None, gt=0, allow_inf_nan=False)
    reason: str = Field(
        default="Повернення адміністратором CORPUS BANK",
        min_length=1,
        max_length=300,
    )
    idempotency_key: str | None = Field(default=None, min_length=4, max_length=120)

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        """Нормалізувати причину повернення й відхилити порожній рядок із пробілів."""
        clean = value.strip()
        if not clean:
            raise ValueError("Причина повернення не може бути порожньою")
        return clean


class TopupAccountRequest(BaseModel):
    """Запит на поповнення віртуального рахунку через казначейство."""

    model_config = ConfigDict(extra="forbid")

    amount: Decimal = Field(ge=100, le=250000, allow_inf_nan=False)


class FreezeCardRequest(BaseModel):
    """Запит на заморожування або розморожування платіжної картки."""

    model_config = ConfigDict(extra="forbid")

    is_frozen: bool


class HealthResponse(BaseModel):
    """Статус працездатності CORPUS BANK та підключення до bank_db."""

    status: Literal["ok", "error"]
    service: str
    db: Literal["connected", "disconnected"]


class BankUserOut(BaseModel):
    """Публічний профіль автентифікованого користувача CORPUS BANK."""

    id: int
    email: str
    full_name: str
    role: str


class AuthLoginResponse(BaseModel):
    """Відповідь успішної автентифікації користувача CORPUS BANK."""

    access_token: str
    token_type: str
    expires_at: str
    user: BankUserOut


class AuthMeResponse(BaseModel):
    """Відповідь профілю поточного автентифікованого користувача банку."""

    user: BankUserOut


class AuthSessionResponse(BaseModel):
    """Стан браузерної сесії користувача та несекретні прапорці інтерфейсу."""

    authenticated: bool
    user: BankUserOut | None = None
    dev_hints_enabled: bool
    store_url: str


class LogoutResponse(BaseModel):
    """Підтвердження відкликання поточної сесії CORPUS BANK."""

    ok: bool


class InvoiceCreatedResponse(BaseModel):
    """Відповідь створення або ідемпотентного повернення платіжного інвойсу."""

    invoice_id: str
    external_order_id: str
    amount: float
    currency: str
    status: str
    payment_url: str
    bank_receipt_code: str | None = None


class InvoiceDetailOut(BaseModel):
    """Деталі інвойсу на hosted-сторінці оплати CORPUS BANK."""

    invoice_id: str
    merchant_name: str
    merchant_code: str
    external_order_id: str
    amount: float
    refunded_amount: float
    currency: str
    description: str
    customer_email: str
    status: str
    return_url: str
    bank_receipt_code: str | None = None
    decline_reason: str | None = None
    created_at: str
    paid_at: str | None = None
    refunded_at: str | None = None


class CheckoutCardOut(BaseModel):
    """Віртуальна картка користувача, доступна для оплати інвойсу."""

    card_id: int
    account_id: int
    account_number: str
    owner_email: str
    owner_name: str
    card_label: str
    brand: str
    last4: str
    exp_month: int
    exp_year: int
    is_frozen: bool
    balance: float
    currency: str
    is_owner_match: bool


class InvoiceDetailsResponse(BaseModel):
    """Відповідь деталей інвойсу, дозволених карток та профілю платника."""

    invoice: InvoiceDetailOut
    cards: list[CheckoutCardOut]
    current_user: BankUserOut


class WebhookDispatchMetaOut(BaseModel):
    """Результат швидкої післятранзакційної спроби доставки Outbox-вебхука."""

    event_id: str
    event_type: str
    http_status: int | None = None
    attempts: int
    delivered: bool


class PayInvoiceResponse(BaseModel):
    """Відповідь успішної оплати інвойсу з квитанцією та метаданими Outbox."""

    status: str
    invoice_id: str
    external_order_id: str
    amount: float
    currency: str
    card_last4: str
    payer_name: str
    balance_after: float
    bank_receipt_code: str
    tx_group_id: str
    return_url: str
    merchant_name: str
    paid_at: str
    outbox_event_id: str
    webhook: WebhookDispatchMetaOut | None = None


class RefundInvoiceResponse(BaseModel):
    """Відповідь часткового, повного або ідемпотентного повернення коштів."""

    status: Literal["refunded", "partially_refunded"]
    invoice_status: str
    refund_id: str | None = None
    invoice_id: str
    external_order_id: str
    amount: float
    refunded_total: float
    remaining_amount: float
    is_partial: bool
    customer_balance_after: float | None = None
    tx_group_id: str | None = None
    outbox_event_id: str | None = None
    webhook: WebhookDispatchMetaOut | None = None
    already_refunded: bool | None = None


class TopupAccountResponse(BaseModel):
    """Відповідь поповнення клієнтського рахунку з казначейства."""

    account_id: int
    owner_name: str
    amount: float
    balance_after: float
    tx_group_id: str


class FreezeCardResponse(BaseModel):
    """Відповідь оновлення статусу заморожування платіжної картки."""

    id: int
    card_label: str
    last4: str
    is_frozen: bool


class StaffEventOut(BaseModel):
    """Фінансова подія клієнтського рахунку для персоналу CORPUS BANK."""

    id: int
    entry_type: str
    amount: float
    balance_after: float
    description: str
    owner_name: str
    owner_email: str
    created_at: str


class MerchantEventOut(BaseModel):
    """Фінансова подія розрахункового рахунку мерчанта без клієнтських PII."""

    id: int
    entry_type: str
    amount: float
    balance_after: float
    invoice_id: str | None = None
    created_at: str


class RecentEventsResponse(BaseModel):
    """Потік свіжих фінансових подій ledger_entries із курсором latest_id."""

    events: list[StaffEventOut | MerchantEventOut]
    latest_id: int


class DashboardAccountOut(BaseModel):
    """Рахунок та опційна прив'язана картка у дашборді CORPUS BANK."""

    id: int
    account_number: str
    owner_email: str
    owner_name: str
    account_type: str
    currency: str
    balance: float
    card_id: int | None = None
    card_label: str | None = None
    brand: str | None = None
    last4: str | None = None
    exp_month: int | None = None
    exp_year: int | None = None
    is_frozen: bool | None = None


class DashboardInvoiceOut(BaseModel):
    """Інвойс у таблиці операцій дашборду CORPUS BANK."""

    invoice_id: str
    merchant_name: str
    external_order_id: str
    amount: float
    refunded_amount: float
    currency: str
    description: str
    status: str
    payer_name: str | None = None
    customer_email: str | None = None
    card_last4: str | None = None
    bank_receipt_code: str | None = None
    decline_reason: str | None = None
    payment_url: str
    created_at: str
    paid_at: str | None = None
    refunded_at: str | None = None


class LedgerEntryOut(BaseModel):
    """Запис подвійної бухгалтерії у дашборді CORPUS BANK."""

    id: int
    tx_group_id: str
    owner_name: str
    account_type: str
    entry_type: str
    amount: float
    signed_amount: float
    balance_after: float
    description: str
    created_at: str


class WebhookDeliveryOut(BaseModel):
    """Аудиторський запис доставки HMAC-вебхука у дашборді CORPUS BANK."""

    id: int
    invoice_id: str
    event_type: str
    target_url: str
    http_status: int | None = None
    attempts: int
    signature_preview: str
    response_body: str = ""
    created_at: str


class WebhookRetryResponse(BaseModel):
    """Результат повторної доставки HMAC-вебхука адміністратором банку."""

    original_delivery_id: int
    delivery_id: int
    outbox_event_id: str
    invoice_id: str
    event_type: str
    target_url: str
    http_status: int | None = None
    attempts: int
    delivered: bool
    signature_preview: str
    response_body: str = ""


class OutboxDrainResponse(BaseModel):
    """Результат разового батч-дренажу bank_outbox_events через cron або API."""

    ok: bool = True
    claimed: int
    processed: int
    delivered: int
    published: int
    failed: int
    dead_lettered: int
    last_error: str | None = None


class DashboardResponse(BaseModel):
    """Зведена відповідь дашборду CORPUS BANK у межах прав доступу."""

    scope: Literal["merchant", "admin", "customer"]
    current_user: BankUserOut | None = None
    accounts: list[DashboardAccountOut]
    invoices: list[DashboardInvoiceOut]
    ledger: list[LedgerEntryOut]
    ledger_checksum: float
    webhooks: list[WebhookDeliveryOut]
    store_url: str
