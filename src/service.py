"""Фінтех-логіка CORPUS BANK: AuthN/AuthZ, подвійна бухгалтерія, рефанди й Outbox."""

import json
import logging
import secrets
import time
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any
from urllib.parse import urlsplit

import psycopg

from config import bank_settings
from crypto import (
    generate_receipt_code,
    generate_session_token,
    hash_password,
    hash_session_token,
    sign_webhook_payload,
    verify_password,
    verify_password_dummy,
    verify_secret_equal,
)
from db import get_bank_connection, money_float
from logging_setup import get_request_id

logger = logging.getLogger("corpus.bank.service")

SESSION_TTL_HOURS = 12
MAX_FAILED_LOGIN_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
ALLOWED_CURRENCIES = ("UAH", "USD", "EUR")


class BankError(Exception):
    """Доменний виняток фінтех-сервісу CORPUS BANK із кодом статусу HTTP."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        """Зберегти повідомлення помилки та відповідний HTTP-статус."""
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _post_double_entry(
    cur: Any,
    *,
    from_account_id: int,
    to_account_id: int,
    amount: Decimal,
    description_debit: str,
    description_credit: str,
    invoice_id: str | None = None,
    allow_negative_source: bool = False,
) -> tuple[Decimal, Decimal, str]:
    """Провести проводку подвійної бухгалтерії з перевіркою валют і FOR UPDATE."""
    if from_account_id == to_account_id:
        raise BankError("Рахунок списання і зарахування не можуть збігатися", 400)
    if amount <= Decimal("0.00"):
        raise BankError("Сума операції має бути додатною", 400)

    # 1. Блокуємо обидва рахунки в строгому порядку id (захист від deadlock)
    locked_ids = sorted([from_account_id, to_account_id])
    cur.execute(
        """
        SELECT id, balance, account_type, currency, is_active
        FROM accounts
        WHERE id = ANY(%s)
        ORDER BY id
        FOR UPDATE
        """,
        (locked_ids,),
    )
    rows = {row["id"]: row for row in cur.fetchall()}
    src = rows.get(from_account_id)
    dst = rows.get(to_account_id)
    if src is None or dst is None:
        raise BankError("Банківський рахунок не знайдено", 404)
    if not src["is_active"] or not dst["is_active"]:
        raise BankError("Один із банківських рахунків деактивовано", 403)

    # 2. Перевіряємо збіг валют рахунків (та інвойсу, якщо проводка прив'язана до нього)
    if src["currency"] != dst["currency"]:
        raise BankError(
            f"Міжвалютні перекази заборонено: {src['currency']} != {dst['currency']}",
            400,
        )
    if invoice_id is not None:
        cur.execute("SELECT currency FROM invoices WHERE id = %s", (invoice_id,))
        inv_cur_row = cur.fetchone()
        if inv_cur_row is not None and inv_cur_row["currency"] != src["currency"]:
            raise BankError(
                f"Валюта інвойсу ({inv_cur_row['currency']}) не збігається "
                f"з валютою рахунку ({src['currency']})",
                400,
            )

    src_balance = Decimal(str(src["balance"]))
    dst_balance = Decimal(str(dst["balance"]))

    # 3. Перевіряємо достатність коштів на рахунку платника
    if (
        not allow_negative_source
        and src["account_type"] != "treasury"
        and src_balance < amount
    ):
        raise BankError(
            f"Недостатньо коштів на картці: доступно {src_balance:.2f} ₴, "
            f"потрібно {amount:.2f} ₴",
            402,
        )

    new_src_balance = (src_balance - amount).quantize(Decimal("0.01"))
    new_dst_balance = (dst_balance + amount).quantize(Decimal("0.01"))

    # 4. Оновлюємо обидва баланси та фіксуємо збалансовану пару в ledger_entries
    cur.execute(
        "UPDATE accounts SET balance = %s WHERE id = %s",
        (new_src_balance, from_account_id),
    )
    cur.execute(
        "UPDATE accounts SET balance = %s WHERE id = %s",
        (new_dst_balance, to_account_id),
    )

    tx_group_id = str(uuid.uuid4())
    cur.execute(
        """
        INSERT INTO ledger_entries (
            tx_group_id, account_id, invoice_id, entry_type,
            amount, signed_amount, balance_after, description
        )
        VALUES
            (%s, %s, %s, 'debit', %s, %s, %s, %s),
            (%s, %s, %s, 'credit', %s, %s, %s, %s)
        """,
        (
            tx_group_id,
            from_account_id,
            invoice_id,
            amount,
            -amount,
            new_src_balance,
            description_debit,
            tx_group_id,
            to_account_id,
            invoice_id,
            amount,
            amount,
            new_dst_balance,
            description_credit,
        ),
    )
    return new_src_balance, new_dst_balance, tx_group_id


def _insert_outbox_event(
    cur: Any,
    *,
    aggregate_type: str,
    aggregate_id: str,
    event_type: str,
    target_url: str,
    payload: dict[str, Any],
) -> str:
    """Записати подію у bank_outbox_events у межах поточної ACID-транзакції."""
    # 1. Генеруємо UUID події й зберігаємо JSONB-конверт зі статусом pending
    event_id = str(uuid.uuid4())
    cur.execute(
        """
        INSERT INTO bank_outbox_events (
            id, aggregate_type, aggregate_id, event_type,
            target_url, payload_json, status
        )
        VALUES (%s, %s, %s, %s, %s, %s::jsonb, 'pending')
        """,
        (
            event_id,
            aggregate_type,
            aggregate_id,
            event_type,
            target_url,
            json.dumps(payload, ensure_ascii=False),
        ),
    )
    return event_id


def send_signed_webhook_http(
    *,
    event_id: str,
    event_type: str,
    target_url: str,
    webhook_secret: str,
    payload: dict[str, Any],
    timeout: float = 3.0,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Виконати одну швидку HTTP-доставку підписаного Timestamp-HMAC вебхука."""
    # 1. Валідуємо схему http/https, серіалізуємо JSON і підписуємо Timestamp-HMAC
    if urlsplit(target_url).scheme not in ("http", "https"):
        return {
            "event_id": event_id,
            "event_type": event_type,
            "http_status": 0,
            "response_body": "Unsupported webhook URL scheme",
            "signature": "sha256=invalid-scheme",
            "timestamp": str(int(time.time())),
            "delivered": False,
            "error": "Unsupported webhook URL scheme",
        }
    raw_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )
    timestamp = str(int(time.time()))
    signature = sign_webhook_payload(raw_body, timestamp, webhook_secret)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    req_headers: dict[str, str] = {
        "Content-Type": "application/json",
        "X-Corpus-Bank-Signature": signature,
        "X-Corpus-Bank-Event": event_type,
        "X-Corpus-Bank-Timestamp": timestamp,
        "X-Corpus-Bank-Event-Id": event_id,
    }
    effective_request_id = request_id or get_request_id()
    if effective_request_id:
        req_headers["X-Request-ID"] = effective_request_id

    req = urllib.request.Request(
        target_url,
        data=raw_body,
        method="POST",
        headers=req_headers,
    )

    # 2. Робимо єдину швидку спробу доставки без блокуючих sleep у HTTP-воркері
    http_status: int | None = None
    response_body = ""
    error_msg: str | None = None
    try:
        with opener.open(req, timeout=timeout) as resp:
            http_status = int(resp.status)
            response_body = resp.read().decode("utf-8", errors="replace")[:500]
            if not (200 <= http_status < 300):
                error_msg = f"HTTP {http_status}: {response_body[:200]}"
    except urllib.error.HTTPError as exc:
        http_status = int(exc.code)
        response_body = exc.read().decode("utf-8", errors="replace")[:500]
        error_msg = f"HTTP {http_status}: {response_body[:200]}"
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        http_status = 0
        response_body = str(exc)[:500]
        error_msg = response_body[:300] or type(exc).__name__

    delivered = bool(http_status is not None and 200 <= http_status < 300)
    return {
        "event_id": event_id,
        "event_type": event_type,
        "http_status": http_status,
        "response_body": response_body,
        "signature": signature,
        "timestamp": timestamp,
        "delivered": delivered,
        "error": error_msg,
    }


def _dispatch_outbox_event_fast(
    *,
    event_id: str,
    invoice_id: str,
    event_type: str,
    target_url: str,
    webhook_secret: str,
    payload: dict[str, Any],
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Спробувати доставити подію Outbox після COMMIT і зафіксувати статус у bank_db."""
    # 1. Виконуємо одиночний HTTP-виклик поза межами транзакції БД (timeout=3s)
    outcome = send_signed_webhook_http(
        event_id=event_id,
        event_type=event_type,
        target_url=target_url,
        webhook_secret=webhook_secret,
        payload=payload,
        timeout=timeout,
    )

    # 2. Фіксуємо аудит у webhook_deliveries і переводимо outbox у published/backoff
    with get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO webhook_deliveries (
                invoice_id, event_type, target_url, signature,
                http_status, attempts, response_body
            )
            VALUES (%s, %s, %s, %s, %s, 1, %s)
            RETURNING id
            """,
            (
                invoice_id,
                event_type,
                target_url,
                outcome["signature"],
                outcome["http_status"],
                outcome["response_body"],
            ),
        )
        delivery_id = int(cur.fetchone()["id"])
        if outcome["delivered"]:
            cur.execute(
                """
                UPDATE bank_outbox_events
                SET status = 'published',
                    attempts = 1,
                    published_at = now(),
                    next_retry_at = NULL,
                    last_error = NULL
                WHERE id = %s::uuid
                """,
                (event_id,),
            )
        else:
            cur.execute(
                """
                UPDATE bank_outbox_events
                SET attempts = 1,
                    last_error = %s,
                    next_retry_at = now() + interval '5 seconds'
                WHERE id = %s::uuid
                  AND status = 'pending'
                """,
                ((outcome["error"] or "Delivery failed")[:900], event_id),
            )

    logger.info(
        "[BANK OUTBOX] %s (%s) -> %s (HTTP %s, delivered=%s)",
        event_type,
        event_id,
        target_url,
        outcome["http_status"],
        outcome["delivered"],
    )
    return {
        "delivery_id": delivery_id,
        "event_id": event_id,
        "event_type": event_type,
        "http_status": outcome["http_status"],
        "attempts": 1,
        "delivered": outcome["delivered"],
        "signature_preview": f"{outcome['signature'][:20]}...",
        "response_body": outcome["response_body"],
    }


def _authenticate_merchant(cur: Any, api_key: str) -> dict[str, Any]:
    """Перевірити API-ключ мерчанта в константному часі без timing-витоку."""
    # 1. Завантажуємо активних мерчантів без прямого SQL-порівняння ключа
    provided_key = (api_key or "").strip()
    if not provided_key:
        raise BankError("Недійсний X-Merchant-Key", 401)

    cur.execute(
        """
        SELECT id, code, name, api_key, webhook_secret, webhook_url,
               settlement_account_id
        FROM merchants
        WHERE is_active = TRUE
        ORDER BY id
        """
    )

    # 2. Порівнюємо ключі через hmac.compare_digest без передчасного виходу
    matched: dict[str, Any] | None = None
    for row in cur.fetchall():
        if verify_secret_equal(provided_key, row["api_key"]):
            matched = row

    if matched is None:
        raise BankError("Недійсний X-Merchant-Key", 401)
    return matched


def authenticate_merchant_key(api_key: str) -> dict[str, Any]:
    """Публічна перевірка заголовка X-Merchant-Key із поверненням профілю мерчанта."""
    with get_bank_connection() as conn, conn.cursor() as cur:
        return _authenticate_merchant(cur, api_key)


def login_bank_user(email: str, password: str) -> dict[str, Any]:
    """Автентифікувати користувача банку із захистом від перебору й timing-оракула."""
    # 1. Зчитуємо користувача без тримання блокування на час PBKDF2
    clean_email = email.strip().lower()
    with get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, email, password_hash, full_name, role, is_active,
                   failed_login_attempts, locked_until
            FROM bank_users
            WHERE LOWER(email) = LOWER(%s)
            """,
            (clean_email,),
        )
        user = cur.fetchone()

    now = datetime.now(UTC)
    if user is None:
        verify_password_dummy(password)
        raise BankError("Невірний email або пароль", 401)
    if not user["is_active"]:
        verify_password_dummy(password)
        raise BankError("Обліковий запис деактивовано", 403)
    if user["locked_until"] is not None and user["locked_until"] > now:
        raise BankError(
            "Акаунт тимчасово заблоковано через 5 невдалих спроб входу. "
            "Спробуйте через 15 хвилин.",
            429,
        )

    # 2. Виконуємо PBKDF2-HMAC-SHA256 поза транзакцією БД
    is_valid = verify_password(password, user["password_hash"])

    # 3. Атомарно оновлюємо лічильник невдалих спроб або створюємо 12-годинну сесію
    auth_error: BankError | None = None
    login_result: dict[str, Any] | None = None
    with get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, email, full_name, role, is_active,
                   failed_login_attempts, locked_until
            FROM bank_users
            WHERE id = %s
            FOR UPDATE
            """,
            (user["id"],),
        )
        fresh = cur.fetchone()
        now = datetime.now(UTC)
        if fresh is None or not fresh["is_active"]:
            auth_error = BankError("Обліковий запис деактивовано", 403)
        elif fresh["locked_until"] is not None and fresh["locked_until"] > now:
            auth_error = BankError(
                "Акаунт тимчасово заблоковано через 5 невдалих спроб входу. "
                "Спробуйте через 15 хвилин.",
                429,
            )
        elif not is_valid:
            prior_attempts = (
                0
                if fresh["locked_until"] is not None and fresh["locked_until"] <= now
                else int(fresh["failed_login_attempts"])
            )
            new_attempts = prior_attempts + 1
            locked_until = (
                now + timedelta(minutes=LOCKOUT_MINUTES)
                if new_attempts >= MAX_FAILED_LOGIN_ATTEMPTS
                else None
            )
            cur.execute(
                """
                UPDATE bank_users
                SET failed_login_attempts = %s,
                    locked_until = %s
                WHERE id = %s
                """,
                (new_attempts, locked_until, fresh["id"]),
            )
            auth_error = BankError("Невірний email або пароль", 401)
        else:
            cur.execute(
                """
                UPDATE bank_users
                SET failed_login_attempts = 0,
                    locked_until = NULL
                WHERE id = %s
                """,
                (fresh["id"],),
            )
            raw_token, token_hash = generate_session_token()
            expires_at = now + timedelta(hours=SESSION_TTL_HOURS)
            cur.execute(
                """
                INSERT INTO bank_sessions (bank_user_id, token_hash, expires_at)
                VALUES (%s, %s, %s)
                """,
                (fresh["id"], token_hash, expires_at),
            )
            login_result = {
                "access_token": raw_token,
                "token_type": "bearer",
                "expires_at": expires_at.isoformat(),
                "user": {
                    "id": int(fresh["id"]),
                    "email": fresh["email"],
                    "full_name": fresh["full_name"],
                    "role": fresh["role"],
                },
            }

    if auth_error is not None:
        raise auth_error
    if login_result is None:
        raise BankError("Помилка створення сесії банку", 500)
    return login_result


def register_bank_client(
    *, full_name: str, email: str, password: str
) -> dict[str, Any]:
    """Зареєструвати клієнта банку з рахунком UAH, віртуальною карткою та сесією."""
    # 1. Нормалізуємо вхідні дані та хешуємо пароль поза транзакцією БД
    clean_name = full_name.strip()
    clean_email = email.strip().lower()
    password_hash = hash_password(password)

    now = datetime.now(UTC)
    account_number = f"UA21322313000002620{secrets.randbelow(10**10):010d}"
    card_label = f"CORPUS VIRTUAL · {clean_name}"[:100]
    last4 = f"{secrets.randbelow(10000):04d}"
    exp_month = now.month
    exp_year = min(now.year + 4, 2040)

    # 2. В одній транзакції створюємо клієнта, рахунок UAH, віртуальну картку й сесію
    try:
        with get_bank_connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT id FROM bank_users WHERE LOWER(email) = LOWER(%s)",
                (clean_email,),
            )
            if cur.fetchone() is not None:
                raise BankError("Користувач із таким email уже зареєстрований", 409)

            cur.execute(
                """
                INSERT INTO bank_users (
                    email, password_hash, full_name, role, is_active
                )
                VALUES (%s, %s, %s, 'customer', TRUE)
                RETURNING id, email, full_name, role
                """,
                (clean_email, password_hash, clean_name),
            )
            user_row = cur.fetchone()

            cur.execute(
                """
                INSERT INTO accounts (
                    user_id, account_number, owner_email, owner_name,
                    account_type, currency, balance, is_active
                )
                VALUES (%s, %s, %s, %s, 'customer', 'UAH', %s, TRUE)
                RETURNING id
                """,
                (
                    user_row["id"],
                    account_number,
                    clean_email,
                    clean_name[:120],
                    Decimal("0.00"),
                ),
            )
            account_row = cur.fetchone()

            cur.execute(
                """
                INSERT INTO cards (
                    account_id, card_label, brand, last4, exp_month, exp_year, is_frozen
                )
                VALUES (%s, %s, 'VISA', %s, %s, %s, FALSE)
                """,
                (account_row["id"], card_label, last4, exp_month, exp_year),
            )

            raw_token, token_hash = generate_session_token()
            expires_at = now + timedelta(hours=SESSION_TTL_HOURS)
            cur.execute(
                """
                INSERT INTO bank_sessions (bank_user_id, token_hash, expires_at)
                VALUES (%s, %s, %s)
                """,
                (user_row["id"], token_hash, expires_at),
            )
    except psycopg.errors.UniqueViolation as exc:
        raise BankError("Користувач із таким email уже зареєстрований", 409) from exc

    # 3. Повертаємо дані сесії у форматі AuthLoginResponse
    return {
        "access_token": raw_token,
        "token_type": "bearer",
        "expires_at": expires_at.isoformat(),
        "user": {
            "id": int(user_row["id"]),
            "email": user_row["email"],
            "full_name": user_row["full_name"],
            "role": user_row["role"],
        },
    }


def authenticate_bank_session(raw_token: str) -> dict[str, Any]:
    """Перевірити Bearer/cookie токен сесії в bank_sessions і повернути користувача."""
    # 1. Валідуємо наявність токена й обчислюємо його SHA-256 хеш
    clean_token = (raw_token or "").strip()
    if not clean_token:
        raise BankError("Потрібна автентифікація CORPUS BANK", 401)
    token_hash = hash_session_token(clean_token)

    # 2. Звіряємо сесію, активність користувача та термін дії
    with get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT s.id AS session_id, s.expires_at, s.revoked_at,
                   u.id, u.email, u.full_name, u.role, u.is_active
            FROM bank_sessions s
            JOIN bank_users u ON u.id = s.bank_user_id
            WHERE s.token_hash = %s
            """,
            (token_hash,),
        )
        row = cur.fetchone()

    if (
        row is None
        or row["revoked_at"] is not None
        or not row["is_active"]
        or row["expires_at"] <= datetime.now(UTC)
    ):
        raise BankError("Сесія CORPUS BANK недійсна або завершена", 401)

    return {
        "id": int(row["id"]),
        "session_id": int(row["session_id"]),
        "email": row["email"],
        "full_name": row["full_name"],
        "role": row["role"],
    }


def logout_bank_session(raw_token: str | None) -> dict[str, bool]:
    """Відкликати активну сесію користувача у bank_sessions."""
    # 1. Позначаємо сесію відкликаною, якщо токен передано
    clean_token = (raw_token or "").strip()
    if clean_token:
        token_hash = hash_session_token(clean_token)
        with get_bank_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE bank_sessions
                SET revoked_at = now()
                WHERE token_hash = %s
                  AND revoked_at IS NULL
                """,
                (token_hash,),
            )
    return {"ok": True}


def _format_existing_invoice(
    existing: dict[str, Any],
    expected_order_id: str,
    expected_amount: Decimal,
) -> dict[str, Any]:
    """Перевірити сумісність ідемпотентного інвойсу та сформувати відповідь."""
    # 1. Перевіряємо збіг замовлення та суми, щоб захиститись від колізії ключа
    existing_amount = Decimal(str(existing["amount"])).quantize(Decimal("0.01"))
    if (
        str(existing["external_order_id"]) != str(expected_order_id)
        or existing_amount != expected_amount
    ):
        raise BankError(
            "Idempotency-Key вже використано для іншого замовлення або суми",
            409,
        )

    # 2. Повертаємо існуючий інвойс у стандартному форматі CORPUS BANK
    inv_id = str(existing["id"])
    return {
        "invoice_id": inv_id,
        "external_order_id": existing["external_order_id"],
        "amount": money_float(existing["amount"]),
        "currency": existing["currency"],
        "status": existing["status"],
        "payment_url": f"{bank_settings.public_bank_url}/pay/{inv_id}",
        "bank_receipt_code": existing["bank_receipt_code"],
    }


def create_invoice(
    *,
    merchant_api_key: str,
    external_order_id: str,
    idempotency_key: str,
    amount: Decimal,
    description: str,
    customer_email: str,
    return_url: str,
    currency: str = "UAH",
) -> dict[str, Any]:
    """Створити або ідемпотентно повернути платіжний інвойс для магазину-мерчанта."""
    normalized_amount = Decimal(str(amount)).quantize(Decimal("0.01"))
    if normalized_amount <= Decimal("0.00"):
        raise BankError("Сума інвойсу має бути більшою за 0", 400)
    clean_currency = currency.strip().upper()
    if clean_currency not in ALLOWED_CURRENCIES:
        raise BankError("Непідтримувана валюта інвойсу", 400)

    merchant_id: int | None = None
    try:
        with get_bank_connection() as conn, conn.cursor() as cur:
            # 1. Автентифікуємо магазин-мерчант за X-Merchant-Key
            merchant = _authenticate_merchant(cur, merchant_api_key)
            merchant_id = int(merchant["id"])

            # 2. Перевіряємо ідемпотентність: якщо інвойс існує — звіряємо й повертаємо
            cur.execute(
                """
                SELECT id, external_order_id, amount, currency, status,
                       description, customer_email, return_url, bank_receipt_code,
                       created_at, paid_at
                FROM invoices
                WHERE idempotency_key = %s AND merchant_id = %s
                """,
                (idempotency_key, merchant_id),
            )
            existing = cur.fetchone()
            if existing is not None:
                return _format_existing_invoice(
                    existing,
                    str(external_order_id),
                    normalized_amount,
                )

            # 3. Створюємо новий інвойс зі статусом pending
            inv_id = str(uuid.uuid4())
            cur.execute(
                """
                INSERT INTO invoices (
                    id, merchant_id, external_order_id, idempotency_key,
                    amount, currency, description, customer_email, return_url
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    inv_id,
                    merchant_id,
                    str(external_order_id),
                    idempotency_key,
                    normalized_amount,
                    clean_currency,
                    description,
                    customer_email.strip().lower(),
                    return_url or bank_settings.store_public_url,
                ),
            )
    except psycopg.errors.UniqueViolation as exc:
        # 4. Обробляємо конкурентний INSERT із тим самим idempotency_key без 500
        with get_bank_connection() as conn, conn.cursor() as cur:
            if merchant_id is None:
                merchant = _authenticate_merchant(cur, merchant_api_key)
                merchant_id = int(merchant["id"])
            cur.execute(
                """
                SELECT id, external_order_id, amount, currency, status,
                       description, customer_email, return_url, bank_receipt_code,
                       created_at, paid_at
                FROM invoices
                WHERE idempotency_key = %s AND merchant_id = %s
                """,
                (idempotency_key, merchant_id),
            )
            existing = cur.fetchone()
            if existing is not None:
                return _format_existing_invoice(
                    existing,
                    str(external_order_id),
                    normalized_amount,
                )
        raise BankError(
            "Конфлікт унікальності Idempotency-Key при створенні інвойсу",
            409,
        ) from exc

    return {
        "invoice_id": inv_id,
        "external_order_id": str(external_order_id),
        "amount": money_float(normalized_amount),
        "currency": clean_currency,
        "status": "pending",
        "payment_url": f"{bank_settings.public_bank_url}/pay/{inv_id}",
        "bank_receipt_code": None,
    }


def get_invoice_details(
    invoice_id: str,
    *,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Повернути деталі інвойсу й картки поточного користувача (або всі для admin)."""
    try:
        parsed_uuid = str(uuid.UUID(invoice_id))
    except ValueError as exc:
        raise BankError("Некоректний ідентифікатор інвойсу", 404) from exc

    with get_bank_connection() as conn, conn.cursor() as cur:
        # 1. Завантажуємо інвойс, суму рефандів і назву магазину-мерчанта
        cur.execute(
            """
            SELECT
                i.id, i.external_order_id, i.amount, i.currency, i.description,
                i.customer_email, i.status, i.payer_account_id, i.payer_card_id,
                i.return_url, i.bank_receipt_code, i.decline_reason,
                i.created_at, i.paid_at, i.refunded_at,
                m.name AS merchant_name, m.code AS merchant_code,
                COALESCE(
                    (
                        SELECT SUM(r.amount)
                        FROM refunds r
                        WHERE r.invoice_id = i.id AND r.status = 'succeeded'
                    ),
                    0
                ) AS refunded_amount
            FROM invoices i
            JOIN merchants m ON m.id = i.merchant_id
            WHERE i.id = %s
            """,
            (parsed_uuid,),
        )
        inv = cur.fetchone()
        if inv is None:
            raise BankError("Платіжний інвойс не знайдено", 404)

        # 2. Завантажуємо виключно картки поточного користувача (або всі для admin)
        if current_user["role"] == "admin":
            cur.execute(
                """
                SELECT
                    c.id AS card_id, c.card_label, c.brand, c.last4,
                    c.exp_month, c.exp_year, c.is_frozen,
                    a.id AS account_id, a.account_number, a.owner_email,
                    a.owner_name, a.balance, a.currency
                FROM cards c
                JOIN accounts a ON a.id = c.account_id
                WHERE a.account_type = 'customer' AND a.is_active = TRUE
                ORDER BY
                    CASE WHEN LOWER(a.owner_email) = LOWER(%s) THEN 0 ELSE 1 END,
                    a.id, c.id
                """,
                (inv["customer_email"],),
            )
        else:
            cur.execute(
                """
                SELECT
                    c.id AS card_id, c.card_label, c.brand, c.last4,
                    c.exp_month, c.exp_year, c.is_frozen,
                    a.id AS account_id, a.account_number, a.owner_email,
                    a.owner_name, a.balance, a.currency
                FROM cards c
                JOIN accounts a ON a.id = c.account_id
                WHERE a.account_type = 'customer'
                  AND a.is_active = TRUE
                  AND a.user_id = %s
                ORDER BY a.id, c.id
                """,
                (current_user["id"],),
            )

        cards = [
            {
                "card_id": row["card_id"],
                "account_id": row["account_id"],
                "account_number": row["account_number"],
                "owner_email": row["owner_email"],
                "owner_name": row["owner_name"],
                "card_label": row["card_label"],
                "brand": row["brand"],
                "last4": row["last4"],
                "exp_month": row["exp_month"],
                "exp_year": row["exp_year"],
                "is_frozen": row["is_frozen"],
                "balance": money_float(row["balance"]),
                "currency": row["currency"],
                "is_owner_match": (
                    row["owner_email"].lower() == (inv["customer_email"] or "").lower()
                ),
            }
            for row in cur.fetchall()
        ]

    # 3. Повертаємо дані інвойсу, суму повернень та дозволений перелік карток
    return {
        "invoice": {
            "invoice_id": str(inv["id"]),
            "merchant_name": inv["merchant_name"],
            "merchant_code": inv["merchant_code"],
            "external_order_id": inv["external_order_id"],
            "amount": money_float(inv["amount"]),
            "refunded_amount": money_float(inv["refunded_amount"]),
            "currency": inv["currency"],
            "description": inv["description"],
            "customer_email": inv["customer_email"],
            "status": inv["status"],
            "return_url": inv["return_url"],
            "bank_receipt_code": inv["bank_receipt_code"],
            "decline_reason": inv["decline_reason"],
            "created_at": inv["created_at"].isoformat(),
            "paid_at": inv["paid_at"].isoformat() if inv["paid_at"] else None,
            "refunded_at": (
                inv["refunded_at"].isoformat() if inv["refunded_at"] else None
            ),
        },
        "cards": cards,
        "current_user": {
            "id": current_user["id"],
            "email": current_user["email"],
            "full_name": current_user["full_name"],
            "role": current_user["role"],
        },
    }


def pay_invoice(
    invoice_id: str,
    card_id: int,
    *,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Списати кошти в ACID-транзакції з IDOR-перевіркою та Transactional Outbox."""
    try:
        parsed_uuid = str(uuid.UUID(invoice_id))
    except ValueError as exc:
        raise BankError("Некоректний ідентифікатор інвойсу", 404) from exc

    outbox_job: dict[str, Any] | None = None
    result_payload: dict[str, Any] | None = None
    decline_msg = ""

    with get_bank_connection() as conn, conn.cursor() as cur:
        # 1. Блокуємо інвойс і читаємо реквізити мерчанта
        cur.execute(
            """
            SELECT
                i.id, i.merchant_id, i.external_order_id, i.amount, i.currency,
                i.description, i.status, i.return_url, i.bank_receipt_code,
                m.name AS merchant_name, m.webhook_url, m.webhook_secret,
                m.settlement_account_id
            FROM invoices i
            JOIN merchants m ON m.id = i.merchant_id
            WHERE i.id = %s
            FOR UPDATE OF i
            """,
            (parsed_uuid,),
        )
        inv = cur.fetchone()
        if inv is None:
            raise BankError("Інвойс не знайдено", 404)
        if inv["status"] == "paid":
            raise BankError("Цей рахунок уже оплачено", 409)
        if inv["status"] == "refunded":
            raise BankError("За цим рахунком уже проведено повернення коштів", 409)
        if inv["status"] == "expired":
            raise BankError("Термін дії цього платіжного рахунку закінчився", 409)

        # 2. Блокуємо рядок картки FOR UPDATE (захист від TOCTOU з toggle_card_freeze)
        cur.execute(
            """
            SELECT
                id AS card_id, account_id, card_label, last4,
                exp_month, exp_year, is_frozen
            FROM cards
            WHERE id = %s
            FOR UPDATE
            """,
            (card_id,),
        )
        card = cur.fetchone()
        if card is None:
            raise BankError("Платіжну картку не знайдено", 404)

        cur.execute(
            "SELECT id, user_id, owner_name, owner_email FROM accounts WHERE id = %s",
            (card["account_id"],),
        )
        payer_acc = cur.fetchone()
        if payer_acc is None:
            raise BankError("Банківський рахунок платника не знайдено", 404)

        # 3. Захист від BOLA/IDOR: платити можна лише власною карткою або як admin
        if (
            current_user["role"] != "admin"
            and payer_acc["user_id"] != current_user["id"]
        ):
            raise BankError("Заборонено оплачувати чужою платіжною карткою", 403)
        owner_name = payer_acc["owner_name"]

        now = datetime.now(UTC)
        if card["is_frozen"]:
            reason = "Картку заморожено власником"
            cur.execute(
                """
                UPDATE invoices
                SET status = 'declined',
                    payer_account_id = %s,
                    payer_card_id = %s,
                    decline_reason = %s
                WHERE id = %s
                """,
                (card["account_id"], card["card_id"], reason, parsed_uuid),
            )
            declined_payload = {
                "event_type": "invoice.declined",
                "invoice_id": parsed_uuid,
                "external_order_id": inv["external_order_id"],
                "amount": money_float(inv["amount"]),
                "currency": inv["currency"],
                "reason": reason,
            }
            event_id = _insert_outbox_event(
                cur,
                aggregate_type="invoice",
                aggregate_id=parsed_uuid,
                event_type="invoice.declined",
                target_url=inv["webhook_url"],
                payload=declined_payload,
            )
            outbox_job = {
                "event_id": event_id,
                "invoice_id": parsed_uuid,
                "event_type": "invoice.declined",
                "target_url": inv["webhook_url"],
                "webhook_secret": inv["webhook_secret"],
                "payload": declined_payload,
            }
            decline_msg = f"Картку •••• {card['last4']} заморожено в CORPUS BANK"
        elif (card["exp_year"], card["exp_month"]) < (now.year, now.month):
            expired_reason = "Термін дії картки закінчився."
            cur.execute(
                """
                UPDATE invoices
                SET status = 'declined',
                    payer_account_id = %s,
                    payer_card_id = %s,
                    decline_reason = %s
                WHERE id = %s
                """,
                (card["account_id"], card["card_id"], expired_reason, parsed_uuid),
            )
            declined_payload = {
                "event_type": "invoice.declined",
                "invoice_id": parsed_uuid,
                "external_order_id": inv["external_order_id"],
                "amount": money_float(inv["amount"]),
                "currency": inv["currency"],
                "reason": expired_reason,
            }
            event_id = _insert_outbox_event(
                cur,
                aggregate_type="invoice",
                aggregate_id=parsed_uuid,
                event_type="invoice.declined",
                target_url=inv["webhook_url"],
                payload=declined_payload,
            )
            outbox_job = {
                "event_id": event_id,
                "invoice_id": parsed_uuid,
                "event_type": "invoice.declined",
                "target_url": inv["webhook_url"],
                "webhook_secret": inv["webhook_secret"],
                "payload": declined_payload,
            }
            decline_msg = expired_reason
        else:
            amount = Decimal(str(inv["amount"]))
            try:
                # 4. Проводимо реальне списання (DEBIT клієнт / CREDIT мерчант)
                new_payer_bal, _merchant_bal, tx_group_id = _post_double_entry(
                    cur,
                    from_account_id=card["account_id"],
                    to_account_id=inv["settlement_account_id"],
                    amount=amount,
                    description_debit=(
                        f"Оплата {inv['merchant_name']} · замовлення "
                        f"№{inv['external_order_id']} (•••• {card['last4']})"
                    ),
                    description_credit=(
                        f"Зарахування за замовлення №{inv['external_order_id']} "
                        f"від {owner_name}"
                    ),
                    invoice_id=parsed_uuid,
                )
            except BankError as exc:
                if exc.status_code == 402:
                    cur.execute(
                        """
                        UPDATE invoices
                        SET status = 'declined',
                            payer_account_id = %s,
                            payer_card_id = %s,
                            decline_reason = %s
                        WHERE id = %s
                        """,
                        (card["account_id"], card["card_id"], exc.message, parsed_uuid),
                    )
                    declined_payload = {
                        "event_type": "invoice.declined",
                        "invoice_id": parsed_uuid,
                        "external_order_id": inv["external_order_id"],
                        "amount": money_float(amount),
                        "currency": inv["currency"],
                        "reason": exc.message,
                    }
                    event_id = _insert_outbox_event(
                        cur,
                        aggregate_type="invoice",
                        aggregate_id=parsed_uuid,
                        event_type="invoice.declined",
                        target_url=inv["webhook_url"],
                        payload=declined_payload,
                    )
                    outbox_job = {
                        "event_id": event_id,
                        "invoice_id": parsed_uuid,
                        "event_type": "invoice.declined",
                        "target_url": inv["webhook_url"],
                        "webhook_secret": inv["webhook_secret"],
                        "payload": declined_payload,
                    }
                    decline_msg = exc.message
                else:
                    raise
            else:
                # 5. Фіксуємо оплату з retry-циклом на SAVEPOINT при колізії квитанції
                receipt_code = ""
                paid_at = None
                for attempt in range(5):
                    candidate_code = generate_receipt_code("CB")
                    try:
                        with conn.transaction():
                            cur.execute(
                                """
                                UPDATE invoices
                                SET status = 'paid',
                                    payer_account_id = %s,
                                    payer_card_id = %s,
                                    bank_receipt_code = %s,
                                    decline_reason = NULL,
                                    paid_at = now()
                                WHERE id = %s
                                RETURNING paid_at
                                """,
                                (
                                    card["account_id"],
                                    card["card_id"],
                                    candidate_code,
                                    parsed_uuid,
                                ),
                            )
                            paid_at = cur.fetchone()["paid_at"]
                            receipt_code = candidate_code
                        break
                    except psycopg.errors.UniqueViolation as exc:
                        if attempt == 4:
                            raise BankError(
                                "Не вдалося згенерувати унікальний код квитанції",
                                500,
                            ) from exc

                if paid_at is None:
                    raise BankError("Помилка фіксації часу оплати інвойсу", 500)
                paid_payload = {
                    "event_type": "invoice.paid",
                    "invoice_id": parsed_uuid,
                    "external_order_id": inv["external_order_id"],
                    "amount": money_float(amount),
                    "currency": inv["currency"],
                    "bank_receipt_code": receipt_code,
                    "card_last4": card["last4"],
                    "payer_name": owner_name,
                    "payer_balance_after": money_float(new_payer_bal),
                    "tx_group_id": tx_group_id,
                    "paid_at": paid_at.isoformat(),
                }
                event_id = _insert_outbox_event(
                    cur,
                    aggregate_type="invoice",
                    aggregate_id=parsed_uuid,
                    event_type="invoice.paid",
                    target_url=inv["webhook_url"],
                    payload=paid_payload,
                )
                outbox_job = {
                    "event_id": event_id,
                    "invoice_id": parsed_uuid,
                    "event_type": "invoice.paid",
                    "target_url": inv["webhook_url"],
                    "webhook_secret": inv["webhook_secret"],
                    "payload": paid_payload,
                }
                result_payload = {
                    "status": "paid",
                    "invoice_id": parsed_uuid,
                    "external_order_id": inv["external_order_id"],
                    "amount": money_float(amount),
                    "currency": inv["currency"],
                    "card_last4": card["last4"],
                    "payer_name": owner_name,
                    "balance_after": money_float(new_payer_bal),
                    "bank_receipt_code": receipt_code,
                    "tx_group_id": tx_group_id,
                    "return_url": inv["return_url"],
                    "merchant_name": inv["merchant_name"],
                    "paid_at": paid_at.isoformat(),
                    "outbox_event_id": event_id,
                }

    # 6. Після COMMIT робимо одну швидку спробу доставки Outbox (3s, без sleep)
    webhook_meta = (
        _dispatch_outbox_event_fast(**outbox_job) if outbox_job is not None else None
    )
    if result_payload is None:
        raise BankError(decline_msg or "Оплату відхилено банком", 402)

    result_payload["webhook"] = webhook_meta
    return result_payload


def refund_invoice(
    *,
    merchant_api_key: str,
    invoice_id: str,
    reason: str = "",
    amount: Decimal | None = None,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Провести частковий або повний ідемпотентний рефанд із записом у refunds."""
    try:
        parsed_uuid = str(uuid.UUID(invoice_id))
    except ValueError as exc:
        raise BankError("Некоректний ідентифікатор інвойсу", 404) from exc

    requested_amount: Decimal | None = None
    if amount is not None:
        requested_amount = Decimal(str(amount)).quantize(Decimal("0.01"))
        if requested_amount <= Decimal("0.00"):
            raise BankError("Сума повернення має бути додатною", 400)

    clean_idem = (idempotency_key or "").strip() or None
    if clean_idem is not None and not (4 <= len(clean_idem) <= 120):
        raise BankError("Довжина idempotency_key має бути від 4 до 120 символів", 400)
    if clean_idem is None:
        effective_idem = (
            f"full-refund-{parsed_uuid}"
            if requested_amount is None
            else f"partial-{uuid.uuid4()}"
        )
    else:
        effective_idem = clean_idem

    outbox_job: dict[str, Any] | None = None
    response_payload: dict[str, Any] | None = None

    with get_bank_connection() as conn, conn.cursor() as cur:
        # 1. Авторизуємо мерчанта і блокуємо інвойс (серіалізує паралельні рефанди)
        merchant = _authenticate_merchant(cur, merchant_api_key)
        cur.execute(
            """
            SELECT id, external_order_id, amount, currency, status,
                   payer_account_id, bank_receipt_code
            FROM invoices
            WHERE id = %s AND merchant_id = %s
            FOR UPDATE
            """,
            (parsed_uuid, merchant["id"]),
        )
        inv = cur.fetchone()
        if inv is None:
            raise BankError("Інвойс мерчанта не знайдено", 404)

        invoice_amount = Decimal(str(inv["amount"])).quantize(Decimal("0.01"))

        # 2. Перевіряємо ідемпотентність у refunds за (invoice_id, idempotency_key)
        cur.execute(
            """
            SELECT id, amount, reason, status, ledger_tx_group_id, completed_at
            FROM refunds
            WHERE invoice_id = %s AND idempotency_key = %s
            """,
            (parsed_uuid, effective_idem),
        )
        existing_refund = cur.fetchone()
        if existing_refund is not None:
            existing_amt = Decimal(str(existing_refund["amount"])).quantize(
                Decimal("0.01")
            )
            if requested_amount is not None and existing_amt != requested_amount:
                raise BankError(
                    "Idempotency-Key рефанду вже використано для іншої суми",
                    409,
                )
            cur.execute(
                """
                SELECT COALESCE(SUM(amount), 0) AS refunded_total
                FROM refunds
                WHERE invoice_id = %s AND status = 'succeeded'
                """,
                (parsed_uuid,),
            )
            refunded_total = Decimal(str(cur.fetchone()["refunded_total"])).quantize(
                Decimal("0.01")
            )
            remaining = max(Decimal("0.00"), invoice_amount - refunded_total)
            return {
                "status": "refunded"
                if inv["status"] == "refunded"
                else "partially_refunded",
                "invoice_status": inv["status"],
                "refund_id": str(existing_refund["id"]),
                "invoice_id": parsed_uuid,
                "external_order_id": inv["external_order_id"],
                "amount": money_float(existing_amt),
                "refunded_total": money_float(refunded_total),
                "remaining_amount": money_float(remaining),
                "is_partial": inv["status"] != "refunded",
                "tx_group_id": (
                    str(existing_refund["ledger_tx_group_id"])
                    if existing_refund["ledger_tx_group_id"]
                    else None
                ),
                "already_refunded": True,
            }

        # 3. Перевіряємо статус інвойсу та залишок доступної суми для повернення
        if inv["status"] == "refunded":
            if requested_amount is None and clean_idem is None:
                return {
                    "status": "refunded",
                    "invoice_status": "refunded",
                    "invoice_id": parsed_uuid,
                    "external_order_id": inv["external_order_id"],
                    "amount": money_float(invoice_amount),
                    "refunded_total": money_float(invoice_amount),
                    "remaining_amount": 0.0,
                    "is_partial": False,
                    "already_refunded": True,
                }
            raise BankError(
                "За цим інвойсом уже проведено повне повернення коштів",
                400,
            )

        if inv["status"] != "paid" or inv["payer_account_id"] is None:
            raise BankError("Повернення можливе лише для оплаченого інвойсу", 400)

        cur.execute(
            """
            SELECT COALESCE(SUM(amount), 0) AS refunded_total
            FROM refunds
            WHERE invoice_id = %s AND status = 'succeeded'
            """,
            (parsed_uuid,),
        )
        already_refunded = Decimal(str(cur.fetchone()["refunded_total"])).quantize(
            Decimal("0.01")
        )
        remaining = (invoice_amount - already_refunded).quantize(Decimal("0.01"))
        if remaining <= Decimal("0.00"):
            raise BankError("За цим інвойсом не залишилось коштів для повернення", 400)

        refund_amount = remaining if requested_amount is None else requested_amount
        if refund_amount > remaining:
            raise BankError(
                f"Сума повернення ({refund_amount:.2f} {inv['currency']}) "
                f"перевищує доступний залишок ({remaining:.2f} {inv['currency']})",
                400,
            )

        # 4. Зворотна проводка подвійної бухгалтерії без від'ємного балансу мерчанта
        try:
            _m_bal, new_customer_bal, tx_group_id = _post_double_entry(
                cur,
                from_account_id=merchant["settlement_account_id"],
                to_account_id=inv["payer_account_id"],
                amount=refund_amount,
                description_debit=(
                    f"Повернення замовлення №{inv['external_order_id']} "
                    f"({reason or 'скасування клієнтом'})"
                ),
                description_credit=(
                    f"Повернення коштів від {merchant['name']} "
                    f"за замовлення №{inv['external_order_id']}"
                ),
                invoice_id=parsed_uuid,
                allow_negative_source=False,
            )
        except BankError as exc:
            if exc.status_code == 402:
                raise BankError(
                    "На розрахунковому рахунку мерчанта недостатньо коштів "
                    "для рефанду.",
                    409,
                ) from exc
            raise

        # 5. Записуємо рефанд у таблицю refunds і оновлюємо статус інвойсу при повному
        refund_id = str(uuid.uuid4())
        cur.execute(
            """
            INSERT INTO refunds (
                id, invoice_id, idempotency_key, amount, reason,
                status, ledger_tx_group_id, completed_at
            )
            VALUES (%s, %s, %s, %s, %s, 'succeeded', %s, now())
            """,
            (
                refund_id,
                parsed_uuid,
                effective_idem,
                refund_amount,
                (reason or "")[:300],
                tx_group_id,
            ),
        )

        new_refunded_total = (already_refunded + refund_amount).quantize(
            Decimal("0.01")
        )
        new_remaining = (invoice_amount - new_refunded_total).quantize(Decimal("0.01"))
        is_fully_refunded = new_refunded_total >= invoice_amount
        invoice_status = "refunded" if is_fully_refunded else "paid"
        if is_fully_refunded:
            cur.execute(
                """
                UPDATE invoices
                SET status = 'refunded', refunded_at = now()
                WHERE id = %s
                """,
                (parsed_uuid,),
            )

        # 6. Записуємо подію invoice.refunded у bank_outbox_events у тій самій TX
        refund_payload = {
            "event_type": "invoice.refunded",
            "invoice_id": parsed_uuid,
            "refund_id": refund_id,
            "external_order_id": inv["external_order_id"],
            "amount": money_float(refund_amount),
            "refunded_total": money_float(new_refunded_total),
            "invoice_amount": money_float(invoice_amount),
            "invoice_status": invoice_status,
            "is_partial": not is_fully_refunded,
            "currency": inv["currency"],
            "reason": reason or "",
            "tx_group_id": tx_group_id,
        }
        event_id = _insert_outbox_event(
            cur,
            aggregate_type="invoice",
            aggregate_id=parsed_uuid,
            event_type="invoice.refunded",
            target_url=merchant["webhook_url"],
            payload=refund_payload,
        )
        outbox_job = {
            "event_id": event_id,
            "invoice_id": parsed_uuid,
            "event_type": "invoice.refunded",
            "target_url": merchant["webhook_url"],
            "webhook_secret": merchant["webhook_secret"],
            "payload": refund_payload,
        }
        response_payload = {
            "status": "refunded" if is_fully_refunded else "partially_refunded",
            "invoice_status": invoice_status,
            "refund_id": refund_id,
            "invoice_id": parsed_uuid,
            "external_order_id": inv["external_order_id"],
            "amount": money_float(refund_amount),
            "refunded_total": money_float(new_refunded_total),
            "remaining_amount": money_float(new_remaining),
            "is_partial": not is_fully_refunded,
            "customer_balance_after": money_float(new_customer_bal),
            "tx_group_id": tx_group_id,
            "outbox_event_id": event_id,
        }

    # 7. Після COMMIT виконуємо швидку одноразову спробу доставки Outbox
    if outbox_job is None or response_payload is None:
        raise BankError("Помилка формування результату повернення", 500)
    response_payload["webhook"] = _dispatch_outbox_event_fast(**outbox_job)
    return response_payload


def admin_refund_invoice(
    *,
    invoice_id: str,
    reason: str = "Повернення адміністратором CORPUS BANK",
    amount: Decimal | None = None,
    idempotency_key: str | None = None,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Провести частковий або повний ідемпотентний рефанд від імені admin."""
    # 1. Сувора перевірка RBAC: лише автентифікований адміністратор банку
    if current_user["role"] != "admin":
        raise BankError(
            "Повернення коштів через адмін-панель дозволено лише адміністратору банку",
            403,
        )

    # 2. Валідуємо UUID інвойсу й завантажуємо активного мерчанта-власника
    try:
        parsed_uuid = str(uuid.UUID(invoice_id))
    except ValueError as exc:
        raise BankError("Некоректний ідентифікатор інвойсу", 404) from exc

    with get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT m.api_key
            FROM invoices i
            JOIN merchants m ON m.id = i.merchant_id
            WHERE i.id = %s AND m.is_active = TRUE
            """,
            (parsed_uuid,),
        )
        row = cur.fetchone()
    if row is None:
        raise BankError("Платіжний інвойс не знайдено", 404)

    # 3. Делегуємо в ідемпотентний refund_invoice (Double-Entry Ledger + Outbox)
    return refund_invoice(
        merchant_api_key=row["api_key"],
        invoice_id=parsed_uuid,
        reason=reason,
        amount=amount,
        idempotency_key=idempotency_key,
    )


def _build_fallback_webhook_payload(
    cur: Any,
    row: dict[str, Any],
    event_type: str,
) -> dict[str, Any]:
    """Відновити канонічний JSON-конверт вебхука з таблиць інвойсу та рефандів."""
    inv_id = str(row["invoice_id"])
    inv_amount = Decimal(str(row["amount"])).quantize(Decimal("0.01"))

    # 1. Формуємо структуру залежно від типу фінансової події інвойсу
    if event_type == "invoice.paid":
        return {
            "event_type": "invoice.paid",
            "invoice_id": inv_id,
            "external_order_id": row["external_order_id"],
            "amount": money_float(inv_amount),
            "currency": row["currency"],
            "bank_receipt_code": row["bank_receipt_code"],
            "card_last4": row["card_last4"],
            "payer_name": row["payer_name"],
            "paid_at": row["paid_at"].isoformat() if row["paid_at"] else None,
        }
    if event_type == "invoice.declined":
        return {
            "event_type": "invoice.declined",
            "invoice_id": inv_id,
            "external_order_id": row["external_order_id"],
            "amount": money_float(inv_amount),
            "currency": row["currency"],
            "reason": row["decline_reason"] or "",
        }
    if event_type == "invoice.refunded":
        cur.execute(
            """
            SELECT id, amount, reason, ledger_tx_group_id
            FROM refunds
            WHERE invoice_id = %s AND status = 'succeeded'
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (inv_id,),
        )
        latest_ref = cur.fetchone()
        cur.execute(
            """
            SELECT COALESCE(SUM(amount), 0) AS refunded_total
            FROM refunds
            WHERE invoice_id = %s AND status = 'succeeded'
            """,
            (inv_id,),
        )
        refunded_total = Decimal(str(cur.fetchone()["refunded_total"])).quantize(
            Decimal("0.01")
        )
        ref_amt = (
            Decimal(str(latest_ref["amount"])).quantize(Decimal("0.01"))
            if latest_ref is not None
            else refunded_total
        )
        return {
            "event_type": "invoice.refunded",
            "invoice_id": inv_id,
            "refund_id": str(latest_ref["id"]) if latest_ref is not None else None,
            "external_order_id": row["external_order_id"],
            "amount": money_float(ref_amt),
            "refunded_total": money_float(refunded_total),
            "invoice_amount": money_float(inv_amount),
            "invoice_status": row["invoice_status"],
            "is_partial": row["invoice_status"] != "refunded",
            "currency": row["currency"],
            "reason": (latest_ref["reason"] or "") if latest_ref is not None else "",
            "tx_group_id": (
                str(latest_ref["ledger_tx_group_id"])
                if latest_ref is not None and latest_ref["ledger_tx_group_id"]
                else None
            ),
        }
    return {
        "event_type": event_type,
        "invoice_id": inv_id,
        "external_order_id": row["external_order_id"],
        "amount": money_float(inv_amount),
        "currency": row["currency"],
        "status": row["invoice_status"],
    }


def retry_webhook_delivery(
    *,
    delivery_id: int,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Поставити повторну доставку вебхука в Outbox і виконати швидкий HMAC POST."""
    # 1. Сувора перевірка RBAC: ручний ретрай дозволено лише адміністратору банку
    if current_user["role"] != "admin":
        raise BankError(
            "Повторна доставка вебхуків дозволена лише адміністратору банку",
            403,
        )
    if delivery_id <= 0:
        raise BankError("Запис доставки вебхука не знайдено", 404)

    # 2. В одній транзакції читаємо запис доставки, беремо payload і пишемо в Outbox
    with get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                wd.id AS delivery_id, wd.invoice_id, wd.event_type, wd.target_url,
                i.external_order_id, i.amount, i.currency, i.status AS invoice_status,
                i.bank_receipt_code, i.decline_reason, i.paid_at,
                m.webhook_url AS merchant_webhook_url,
                m.webhook_secret,
                a.owner_name AS payer_name,
                c.last4 AS card_last4
            FROM webhook_deliveries wd
            JOIN invoices i ON i.id = wd.invoice_id
            JOIN merchants m ON m.id = i.merchant_id
            LEFT JOIN accounts a ON a.id = i.payer_account_id
            LEFT JOIN cards c ON c.id = i.payer_card_id
            WHERE wd.id = %s
            """,
            (delivery_id,),
        )
        row = cur.fetchone()
        if row is None:
            raise BankError("Запис доставки вебхука не знайдено", 404)

        inv_id = str(row["invoice_id"])
        event_type = str(row["event_type"])
        target_url = str(row["merchant_webhook_url"] or row["target_url"])
        webhook_secret = str(row["webhook_secret"])

        cur.execute(
            """
            SELECT payload_json
            FROM bank_outbox_events
            WHERE aggregate_type = 'invoice'
              AND aggregate_id = %s
              AND event_type = %s
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (inv_id, event_type),
        )
        outbox_prev = cur.fetchone()
        if outbox_prev is not None and isinstance(outbox_prev["payload_json"], dict):
            payload = dict(outbox_prev["payload_json"])
        else:
            payload = _build_fallback_webhook_payload(cur, row, event_type)

        outbox_event_id = _insert_outbox_event(
            cur,
            aggregate_type="invoice",
            aggregate_id=inv_id,
            event_type=event_type,
            target_url=target_url,
            payload=payload,
        )

    # 3. Поза транзакцією БД виконуємо підписаний Timestamp-HMAC POST і фіксуємо аудит
    dispatch = _dispatch_outbox_event_fast(
        event_id=outbox_event_id,
        invoice_id=inv_id,
        event_type=event_type,
        target_url=target_url,
        webhook_secret=webhook_secret,
        payload=payload,
    )
    return {
        "original_delivery_id": int(delivery_id),
        "delivery_id": int(dispatch["delivery_id"]),
        "outbox_event_id": outbox_event_id,
        "invoice_id": inv_id,
        "event_type": event_type,
        "target_url": target_url,
        "http_status": dispatch["http_status"],
        "attempts": int(dispatch["attempts"]),
        "delivered": bool(dispatch["delivered"]),
        "signature_preview": str(dispatch["signature_preview"]),
        "response_body": str(dispatch["response_body"]),
    }


def topup_account(
    account_id: int,
    amount: Decimal,
    *,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Поповнити клієнтську картку через казначейство (лише admin або operator)."""
    # 1. Перевіряємо RBAC-права на операцію емісії з казначейства
    if current_user["role"] not in ("admin", "operator"):
        raise BankError(
            "Поповнення рахунків дозволено лише адміністратору або оператору банку",
            403,
        )

    normalized = Decimal(str(amount)).quantize(Decimal("0.01"))
    if normalized < Decimal("100.00") or normalized > Decimal("250000.00"):
        raise BankError("Сума поповнення має бути від 100 до 250 000 ₴", 400)

    # 2. Знаходимо казначейство і цільовий клієнтський рахунок та проводимо проводку
    with get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT id FROM accounts
            WHERE account_type = 'treasury'
            ORDER BY id LIMIT 1
            """
        )
        treasury = cur.fetchone()
        if treasury is None:
            raise BankError("Системний рахунок казначейства не знайдено", 500)

        cur.execute(
            "SELECT id, owner_name, account_type FROM accounts WHERE id = %s",
            (account_id,),
        )
        target = cur.fetchone()
        if target is None or target["account_type"] != "customer":
            raise BankError("Клієнтський рахунок не знайдено", 404)

        _t_bal, new_bal, tx_group_id = _post_double_entry(
            cur,
            from_account_id=treasury["id"],
            to_account_id=account_id,
            amount=normalized,
            description_debit=f"Поповнення рахунку {target['owner_name']}",
            description_credit=f"Поповнення картки CORPUS BANK (+{normalized:.2f} ₴)",
            allow_negative_source=True,
        )

    return {
        "account_id": account_id,
        "owner_name": target["owner_name"],
        "amount": money_float(normalized),
        "balance_after": money_float(new_bal),
        "tx_group_id": tx_group_id,
    }


def toggle_card_freeze(
    card_id: int,
    is_frozen: bool,
    *,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Заморозити або розморозити картку (лише власник або admin/operator)."""
    with get_bank_connection() as conn, conn.cursor() as cur:
        # 1. Блокуємо картку та перевіряємо власника рахунку (захист від BOLA/IDOR)
        cur.execute(
            """
            SELECT c.id, c.card_label, c.last4, c.is_frozen,
                   a.user_id AS owner_user_id
            FROM cards c
            JOIN accounts a ON a.id = c.account_id
            WHERE c.id = %s
            FOR UPDATE OF c
            """,
            (card_id,),
        )
        card = cur.fetchone()
        if card is None:
            raise BankError("Картку не знайдено", 404)
        if (
            current_user["role"] not in ("admin", "operator")
            and card["owner_user_id"] != current_user["id"]
        ):
            raise BankError("Заборонено керувати чужою карткою", 403)

        # 2. Оновлюємо статус заморожування картки
        cur.execute(
            """
            UPDATE cards
            SET is_frozen = %s
            WHERE id = %s
            RETURNING id, card_label, last4, is_frozen
            """,
            (is_frozen, card_id),
        )
        row = cur.fetchone()
    return dict(row)


def _format_account_row(row: dict[str, Any]) -> dict[str, Any]:
    """Серіалізувати рядок рахунку з прив'язаною віртуальною карткою."""
    return {
        "id": row["id"],
        "account_number": row["account_number"],
        "owner_email": row["owner_email"],
        "owner_name": row["owner_name"],
        "account_type": row["account_type"],
        "currency": row["currency"],
        "balance": money_float(row["balance"]),
        "card_id": row["card_id"],
        "card_label": row["card_label"],
        "brand": row["brand"],
        "last4": row["last4"],
        "exp_month": row["exp_month"],
        "exp_year": row["exp_year"],
        "is_frozen": row["is_frozen"],
    }


def _format_invoice_row(
    row: dict[str, Any],
    *,
    include_payer_pii: bool,
) -> dict[str, Any]:
    """Серіалізувати рядок інвойсу з опційним приховуванням PII покупця."""
    raw_email = (row.get("customer_email") or "").strip()
    return {
        "invoice_id": str(row["id"]),
        "merchant_name": row["merchant_name"],
        "external_order_id": row["external_order_id"],
        "amount": money_float(row["amount"]),
        "refunded_amount": money_float(row["refunded_amount"]),
        "currency": row["currency"],
        "description": row["description"],
        "status": row["status"],
        "payer_name": row["payer_name"] if include_payer_pii else None,
        "customer_email": (raw_email or None) if include_payer_pii else None,
        "card_last4": row["card_last4"],
        "bank_receipt_code": row["bank_receipt_code"],
        "decline_reason": row["decline_reason"],
        "payment_url": f"{bank_settings.public_bank_url}/pay/{row['id']}",
        "created_at": row["created_at"].isoformat(),
        "paid_at": row["paid_at"].isoformat() if row["paid_at"] else None,
        "refunded_at": row["refunded_at"].isoformat() if row["refunded_at"] else None,
    }


def get_bank_dashboard(
    *,
    current_user: dict[str, Any] | None = None,
    merchant: dict[str, Any] | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Повернути дашборд CORPUS BANK у межах прав доступу (merchant/admin/customer)."""
    if merchant is None and current_user is None:
        raise BankError("Потрібна автентифікація CORPUS BANK або X-Merchant-Key", 401)

    effective_limit = max(1, min(int(limit), 200))

    with get_bank_connection() as conn, conn.cursor() as cur:
        # 1. Обчислюємо глобальний інваріант подвійної бухгалтерії (0.00)
        cur.execute(
            "SELECT COALESCE(SUM(signed_amount), 0) AS ledger_sum FROM ledger_entries"
        )
        ledger_checksum = money_float(cur.fetchone()["ledger_sum"])

        # 2. Звірка мерчанта за X-Merchant-Key: ZERO клієнтських PII та чужих рахунків
        if merchant is not None:
            cur.execute(
                """
                SELECT
                    a.id, a.account_number, a.owner_email, a.owner_name,
                    a.account_type, a.currency, a.balance, a.is_active,
                    NULL::bigint AS card_id, NULL::text AS card_label,
                    NULL::text AS brand, NULL::text AS last4,
                    NULL::integer AS exp_month, NULL::integer AS exp_year,
                    NULL::boolean AS is_frozen
                FROM accounts a
                WHERE a.id = %s
                """,
                (merchant["settlement_account_id"],),
            )
            accounts = [_format_account_row(r) for r in cur.fetchall()]

            cur.execute(
                """
                SELECT
                    i.id, i.external_order_id, i.amount, i.currency, i.description,
                    i.status, i.bank_receipt_code, i.decline_reason,
                    i.created_at, i.paid_at, i.refunded_at,
                    m.name AS merchant_name, NULL::text AS payer_name,
                    NULL::text AS customer_email,
                    c.last4 AS card_last4,
                    COALESCE(
                        (
                            SELECT SUM(r.amount)
                            FROM refunds r
                            WHERE r.invoice_id = i.id AND r.status = 'succeeded'
                        ),
                        0
                    ) AS refunded_amount
                FROM invoices i
                JOIN merchants m ON m.id = i.merchant_id
                LEFT JOIN cards c ON c.id = i.payer_card_id
                WHERE i.merchant_id = %s
                ORDER BY i.created_at DESC
                LIMIT %s
                """,
                (merchant["id"], effective_limit),
            )
            invoices = [
                _format_invoice_row(r, include_payer_pii=False) for r in cur.fetchall()
            ]

            cur.execute(
                """
                SELECT wd.id, wd.invoice_id, wd.event_type, wd.target_url,
                       wd.http_status, wd.attempts, wd.signature, wd.created_at
                FROM webhook_deliveries wd
                JOIN invoices i ON i.id = wd.invoice_id
                WHERE i.merchant_id = %s
                ORDER BY wd.id DESC
                LIMIT 25
                """,
                (merchant["id"],),
            )
            merchant_webhooks = [
                {
                    "id": r["id"],
                    "invoice_id": str(r["invoice_id"]),
                    "event_type": r["event_type"],
                    "target_url": r["target_url"],
                    "http_status": r["http_status"],
                    "attempts": r["attempts"],
                    "signature_preview": f"{r['signature'][:20]}...",
                    "response_body": "",
                    "created_at": r["created_at"].isoformat(),
                }
                for r in cur.fetchall()
            ]
            return {
                "scope": "merchant",
                "accounts": accounts,
                "invoices": invoices,
                "ledger": [],
                "ledger_checksum": ledger_checksum,
                "webhooks": merchant_webhooks,
                "store_url": bank_settings.store_public_url,
            }

        if current_user is None:
            raise BankError("Потрібна автентифікація CORPUS BANK", 401)
        is_staff = current_user["role"] in ("admin", "operator")
        user_profile = {
            "id": current_user["id"],
            "email": current_user["email"],
            "full_name": current_user["full_name"],
            "role": current_user["role"],
        }

        # 3. Завантажуємо рахунки й картки (повний огляд для staff, власні для клієнта)
        if is_staff:
            cur.execute(
                """
                SELECT
                    a.id, a.account_number, a.owner_email, a.owner_name,
                    a.account_type, a.currency, a.balance, a.is_active,
                    c.id AS card_id, c.card_label, c.brand, c.last4,
                    c.exp_month, c.exp_year, c.is_frozen
                FROM accounts a
                LEFT JOIN cards c ON c.account_id = a.id
                WHERE a.account_type IN ('customer', 'merchant')
                ORDER BY CASE WHEN a.account_type = 'customer' THEN 0 ELSE 1 END, a.id
                """
            )
        else:
            cur.execute(
                """
                SELECT
                    a.id, a.account_number, a.owner_email, a.owner_name,
                    a.account_type, a.currency, a.balance, a.is_active,
                    c.id AS card_id, c.card_label, c.brand, c.last4,
                    c.exp_month, c.exp_year, c.is_frozen
                FROM accounts a
                LEFT JOIN cards c ON c.account_id = a.id
                WHERE a.user_id = %s
                ORDER BY a.id, c.id
                """,
                (current_user["id"],),
            )
        accounts = [_format_account_row(r) for r in cur.fetchall()]

        # 4. Завантажуємо інвойси в межах ролі користувача
        if is_staff:
            cur.execute(
                """
                SELECT
                    i.id, i.external_order_id, i.amount, i.currency, i.description,
                    i.customer_email, i.status, i.bank_receipt_code, i.decline_reason,
                    i.created_at, i.paid_at, i.refunded_at,
                    m.name AS merchant_name, a.owner_name AS payer_name,
                    c.last4 AS card_last4,
                    COALESCE(
                        (
                            SELECT SUM(r.amount)
                            FROM refunds r
                            WHERE r.invoice_id = i.id AND r.status = 'succeeded'
                        ),
                        0
                    ) AS refunded_amount
                FROM invoices i
                JOIN merchants m ON m.id = i.merchant_id
                LEFT JOIN accounts a ON a.id = i.payer_account_id
                LEFT JOIN cards c ON c.id = i.payer_card_id
                ORDER BY i.created_at DESC
                LIMIT %s
                """,
                (effective_limit,),
            )
        else:
            cur.execute(
                """
                SELECT
                    i.id, i.external_order_id, i.amount, i.currency, i.description,
                    i.customer_email, i.status, i.bank_receipt_code, i.decline_reason,
                    i.created_at, i.paid_at, i.refunded_at,
                    m.name AS merchant_name, a.owner_name AS payer_name,
                    c.last4 AS card_last4,
                    COALESCE(
                        (
                            SELECT SUM(r.amount)
                            FROM refunds r
                            WHERE r.invoice_id = i.id AND r.status = 'succeeded'
                        ),
                        0
                    ) AS refunded_amount
                FROM invoices i
                JOIN merchants m ON m.id = i.merchant_id
                LEFT JOIN accounts a ON a.id = i.payer_account_id
                LEFT JOIN cards c ON c.id = i.payer_card_id
                WHERE a.user_id = %s
                   OR LOWER(i.customer_email) = LOWER(%s)
                ORDER BY i.created_at DESC
                LIMIT %s
                """,
                (current_user["id"], current_user["email"], effective_limit),
            )
        invoices = [
            _format_invoice_row(r, include_payer_pii=True) for r in cur.fetchall()
        ]

        # 5. Завантажуємо проводки подвійної бухгалтерії у межах доступу
        if is_staff:
            cur.execute(
                """
                WITH latest_groups AS (
                    SELECT tx_group_id, MAX(id) AS max_id
                    FROM ledger_entries
                    GROUP BY tx_group_id
                    ORDER BY max_id DESC
                    LIMIT 30
                )
                SELECT
                    le.id, le.tx_group_id, le.entry_type, le.amount, le.signed_amount,
                    le.balance_after, le.description, le.created_at,
                    a.owner_name, a.account_type
                FROM ledger_entries le
                JOIN latest_groups lg ON lg.tx_group_id = le.tx_group_id
                JOIN accounts a ON a.id = le.account_id
                ORDER BY lg.max_id DESC, le.id DESC
                """
            )
        else:
            cur.execute(
                """
                SELECT
                    le.id, le.tx_group_id, le.entry_type, le.amount, le.signed_amount,
                    le.balance_after, le.description, le.created_at,
                    a.owner_name, a.account_type
                FROM ledger_entries le
                JOIN accounts a ON a.id = le.account_id
                WHERE a.user_id = %s
                ORDER BY le.id DESC
                LIMIT 30
                """,
                (current_user["id"],),
            )
        ledger = [
            {
                "id": r["id"],
                "tx_group_id": str(r["tx_group_id"]),
                "owner_name": r["owner_name"],
                "account_type": r["account_type"],
                "entry_type": r["entry_type"],
                "amount": money_float(r["amount"]),
                "signed_amount": money_float(r["signed_amount"]),
                "balance_after": money_float(r["balance_after"]),
                "description": r["description"],
                "created_at": r["created_at"].isoformat(),
            }
            for r in cur.fetchall()
        ]

        # 6. Внутрішній журнал HMAC-вебхуків доступний лише admin/operator
        webhooks: list[dict[str, Any]] = []
        if is_staff:
            cur.execute(
                """
                SELECT id, invoice_id, event_type, target_url, http_status,
                       attempts, signature, response_body, created_at
                FROM webhook_deliveries
                ORDER BY id DESC
                LIMIT 30
                """
            )
            webhooks = [
                {
                    "id": r["id"],
                    "invoice_id": str(r["invoice_id"]),
                    "event_type": r["event_type"],
                    "target_url": r["target_url"],
                    "http_status": r["http_status"],
                    "attempts": r["attempts"],
                    "signature_preview": f"{r['signature'][:20]}...",
                    "response_body": r["response_body"] or "",
                    "created_at": r["created_at"].isoformat(),
                }
                for r in cur.fetchall()
            ]

    return {
        "scope": "admin" if is_staff else "customer",
        "current_user": user_profile,
        "accounts": accounts,
        "invoices": invoices,
        "ledger": ledger,
        "ledger_checksum": ledger_checksum,
        "webhooks": webhooks,
        "store_url": bank_settings.store_public_url,
    }


def get_recent_events(
    since_id: int = 0,
    latest_only: bool = False,
    *,
    current_user: dict[str, Any] | None = None,
    merchant: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Повернути свіжі фінансові події ledger_entries (staff або X-Merchant-Key)."""
    # 1. Перевіряємо права доступу до потоку подій банку
    if merchant is None:
        if current_user is None:
            raise BankError(
                "Потрібна автентифікація admin/operator або X-Merchant-Key",
                401,
            )
        if current_user["role"] not in ("admin", "operator"):
            raise BankError(
                "Доступ до потоку подій дозволено лише персоналу банку",
                403,
            )

    with get_bank_connection() as conn, conn.cursor() as cur:
        # 2. Для мерчанта повертаємо лише події його розрахункового рахунку (без PII)
        if merchant is not None:
            cur.execute(
                """
                SELECT COALESCE(MAX(le.id), 0) AS latest_id
                FROM ledger_entries le
                WHERE le.account_id = %s
                """,
                (merchant["settlement_account_id"],),
            )
            latest_id = int(cur.fetchone()["latest_id"])
            if latest_only:
                return {"events": [], "latest_id": latest_id}

            cur.execute(
                """
                SELECT
                    le.id, le.entry_type, le.amount, le.balance_after,
                    le.invoice_id, le.created_at
                FROM ledger_entries le
                WHERE le.account_id = %s AND le.id > %s
                ORDER BY le.id ASC
                LIMIT 20
                """,
                (merchant["settlement_account_id"], since_id),
            )
            events = [
                {
                    "id": r["id"],
                    "entry_type": r["entry_type"],
                    "amount": money_float(r["amount"]),
                    "balance_after": money_float(r["balance_after"]),
                    "invoice_id": str(r["invoice_id"]) if r["invoice_id"] else None,
                    "created_at": r["created_at"].isoformat(),
                }
                for r in cur.fetchall()
            ]
            return {"events": events, "latest_id": latest_id}

        # 3. Для admin/operator повертаємо клієнтські події для macOS-сповіщень
        cur.execute(
            """
            SELECT COALESCE(MAX(le.id), 0) AS latest_id
            FROM ledger_entries le
            JOIN accounts a ON a.id = le.account_id
            WHERE a.account_type = 'customer'
            """
        )
        latest_id = int(cur.fetchone()["latest_id"])
        if latest_only:
            return {"events": [], "latest_id": latest_id}

        cur.execute(
            """
            SELECT
                le.id, le.entry_type, le.amount, le.balance_after,
                le.description, le.created_at, a.owner_name, a.owner_email
            FROM ledger_entries le
            JOIN accounts a ON a.id = le.account_id
            WHERE a.account_type = 'customer' AND le.id > %s
            ORDER BY le.id ASC
            LIMIT 20
            """,
            (since_id,),
        )
        events = [
            {
                "id": r["id"],
                "entry_type": r["entry_type"],
                "amount": money_float(r["amount"]),
                "balance_after": money_float(r["balance_after"]),
                "description": r["description"],
                "owner_name": r["owner_name"],
                "owner_email": r["owner_email"],
                "created_at": r["created_at"].isoformat(),
            }
            for r in cur.fetchall()
        ]
    return {"events": events, "latest_id": latest_id}
