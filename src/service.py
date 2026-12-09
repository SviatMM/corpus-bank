"""Фінтех-логіка CORPUS BANK: подвійна бухгалтерія, оплати, рефанди й HMAC-вебхуки."""

import json
import logging
import time
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime
from decimal import Decimal

import psycopg

from config import bank_settings
from crypto import generate_receipt_code, sign_webhook_payload, verify_secret_equal
from db import get_bank_connection, money_float

logger = logging.getLogger("corpus.bank.service")


class BankError(Exception):
    """Доменний виняток фінтех-сервісу CORPUS BANK із кодом статусу HTTP."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _post_double_entry(
    cur,
    *,
    from_account_id: int,
    to_account_id: int,
    amount: Decimal,
    description_debit: str,
    description_credit: str,
    invoice_id: str | None = None,
    allow_negative_source: bool = False,
) -> tuple[Decimal, Decimal, str]:
    """Провести атомарну проводку подвійної бухгалтерії з детермінованим FOR UPDATE."""
    if from_account_id == to_account_id:
        raise BankError("Рахунок списання і зарахування не можуть збігатися", 400)
    if amount <= Decimal("0.00"):
        raise BankError("Сума операції має бути додатною", 400)

    # 1. Блокуємо обидва рахунки в строгому порядку id (захист від deadlock)
    locked_ids = sorted([from_account_id, to_account_id])
    cur.execute(
        """
        SELECT id, balance, account_type, is_active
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

    src_balance = Decimal(str(src["balance"]))
    dst_balance = Decimal(str(dst["balance"]))

    # 2. Перевіряємо достатність коштів на рахунку платника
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

    # 3. Оновлюємо обидва баланси та фіксуємо збалансовану пару в ledger_entries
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


def _deliver_signed_webhook(
    *,
    invoice_id: str,
    event_type: str,
    target_url: str,
    webhook_secret: str,
    payload: dict,
) -> dict:
    """Надіслати підписаний HMAC-SHA256 вебхук мерчанту з повторами і логом."""
    raw_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )
    signature = sign_webhook_payload(raw_body, webhook_secret)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    http_status = None
    response_body = ""
    attempts = 0

    # 1. Намагаємося доставити вебхук із коротким backoff (до 3 спроб)
    for attempt in range(1, 4):
        attempts = attempt
        timestamp = str(int(time.time()))
        req = urllib.request.Request(
            target_url,
            data=raw_body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Corpus-Bank-Signature": signature,
                "X-Corpus-Bank-Event": event_type,
                "X-Corpus-Bank-Timestamp": timestamp,
            },
        )
        try:
            with opener.open(req, timeout=8) as resp:
                http_status = resp.status
                response_body = resp.read().decode("utf-8", errors="replace")[:500]
                if 200 <= http_status < 300:
                    break
        except urllib.error.HTTPError as exc:
            http_status = exc.code
            response_body = exc.read().decode("utf-8", errors="replace")[:500]
            if 400 <= exc.code < 500:
                break
        except Exception as exc:  # noqa: BLE001
            http_status = 0
            response_body = str(exc)[:500]

        if attempt < 3:
            time.sleep(0.4 * attempt)

    # 2. Записуємо результат доставки у таблицю webhook_deliveries для аудиту
    with get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO webhook_deliveries (
                invoice_id, event_type, target_url, signature,
                http_status, attempts, response_body
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                invoice_id,
                event_type,
                target_url,
                signature,
                http_status,
                attempts,
                response_body,
            ),
        )

    logger.info(
        "[BANK WEBHOOK] %s -> %s (HTTP %s, attempts=%s)",
        event_type,
        target_url,
        http_status,
        attempts,
    )
    return {
        "event_type": event_type,
        "http_status": http_status,
        "attempts": attempts,
        "delivered": bool(http_status and 200 <= http_status < 300),
    }


def _authenticate_merchant(cur, api_key: str) -> dict:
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
    matched: dict | None = None
    for row in cur.fetchall():
        if verify_secret_equal(provided_key, row["api_key"]):
            matched = row

    if matched is None:
        raise BankError("Недійсний X-Merchant-Key", 401)
    return matched


def _format_existing_invoice(
    existing: dict,
    expected_order_id: str,
    expected_amount: Decimal,
) -> dict:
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
) -> dict:
    """Створити або ідемпотентно повернути платіжний інвойс для магазину-мерчанта."""
    normalized_amount = Decimal(str(amount)).quantize(Decimal("0.01"))
    if normalized_amount <= Decimal("0.00"):
        raise BankError("Сума інвойсу має бути більшою за 0", 400)

    merchant_id: int | None = None
    try:
        with get_bank_connection() as conn, conn.cursor() as cur:
            # 1. Автентифікуємо магазин-мерчант за X-Merchant-Key
            merchant = _authenticate_merchant(cur, merchant_api_key)
            merchant_id = merchant["id"]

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
                VALUES (%s, %s, %s, %s, %s, 'UAH', %s, %s, %s)
                """,
                (
                    inv_id,
                    merchant_id,
                    str(external_order_id),
                    idempotency_key,
                    normalized_amount,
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
                merchant_id = merchant["id"]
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
        "currency": "UAH",
        "status": "pending",
        "payment_url": f"{bank_settings.public_bank_url}/pay/{inv_id}",
        "bank_receipt_code": None,
    }


def get_invoice_details(invoice_id: str) -> dict:
    """Повернути деталі інвойсу й доступні картки для сторінки оплати CORPUS BANK."""
    try:
        parsed_uuid = str(uuid.UUID(invoice_id))
    except ValueError as exc:
        raise BankError("Некоректний ідентифікатор інвойсу", 404) from exc

    with get_bank_connection() as conn, conn.cursor() as cur:
        # 1. Завантажуємо інвойс і назву магазину-мерчанта
        cur.execute(
            """
            SELECT
                i.id, i.external_order_id, i.amount, i.currency, i.description,
                i.customer_email, i.status, i.payer_account_id, i.payer_card_id,
                i.return_url, i.bank_receipt_code, i.decline_reason,
                i.created_at, i.paid_at, i.refunded_at,
                m.name AS merchant_name, m.code AS merchant_code
            FROM invoices i
            JOIN merchants m ON m.id = i.merchant_id
            WHERE i.id = %s
            """,
            (parsed_uuid,),
        )
        inv = cur.fetchone()
        if inv is None:
            raise BankError("Платіжний інвойс не знайдено", 404)

        # 2. Завантажуємо всі клієнтські картки з живими балансами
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

    # 3. Повертаємо дані інвойсу та перелік карток
    return {
        "invoice": {
            "invoice_id": str(inv["id"]),
            "merchant_name": inv["merchant_name"],
            "merchant_code": inv["merchant_code"],
            "external_order_id": inv["external_order_id"],
            "amount": money_float(inv["amount"]),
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
    }


def pay_invoice(invoice_id: str, card_id: int) -> dict:
    """Списати кошти в ACID-транзакції подвійної бухгалтерії й надіслати webhook."""
    try:
        parsed_uuid = str(uuid.UUID(invoice_id))
    except ValueError as exc:
        raise BankError("Некоректний ідентифікатор інвойсу", 404) from exc

    webhook_job: dict | None = None
    result_payload: dict | None = None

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
            "SELECT owner_name, owner_email FROM accounts WHERE id = %s",
            (card["account_id"],),
        )
        payer_acc = cur.fetchone()
        if payer_acc is None:
            raise BankError("Банківський рахунок платника не знайдено", 404)
        owner_name = payer_acc["owner_name"]

        now = datetime.now(UTC)
        if card["is_frozen"]:
            cur.execute(
                """
                UPDATE invoices
                SET status = 'declined',
                    payer_account_id = %s,
                    payer_card_id = %s,
                    decline_reason = 'Картку заморожено власником'
                WHERE id = %s
                """,
                (card["account_id"], card["card_id"], parsed_uuid),
            )
            webhook_job = {
                "invoice_id": parsed_uuid,
                "event_type": "invoice.declined",
                "target_url": inv["webhook_url"],
                "webhook_secret": inv["webhook_secret"],
                "payload": {
                    "event_type": "invoice.declined",
                    "invoice_id": parsed_uuid,
                    "external_order_id": inv["external_order_id"],
                    "amount": money_float(inv["amount"]),
                    "currency": inv["currency"],
                    "reason": "Картку заморожено власником",
                },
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
            webhook_job = {
                "invoice_id": parsed_uuid,
                "event_type": "invoice.declined",
                "target_url": inv["webhook_url"],
                "webhook_secret": inv["webhook_secret"],
                "payload": {
                    "event_type": "invoice.declined",
                    "invoice_id": parsed_uuid,
                    "external_order_id": inv["external_order_id"],
                    "amount": money_float(inv["amount"]),
                    "currency": inv["currency"],
                    "reason": expired_reason,
                },
            }
            decline_msg = expired_reason
        else:
            amount = Decimal(str(inv["amount"]))
            try:
                # 3. Проводимо реальне списання (DEBIT клієнт / CREDIT мерчант)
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
                    webhook_job = {
                        "invoice_id": parsed_uuid,
                        "event_type": "invoice.declined",
                        "target_url": inv["webhook_url"],
                        "webhook_secret": inv["webhook_secret"],
                        "payload": {
                            "event_type": "invoice.declined",
                            "invoice_id": parsed_uuid,
                            "external_order_id": inv["external_order_id"],
                            "amount": money_float(amount),
                            "currency": inv["currency"],
                            "reason": exc.message,
                        },
                    }
                    decline_msg = exc.message
                else:
                    raise
            else:
                # 4. Фіксуємо оплату, банківську квитанцію та готуємо HMAC-вебхук
                receipt_code = generate_receipt_code("CB")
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
                    (card["account_id"], card["card_id"], receipt_code, parsed_uuid),
                )
                paid_at = cur.fetchone()["paid_at"]
                webhook_job = {
                    "invoice_id": parsed_uuid,
                    "event_type": "invoice.paid",
                    "target_url": inv["webhook_url"],
                    "webhook_secret": inv["webhook_secret"],
                    "payload": {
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
                    },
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
                }
                decline_msg = ""

    # 5. Надсилаємо підписаний HMAC-SHA256 вебхук ПІСЛЯ коміту транзакції в bank_db
    webhook_meta = _deliver_signed_webhook(**webhook_job) if webhook_job else None
    if result_payload is None:
        raise BankError(decline_msg or "Оплату відхилено банком", 402)

    result_payload["webhook"] = webhook_meta
    return result_payload


def refund_invoice(*, merchant_api_key: str, invoice_id: str, reason: str = "") -> dict:
    """Повернути кошти з рахунку мерчанта назад на картку покупця в bank_db."""
    try:
        parsed_uuid = str(uuid.UUID(invoice_id))
    except ValueError as exc:
        raise BankError("Некоректний ідентифікатор інвойсу", 404) from exc

    with get_bank_connection() as conn, conn.cursor() as cur:
        # 1. Авторизуємо мерчанта і блокуємо інвойс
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
        if inv["status"] == "refunded":
            return {
                "status": "refunded",
                "invoice_id": parsed_uuid,
                "amount": money_float(inv["amount"]),
                "already_refunded": True,
            }
        if inv["status"] != "paid" or inv["payer_account_id"] is None:
            raise BankError("Повернення можливе лише для оплаченого інвойсу", 400)

        amount = Decimal(str(inv["amount"]))
        # 2. Зворотна проводка подвійної бухгалтерії без від'ємного балансу мерчанта
        try:
            _m_bal, new_customer_bal, tx_group_id = _post_double_entry(
                cur,
                from_account_id=merchant["settlement_account_id"],
                to_account_id=inv["payer_account_id"],
                amount=amount,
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

        # 3. Оновлюємо статус інвойсу на refunded
        cur.execute(
            """
            UPDATE invoices
            SET status = 'refunded', refunded_at = now()
            WHERE id = %s
            """,
            (parsed_uuid,),
        )

    return {
        "status": "refunded",
        "invoice_id": parsed_uuid,
        "external_order_id": inv["external_order_id"],
        "amount": money_float(amount),
        "customer_balance_after": money_float(new_customer_bal),
        "tx_group_id": tx_group_id,
    }


def topup_account(account_id: int, amount: Decimal) -> dict:
    """Поповнити клієнтську картку через подвійну бухгалтерію (DEBIT казначейство)."""
    normalized = Decimal(str(amount)).quantize(Decimal("0.01"))
    if normalized < Decimal("100.00") or normalized > Decimal("250000.00"):
        raise BankError("Сума поповнення має бути від 100 до 250 000 ₴", 400)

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


def toggle_card_freeze(card_id: int, is_frozen: bool) -> dict:
    """Заморозити або розморозити віртуальну картку в CORPUS BANK."""
    with get_bank_connection() as conn, conn.cursor() as cur:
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
        if row is None:
            raise BankError("Картку не знайдено", 404)
    return dict(row)


def get_bank_dashboard() -> dict:
    """Повернути повний стан CORPUS BANK: рахунки, картки, інвойси, ledger і вебхуки."""
    with get_bank_connection() as conn, conn.cursor() as cur:
        # 1. Завантажуємо клієнтські та мерчант-рахунки з їхніми картками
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
        accounts = [
            {
                "id": r["id"],
                "account_number": r["account_number"],
                "owner_email": r["owner_email"],
                "owner_name": r["owner_name"],
                "account_type": r["account_type"],
                "currency": r["currency"],
                "balance": money_float(r["balance"]),
                "card_id": r["card_id"],
                "card_label": r["card_label"],
                "brand": r["brand"],
                "last4": r["last4"],
                "exp_month": r["exp_month"],
                "exp_year": r["exp_year"],
                "is_frozen": r["is_frozen"],
            }
            for r in cur.fetchall()
        ]

        # 2. Завантажуємо останні 25 інвойсів із кодами квитанцій
        cur.execute(
            """
            SELECT
                i.id, i.external_order_id, i.amount, i.currency, i.description,
                i.customer_email, i.status, i.bank_receipt_code, i.decline_reason,
                i.created_at, i.paid_at, i.refunded_at,
                m.name AS merchant_name, a.owner_name AS payer_name,
                c.last4 AS card_last4
            FROM invoices i
            JOIN merchants m ON m.id = i.merchant_id
            LEFT JOIN accounts a ON a.id = i.payer_account_id
            LEFT JOIN cards c ON c.id = i.payer_card_id
            ORDER BY i.created_at DESC
            LIMIT 25
            """
        )
        invoices = [
            {
                "invoice_id": str(r["id"]),
                "merchant_name": r["merchant_name"],
                "external_order_id": r["external_order_id"],
                "amount": money_float(r["amount"]),
                "currency": r["currency"],
                "description": r["description"],
                "status": r["status"],
                "payer_name": r["payer_name"],
                "card_last4": r["card_last4"],
                "bank_receipt_code": r["bank_receipt_code"],
                "decline_reason": r["decline_reason"],
                "payment_url": f"{bank_settings.public_bank_url}/pay/{r['id']}",
                "created_at": r["created_at"].isoformat(),
                "paid_at": r["paid_at"].isoformat() if r["paid_at"] else None,
                "refunded_at": (
                    r["refunded_at"].isoformat() if r["refunded_at"] else None
                ),
            }
            for r in cur.fetchall()
        ]

        # 3. Завантажуємо 30 проводок подвійної бухгалтерії й інваріант 0.00
        cur.execute(
            """
            SELECT
                le.id, le.tx_group_id, le.entry_type, le.amount, le.signed_amount,
                le.balance_after, le.description, le.created_at,
                a.owner_name, a.account_type
            FROM ledger_entries le
            JOIN accounts a ON a.id = le.account_id
            WHERE a.account_type IN ('customer', 'merchant')
            ORDER BY le.id DESC
            LIMIT 30
            """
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

        cur.execute(
            "SELECT COALESCE(SUM(signed_amount), 0) AS ledger_sum FROM ledger_entries"
        )
        ledger_checksum = money_float(cur.fetchone()["ledger_sum"])

        # 4. Завантажуємо останні 15 HMAC-вебхуків
        cur.execute(
            """
            SELECT id, invoice_id, event_type, target_url, http_status,
                   attempts, signature, created_at
            FROM webhook_deliveries
            ORDER BY id DESC
            LIMIT 15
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
                "created_at": r["created_at"].isoformat(),
            }
            for r in cur.fetchall()
        ]

    return {
        "accounts": accounts,
        "invoices": invoices,
        "ledger": ledger,
        "ledger_checksum": ledger_checksum,
        "webhooks": webhooks,
        "store_url": bank_settings.store_public_url,
    }


def get_recent_events(since_id: int = 0, latest_only: bool = False) -> dict:
    """Повернути свіжі клієнтські події ledger_entries і курсор latest_id для macOS."""
    with get_bank_connection() as conn, conn.cursor() as cur:
        # 1. Визначаємо актуальний максимальний id клієнтських проводок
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

        # 2. Завантажуємо нові клієнтські проводки після since_id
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
