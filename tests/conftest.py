"""Спільні фікстури pytest, ASGI-клієнт і пісочниця очищення БД для CORPUS BANK."""

import asyncio
import json
import secrets
import uuid
from collections.abc import Iterator
from decimal import Decimal
from pathlib import Path
from typing import Any

import psycopg
import pytest
from fastapi import FastAPI

from bank_api import SESSION_COOKIE_NAME, app
from crypto import hash_password
from db import check_bank_db, close_bank_pool, get_bank_connection, init_bank_db

ROLES_SQL_PATH = Path(__file__).resolve().parents[1] / "src" / "roles.sql"


def asgi_request(
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    raw_body: bytes | None = None,
    app_override: FastAPI | None = None,
) -> tuple[int, dict[str, Any], dict[str, list[str]]]:
    """Виконати реальний HTTP-запит через FastAPI ASGI без мережевого сокета."""
    # 1. Готуємо тіло запиту, заголовки й cookie
    if raw_body is not None:
        body = raw_body
    elif payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    else:
        body = b""

    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in (headers or {}).items()
    ]
    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        raw_headers.append((b"cookie", cookie_str.encode("latin-1")))
    if body and not any(k == b"content-type" for k, _ in raw_headers):
        raw_headers.append((b"content-type", b"application/json"))

    query_string = b""
    route_path = path
    if "?" in path:
        route_path, qs = path.split("?", 1)
        query_string = qs.encode("latin-1")

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": route_path,
        "raw_path": route_path.encode("latin-1"),
        "query_string": query_string,
        "headers": raw_headers,
        "client": ("127.0.0.1", 51000),
        "server": ("127.0.0.1", 8101),
    }

    sent = False
    status_code = 500
    resp_headers: dict[str, list[str]] = {}
    chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            for k, v in message.get("headers", []):
                key = k.decode("latin-1").lower()
                resp_headers.setdefault(key, []).append(v.decode("latin-1"))
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    # 2. Виконуємо ASGI-додаток і розбираємо JSON-відповідь
    target_app = app_override or app
    asyncio.run(target_app(scope, receive, send))
    raw_resp = b"".join(chunks).decode("utf-8", errors="replace")
    try:
        parsed: dict[str, Any] = json.loads(raw_resp) if raw_resp else {}
    except json.JSONDecodeError:
        parsed = {"raw": raw_resp}
    return status_code, parsed, resp_headers


def extract_cookie(
    resp_headers: dict[str, list[str]],
    name: str = SESSION_COOKIE_NAME,
) -> str | None:
    """Витягнути значення cookie із заголовків Set-Cookie ASGI-відповіді."""
    for header_val in resp_headers.get("set-cookie", []):
        first_part = header_val.split(";", 1)[0].strip()
        if first_part.startswith(f"{name}="):
            return first_part.split("=", 1)[1]
    return None


class BankTestSandbox:
    """Ізольована пісочниця тестів bank_db з автоматичним очищенням без втрати даних."""

    def __init__(self) -> None:
        """Ініціалізувати реєстр створених у тесті сутностей для teardown."""
        self.user_ids: list[int] = []
        self.account_ids: list[int] = []
        self.card_ids: list[int] = []
        self.merchant_ids: list[int] = []
        self.invoice_ids: list[str] = []
        self.outbox_ids: list[str] = []
        self.tx_group_ids: list[str] = []

    def create_user(
        self,
        *,
        email: str | None = None,
        password: str = "TestPass!2026",
        role: str = "customer",
        full_name: str = "Тестовий Клієнт",
        is_active: bool = True,
    ) -> dict[str, Any]:
        """Створити ізольованого користувача bank_users із реєстрацією в teardown."""
        clean_email = (email or f"tst_{secrets.token_hex(6)}@corpusbank.test").lower()
        pwd_hash = hash_password(password)
        with get_bank_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO bank_users (
                    email, password_hash, full_name, role, is_active
                )
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id, email, full_name, role
                """,
                (clean_email, pwd_hash, full_name, role, is_active),
            )
            row = cur.fetchone()
        user_id = int(row["id"])
        self.user_ids.append(user_id)
        return {
            "id": user_id,
            "email": row["email"],
            "password": password,
            "full_name": row["full_name"],
            "role": row["role"],
        }

    def create_account_and_card(
        self,
        *,
        user_id: int | None,
        email: str,
        owner_name: str,
        balance: Decimal = Decimal("10000.00"),
        currency: str = "UAH",
        last4: str | None = None,
        exp_month: int = 12,
        exp_year: int = 2030,
        is_frozen: bool = False,
        create_card: bool = True,
    ) -> dict[str, Any]:
        """Створити тестовий рахунок із балансом у ledger і опційну картку."""
        acc_num = f"UA99{secrets.token_hex(12).upper()[:24]}"
        card_last4 = last4 or f"{secrets.randbelow(9000) + 1000}"
        with get_bank_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO accounts (
                    user_id, account_number, owner_email, owner_name,
                    account_type, currency, balance
                )
                VALUES (%s, %s, %s, %s, 'customer', %s, %s)
                RETURNING id
                """,
                (user_id, acc_num, email.lower(), owner_name, currency, balance),
            )
            acc_id = int(cur.fetchone()["id"])
            self.account_ids.append(acc_id)

            # Балансуємо стартовий залишок через казначейство, щоб ledger SUM == 0
            if balance > Decimal("0.00"):
                cur.execute(
                    """
                    SELECT id FROM accounts
                    WHERE account_type = 'treasury'
                    ORDER BY id LIMIT 1
                    """
                )
                treasury_id = int(cur.fetchone()["id"])
                cur.execute(
                    """
                    UPDATE accounts
                    SET balance = balance - %s
                    WHERE id = %s
                    RETURNING balance
                    """,
                    (balance, treasury_id),
                )
                treasury_bal = cur.fetchone()["balance"]
                tx_id = str(uuid.uuid4())
                self.tx_group_ids.append(tx_id)
                cur.execute(
                    """
                    INSERT INTO ledger_entries (
                        tx_group_id, account_id, entry_type, amount,
                        signed_amount, balance_after, description
                    )
                    VALUES
                        (%s, %s, 'debit', %s, %s, %s, %s),
                        (%s, %s, 'credit', %s, %s, %s, %s)
                    """,
                    (
                        tx_id,
                        treasury_id,
                        balance,
                        -balance,
                        treasury_bal,
                        f"Тестова емісія для {owner_name}",
                        tx_id,
                        acc_id,
                        balance,
                        balance,
                        balance,
                        f"Стартовий тестовий баланс {owner_name}",
                    ),
                )

            card_id: int | None = None
            if create_card:
                cur.execute(
                    """
                    INSERT INTO cards (
                        account_id, card_label, brand, last4,
                        exp_month, exp_year, is_frozen
                    )
                    VALUES (%s, %s, 'VISA', %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        acc_id,
                        f"TEST CARD · {card_last4}",
                        card_last4,
                        exp_month,
                        exp_year,
                        is_frozen,
                    ),
                )
                card_id = int(cur.fetchone()["id"])
                self.card_ids.append(card_id)

        return {
            "account_id": acc_id,
            "account_number": acc_num,
            "card_id": card_id,
            "last4": card_last4,
            "currency": currency,
        }

    def create_merchant(
        self,
        *,
        webhook_url: str = "http://127.0.0.1:1/unreachable-test-webhook",
        currency: str = "UAH",
    ) -> dict[str, Any]:
        """Створити ізольованого тестового мерчанта і його розрахунковий рахунок."""
        suffix = secrets.token_hex(5)
        acc_num = f"UA88{secrets.token_hex(12).upper()[:24]}"
        code = f"TST-{suffix.upper()}"
        api_key = f"cb_test_key_{secrets.token_hex(12)}"
        wh_secret = f"cb_test_whsec_{secrets.token_hex(12)}"
        with get_bank_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO accounts (
                    account_number, owner_email, owner_name,
                    account_type, currency, balance
                )
                VALUES (%s, %s, %s, 'merchant', %s, 0.00)
                RETURNING id
                """,
                (
                    acc_num,
                    f"merchant_{suffix}@corpusbank.test",
                    f"TEST MERCHANT {suffix}",
                    currency,
                ),
            )
            settlement_acc_id = int(cur.fetchone()["id"])
            self.account_ids.append(settlement_acc_id)

            cur.execute(
                """
                INSERT INTO merchants (
                    code, name, api_key, webhook_secret,
                    webhook_url, settlement_account_id
                )
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (
                    code,
                    f"Test Store {suffix}",
                    api_key,
                    wh_secret,
                    webhook_url,
                    settlement_acc_id,
                ),
            )
            merchant_id = int(cur.fetchone()["id"])
            self.merchant_ids.append(merchant_id)

        return {
            "id": merchant_id,
            "code": code,
            "api_key": api_key,
            "webhook_secret": wh_secret,
            "webhook_url": webhook_url,
            "settlement_account_id": settlement_acc_id,
        }

    def cleanup(self) -> None:
        """Видалити всі створені тестом записи й відновити баланси наявних рахунків."""
        with get_bank_connection() as conn, conn.cursor() as cur:
            # 1. Збираємо всі інвойси, створені нашими тестовими мерчантами
            all_invoice_ids = list(self.invoice_ids)
            if self.merchant_ids:
                cur.execute(
                    "SELECT id FROM invoices WHERE merchant_id = ANY(%s)",
                    (self.merchant_ids,),
                )
                for row in cur.fetchall():
                    inv_str = str(row["id"])
                    if inv_str not in all_invoice_ids:
                        all_invoice_ids.append(inv_str)

            # 2. Видаляємо outbox, webhooks, refunds і ledger у зворотному порядку
            if all_invoice_ids:
                cur.execute(
                    """
                    DELETE FROM bank_outbox_events
                    WHERE aggregate_id = ANY(%s)
                    """,
                    (all_invoice_ids,),
                )
                cur.execute(
                    """
                    DELETE FROM webhook_deliveries
                    WHERE invoice_id = ANY(%s::uuid[])
                    """,
                    (all_invoice_ids,),
                )
                cur.execute(
                    """
                    DELETE FROM refunds
                    WHERE invoice_id = ANY(%s::uuid[])
                    """,
                    (all_invoice_ids,),
                )
                cur.execute(
                    """
                    DELETE FROM ledger_entries
                    WHERE invoice_id = ANY(%s::uuid[])
                    """,
                    (all_invoice_ids,),
                )

            if self.outbox_ids:
                cur.execute(
                    "DELETE FROM bank_outbox_events WHERE id = ANY(%s::uuid[])",
                    (self.outbox_ids,),
                )

            # Знаходимо всі tx_group_id, які зачіпали тестові рахунки (парне видалення)
            all_tx_groups = list(self.tx_group_ids)
            if self.account_ids:
                cur.execute(
                    """
                    SELECT DISTINCT tx_group_id
                    FROM ledger_entries
                    WHERE account_id = ANY(%s)
                    """,
                    (self.account_ids,),
                )
                for row in cur.fetchall():
                    tx_str = str(row["tx_group_id"])
                    if tx_str not in all_tx_groups:
                        all_tx_groups.append(tx_str)

            if all_tx_groups:
                cur.execute(
                    """
                    DELETE FROM ledger_entries
                    WHERE tx_group_id = ANY(%s::uuid[])
                    """,
                    (all_tx_groups,),
                )

            if all_invoice_ids:
                cur.execute(
                    "DELETE FROM invoices WHERE id = ANY(%s::uuid[])",
                    (all_invoice_ids,),
                )
            if self.card_ids:
                cur.execute("DELETE FROM cards WHERE id = ANY(%s)", (self.card_ids,))
            if self.merchant_ids:
                cur.execute(
                    "DELETE FROM merchants WHERE id = ANY(%s)",
                    (self.merchant_ids,),
                )
            if self.account_ids:
                cur.execute(
                    "DELETE FROM accounts WHERE id = ANY(%s)",
                    (self.account_ids,),
                )
            if self.user_ids:
                cur.execute(
                    "DELETE FROM bank_sessions WHERE bank_user_id = ANY(%s)",
                    (self.user_ids,),
                )
                cur.execute(
                    "DELETE FROM bank_users WHERE id = ANY(%s)",
                    (self.user_ids,),
                )

            # 3. Відновлюємо точні баланси живих рахунків із їхніх чистих ledger-записів
            cur.execute(
                """
                UPDATE accounts a
                SET balance = COALESCE(
                    (
                        SELECT SUM(le.signed_amount)
                        FROM ledger_entries le
                        WHERE le.account_id = a.id
                    ),
                    0.00
                )
                """
            )


@pytest.fixture(scope="session")
def bank_db_ready() -> Iterator[None]:
    """Перевірити доступність bank_db, застосувати схему й ролі перед тестами."""
    try:
        if not check_bank_db():
            pytest.skip("bank_db недоступна для інтеграційних тестів")
    except (psycopg.Error, OSError, TimeoutError):
        pytest.skip("bank_db недоступна для інтеграційних тестів")

    init_bank_db()
    roles_sql = ROLES_SQL_PATH.read_text(encoding="utf-8")
    with get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(roles_sql)

    yield
    close_bank_pool()


@pytest.fixture
def bank_sandbox(bank_db_ready: None) -> Iterator[BankTestSandbox]:
    """Надати чисту пісочницю bank_db із гарантованим teardown після кожного тесту."""
    _ = bank_db_ready
    sandbox = BankTestSandbox()
    try:
        yield sandbox
    finally:
        sandbox.cleanup()
