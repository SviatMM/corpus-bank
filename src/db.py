"""Підключення до bank_db (PostgreSQL 18), SQL-трасування та стартовий сідінг банку."""

import logging
import time
import uuid
from decimal import Decimal
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

from config import bank_settings

SCHEMA_PATH = Path(__file__).parent / "schema.sql"
sql_logger = logging.getLogger("corpus.bank.sql")


class BankTracingCursor(psycopg.Cursor):
    """Курсор psycopg для CORPUS BANK із безпечним логуванням SQL і часу в мс."""

    def execute(self, query, params=None, *, prepare=None, binary=False):
        """Виконати SQL-запит у bank_db і залогувати шаблон та тривалість."""
        # 1. Виконуємо запит і заміряємо час у мілісекундах
        started = time.perf_counter()
        result = super().execute(query, params, prepare=prepare, binary=binary)
        elapsed_ms = (time.perf_counter() - started) * 1000.0

        # 2. Стискаємо SQL без параметрів (нуль витоку ключів чи ПІБ)
        sql_text = " ".join(str(query).split())
        if len(sql_text) > 180:
            sql_text = f"{sql_text[:177]}..."
        sql_logger.info("[BANK SQL] %.1fms | %s", elapsed_ms, sql_text)
        return result


def get_bank_connection():
    """Відкрити з'єднання з ізольованою базою bank_db."""
    if bank_settings.log_sql:
        return psycopg.connect(
            bank_settings.database_url,
            row_factory=dict_row,
            cursor_factory=BankTracingCursor,
        )
    return psycopg.connect(bank_settings.database_url, row_factory=dict_row)


def check_bank_db() -> bool:
    """Перевірити доступність bank_db легким запитом SELECT 1."""
    with get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 AS ok")
        row = cur.fetchone()
    return bool(row and row.get("ok") == 1)


def money_float(val: Decimal | int | float) -> float:
    """Перетворити Decimal у float із точністю 2 знаки після коми для JSON."""
    return float(Decimal(str(val)).quantize(Decimal("0.01")))


SEED_CUSTOMER_ACCOUNTS = [
    (
        "UA213223130000026201000007701",
        "hmarasvatoslav@gmail.com",
        "Мицик Святослав",
        Decimal("50000.00"),
        "CORPUS BLACK · Святослав",
        "VISA",
        "7701",
        11,
        2029,
    ),
    (
        "UA213223130000026201000004242",
        "client@corpusterrae.ua",
        "Ткач Олександр",
        Decimal("35000.00"),
        "CORPUS PLATINUM · Олександр",
        "MASTERCARD",
        "4242",
        8,
        2028,
    ),
    (
        "UA213223130000026201000000002",
        "lowbalance@corpusterrae.ua",
        "Тестовий рахунок (малий залишок)",
        Decimal("500.00"),
        "TEST LOW BALANCE · 500 ₴",
        "VISA",
        "0002",
        5,
        2028,
    ),
]


BANK_DOMAIN_CONSTRAINTS: list[tuple[str, str, str]] = [
    (
        "accounts",
        "chk_bank_accounts_number",
        "char_length(account_number) BETWEEN 10 AND 34",
    ),
    (
        "accounts",
        "chk_bank_accounts_email",
        "char_length(owner_email) BETWEEN 5 AND 254 "
        "AND position('@' IN owner_email) > 1",
    ),
    (
        "accounts",
        "chk_bank_accounts_name",
        "btrim(owner_name) <> '' AND char_length(owner_name) <= 120",
    ),
    (
        "accounts",
        "chk_bank_accounts_currency",
        "currency IN ('UAH', 'USD', 'EUR')",
    ),
    (
        "merchants",
        "chk_bank_merchants_key",
        "char_length(api_key) BETWEEN 16 AND 256",
    ),
    (
        "merchants",
        "chk_bank_merchants_secret",
        "char_length(webhook_secret) BETWEEN 16 AND 256",
    ),
    (
        "cards",
        "chk_bank_cards_last4",
        "last4 ~ '^[0-9]{4}$'",
    ),
    (
        "invoices",
        "chk_bank_invoices_idem",
        "char_length(idempotency_key) BETWEEN 4 AND 120",
    ),
    (
        "invoices",
        "chk_bank_invoices_desc",
        "char_length(description) <= 300",
    ),
    (
        "ledger_entries",
        "chk_bank_ledger_desc",
        "btrim(description) <> '' AND char_length(description) <= 400",
    ),
]


def _ensure_bank_constraints(cur) -> None:
    """Ідемпотентно додати відсутні CHECK-обмеження до вже наявних таблиць bank_db."""
    cur.execute("SELECT conname FROM pg_constraint WHERE contype = 'c'")
    existing = {row["conname"] for row in cur.fetchall()}
    for table_name, conname, expr in BANK_DOMAIN_CONSTRAINTS:
        if conname in existing:
            continue
        cur.execute(f"ALTER TABLE {table_name} ADD CONSTRAINT {conname} CHECK ({expr})")


def init_bank_db() -> None:
    """Неруйнівно створити 10 таблиць bank_db і засіяти стартові рахунки й картки."""
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")

    # 1. Чекаємо готовності TCP bank_db після первинного initdb контейнера
    for attempt in range(12):
        try:
            with get_bank_connection() as conn, conn.cursor() as cur:
                cur.execute(schema_sql)
                _ensure_bank_constraints(cur)
                _seed_bank_entities(cur)
            return
        except psycopg.OperationalError:
            if attempt == 11:
                raise
            time.sleep(1)


def _seed_bank_entities(cur) -> None:
    """Засіяти казначейство, мерчанта CORPUS TERRAE та стартові картки клієнтів."""
    # 1. Створюємо системний рахунок Казначейства (джерело поповнень у ledger)
    cur.execute(
        "SELECT id FROM accounts WHERE account_number = %s",
        ("UA003223130000000000000000001",),
    )
    treasury_row = cur.fetchone()
    if treasury_row is None:
        cur.execute(
            """
            INSERT INTO accounts (
                account_number, owner_email, owner_name, account_type, balance
            )
            VALUES (
                'UA003223130000000000000000001',
                'treasury@corpusbank.ua',
                'CORPUS BANK TREASURY',
                'treasury',
                0.00
            )
            RETURNING id
            """
        )
        treasury_id = cur.fetchone()["id"]
    else:
        treasury_id = treasury_row["id"]

    # 2. Створюємо розрахунковий рахунок мерчанта CORPUS TERRAE LLC
    cur.execute(
        "SELECT id FROM accounts WHERE account_number = %s",
        ("UA883223130000026009000008000",),
    )
    merchant_acc_row = cur.fetchone()
    if merchant_acc_row is None:
        cur.execute(
            """
            INSERT INTO accounts (
                account_number, owner_email, owner_name, account_type, balance
            )
            VALUES (
                'UA883223130000026009000008000',
                'settlement@corpusterrae.ua',
                'CORPUS TERRAE LLC (Merchant)',
                'merchant',
                0.00
            )
            RETURNING id
            """
        )
        merchant_acc_id = cur.fetchone()["id"]
    else:
        merchant_acc_id = merchant_acc_row["id"]

    # 3. Реєструємо магазин CORPUS TERRAE як авторизованого мерчанта з HMAC-секретом
    cur.execute(
        """
        INSERT INTO merchants (
            code, name, api_key, webhook_secret, webhook_url, settlement_account_id
        )
        VALUES ('CORPUS-TERRAE', 'CORPUS TERRAE', %s, %s, %s, %s)
        ON CONFLICT (code) DO UPDATE SET
            api_key = EXCLUDED.api_key,
            webhook_secret = EXCLUDED.webhook_secret,
            webhook_url = EXCLUDED.webhook_url
        """,
        (
            bank_settings.merchant_api_key,
            bank_settings.webhook_secret,
            bank_settings.store_webhook_url,
            merchant_acc_id,
        ),
    )

    # 4. Створюємо клієнтські рахунки, картки та стартові проводки в ledger
    for (
        acc_num,
        email,
        name,
        init_balance,
        card_label,
        brand,
        last4,
        exp_m,
        exp_y,
    ) in SEED_CUSTOMER_ACCOUNTS:
        cur.execute("SELECT id FROM accounts WHERE account_number = %s", (acc_num,))
        acc_row = cur.fetchone()
        if acc_row is None:
            cur.execute(
                """
                INSERT INTO accounts (
                    account_number, owner_email, owner_name, account_type, balance
                )
                VALUES (%s, %s, %s, 'customer', %s)
                RETURNING id
                """,
                (acc_num, email, name, init_balance),
            )
            acc_id = cur.fetchone()["id"]

            # Оновлюємо баланс казначейства і фіксуємо збалансовану пару проводок
            cur.execute(
                """
                UPDATE accounts
                SET balance = balance - %s
                WHERE id = %s
                RETURNING balance
                """,
                (init_balance, treasury_id),
            )
            treasury_bal = cur.fetchone()["balance"]
            tx_id = str(uuid.uuid4())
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
                    init_balance,
                    -init_balance,
                    treasury_bal,
                    f"Стартова емісія коштів для {name}",
                    tx_id,
                    acc_id,
                    init_balance,
                    init_balance,
                    init_balance,
                    "Стартове поповнення рахунку CORPUS BANK",
                ),
            )
        else:
            acc_id = acc_row["id"]

        cur.execute(
            """
            INSERT INTO cards (
                account_id, card_label, brand, last4, exp_month, exp_year
            )
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT (account_id, last4) DO NOTHING
            """,
            (acc_id, card_label, brand, last4, exp_m, exp_y),
        )
