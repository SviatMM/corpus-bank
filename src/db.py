"""Підключення та пулінг bank_db (PostgreSQL 18), SQL-трасування й сідінг банку."""

import contextlib
import logging
import os
import queue
import re
import threading
import time
import uuid
from decimal import Decimal
from pathlib import Path
from typing import Any, Protocol, Self

import psycopg
from psycopg import pq, sql
from psycopg.rows import dict_row

import config as bank_config
from config import bank_settings
from crypto import hash_password
from logging_setup import (
    SLOW_SQL_THRESHOLD_MS,
    get_request_id,
    is_sql_info_suppressed,
    record_sql_query,
)

try:
    from psycopg_pool import ConnectionPool as _PsycopgConnectionPool
except ImportError:
    _PsycopgConnectionPool = None  # type: ignore[assignment,misc]

SCHEMA_PATH = Path(__file__).parent / "schema.sql"
sql_logger = logging.getLogger("corpus.bank.sql")
DB_SESSION_OPTIONS = "-c lock_timeout=5000 -c statement_timeout=15000"

_SQL_LITERAL_RE = re.compile(r"Literal\([^)]*\)")
_SQL_PASSWORD_RE = re.compile(r"(?i)(\bPASSWORD\s+)'(?:''|[^'])*'")


def _redact_composed(node: Any) -> Any:
    """Замінити вузли psycopg.sql.Literal на безпечний маркер [REDACTED]."""
    if isinstance(node, sql.Literal):
        return sql.SQL("[REDACTED]")
    if isinstance(node, sql.Composed):
        return sql.Composed([_redact_composed(part) for part in node])
    return node


def _sanitize_sql_for_log(query: Any) -> str:
    """Нормалізувати SQL і замаскувати Literal/PASSWORD перед записом у лог."""
    if isinstance(query, bytes):
        raw_str = query.decode("utf-8", errors="replace")
    else:
        raw_str = str(_redact_composed(query))
    compact = " ".join(raw_str.split())
    redacted = _SQL_LITERAL_RE.sub("Literal([REDACTED])", compact)
    redacted = _SQL_PASSWORD_RE.sub(r"\1'[REDACTED]'", redacted)
    if len(redacted) > 180:
        return f"{redacted[:177]}..."
    return redacted


class BankTracingCursor(psycopg.Cursor[Any]):
    """Курсор psycopg для CORPUS BANK із безпечним логуванням SQL і часу в мс."""

    def execute(
        self,
        query: Any,
        params: Any = None,
        *,
        prepare: bool | None = None,
        binary: bool | None = None,
    ) -> Self:
        """Виконати SQL у bank_db, оновити метрики запиту й залогувати slow SQL."""
        # 1. Виконуємо запит, заміряємо час у мс і оновлюємо ContextVar-лічильники
        started = time.perf_counter()
        result = super().execute(query, params, prepare=prepare, binary=binary)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        record_sql_query(elapsed_ms)

        # 2. Визначаємо, чи потрібно писати рядок у журнал (slow SQL або LOG_SQL=1)
        is_slow = elapsed_ms > SLOW_SQL_THRESHOLD_MS
        should_log_info = (
            bank_config.bank_settings.log_sql and not is_sql_info_suppressed()
        )
        if not is_slow and not should_log_info:
            return result

        # 3. Стискаємо SQL без параметрів і маскуємо Literal/PASSWORD
        sql_text = _sanitize_sql_for_log(query)
        req_id = get_request_id()
        req_tag = f" [req={req_id}]" if req_id else ""

        if is_slow:
            sql_logger.warning(
                "[BANK SLOW SQL]%s %.1fms | %s",
                req_tag,
                elapsed_ms,
                sql_text,
                extra={"elapsed_ms": round(elapsed_ms, 2)},
            )
        else:
            sql_logger.info(
                "[BANK SQL]%s %.1fms | %s",
                req_tag,
                elapsed_ms,
                sql_text,
                extra={"elapsed_ms": round(elapsed_ms, 2)},
            )
        return result


class _PoolProtocol(Protocol):
    """Контракт пулу з'єднань bank_db (psycopg_pool або LifoQueue fallback)."""

    def getconn(self, timeout: float | None = None) -> psycopg.Connection[Any]: ...
    def putconn(self, conn: psycopg.Connection[Any]) -> None: ...
    def close(self) -> None: ...


class _FallbackConnectionPool:
    """Потокобезпечний fallback-пул на queue.LifoQueue без psycopg_pool."""

    def __init__(
        self,
        conninfo: str,
        *,
        kwargs: dict[str, Any],
        max_size: int = 20,
        timeout: float = 30.0,
    ) -> None:
        """Ініціалізувати LIFO-чергу з'єднань та семафор обмеження пулу."""
        self._conninfo = conninfo
        self._kwargs = dict(kwargs)
        self._timeout = timeout
        self._closed = False
        self._lock = threading.Lock()
        self._sem = threading.BoundedSemaphore(max_size)
        self._idle: queue.LifoQueue[psycopg.Connection[Any]] = queue.LifoQueue(
            maxsize=max_size
        )

    def getconn(self, timeout: float | None = None) -> psycopg.Connection[Any]:
        """Отримати живе з'єднання з LIFO-пулу або відкрити нове в межах ліміту."""
        # 1. Резервуємо слот у пулі з таймаутом
        wait_timeout = self._timeout if timeout is None else timeout
        if not self._sem.acquire(timeout=wait_timeout):
            raise TimeoutError("Таймаут очікування вільного з'єднання bank_db")

        try:
            # 2. Пробуємо перевикористати здорове з'єднання з LIFO-черги
            while True:
                try:
                    conn = self._idle.get_nowait()
                except queue.Empty:
                    break
                if not conn.closed and not conn.broken:
                    return conn
                with contextlib.suppress(psycopg.Error):
                    conn.close()

            # 3. Якщо черга порожня — відкриваємо нове з'єднання з таймаутами БД
            return psycopg.connect(self._conninfo, **self._kwargs)
        except BaseException:
            self._sem.release()
            raise

    def putconn(self, conn: psycopg.Connection[Any]) -> None:
        """Повернути здорове з'єднання в LIFO-пул або закрити пошкоджене."""
        # 1. Приводимо з'єднання до стану IDLE перед поверненням у пул
        try:
            if not conn.closed and not conn.broken:
                if conn.info.transaction_status != pq.TransactionStatus.IDLE:
                    conn.rollback()
                with self._lock:
                    if not self._closed:
                        self._idle.put_nowait(conn)
                        return
            if not conn.closed:
                conn.close()
        except (psycopg.Error, queue.Full):
            if not conn.closed:
                with contextlib.suppress(psycopg.Error):
                    conn.close()
        finally:
            self._sem.release()

    def close(self) -> None:
        """Закрити всі простоюючі з'єднання fallback-пулу."""
        # 1. Позначаємо пул закритим і вивільняємо всі збережені конекти
        with self._lock:
            self._closed = True
        while True:
            try:
                conn = self._idle.get_nowait()
            except queue.Empty:
                break
            try:
                if not conn.closed:
                    conn.close()
            except psycopg.Error:
                pass


class _PooledConnection:
    """Обгортка пулового з'єднання bank_db із підтримкою with та close()."""

    def __init__(self, pool: _PoolProtocol, conn: psycopg.Connection[Any]) -> None:
        """Зберегти посилання на пул і видане з'єднання PostgreSQL."""
        self._pool = pool
        self._conn = conn
        self._returned = False

    def __enter__(self) -> "_PooledConnection":
        """Повернути активне з'єднання для менеджера контексту."""
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Зафіксувати або відкотити транзакцію й повернути з'єднання в пул."""
        try:
            if not self._conn.closed:
                if exc_type is None:
                    if self._conn.info.transaction_status != pq.TransactionStatus.IDLE:
                        self._conn.commit()
                else:
                    self._conn.rollback()
        finally:
            self.close()

    def close(self) -> None:
        """Ідемпотентно повернути з'єднання в пул без закриття сокета."""
        if self._returned:
            return
        self._returned = True
        self._pool.putconn(self._conn)

    def cursor(self, *args: Any, **kwargs: Any) -> Any:
        """Делегувати створення курсора базовому з'єднанню psycopg."""
        return self._conn.cursor(*args, **kwargs)

    def execute(self, *args: Any, **kwargs: Any) -> Any:
        """Делегувати пряме виконання SQL базовому з'єднанню psycopg."""
        return self._conn.execute(*args, **kwargs)

    def commit(self) -> None:
        """Зафіксувати поточну транзакцію bank_db."""
        self._conn.commit()

    def rollback(self) -> None:
        """Відкотити поточну транзакцію bank_db."""
        self._conn.rollback()

    def transaction(self, *args: Any, **kwargs: Any) -> Any:
        """Відкрити транзакцію або SAVEPOINT базового з'єднання."""
        return self._conn.transaction(*args, **kwargs)

    @property
    def closed(self) -> bool:
        """Повідомити, чи з'єднання вже закрите або повернуте в пул."""
        return self._returned or self._conn.closed

    @property
    def info(self) -> Any:
        """Повернути службову інформацію з'єднання PostgreSQL."""
        return self._conn.info


_pool_lock = threading.Lock()
_bank_pool: _PoolProtocol | None = None


def _is_transaction_pooler(database_url: str) -> bool:
    """Визначити режим Supavisor/PgBouncer Transaction Pooler за URL або env."""
    # 1. Перевіряємо явний прапорець DB_TRANSACTION_POOLER=1 та хост/порт Supavisor
    if os.getenv("DB_TRANSACTION_POOLER", "").strip() == "1":
        return True
    lowered = database_url.lower()
    return ":6543" in lowered or "pooler.supabase.com" in lowered


def _resolve_pool_bounds() -> tuple[int, int]:
    """Визначити межі (min_size, max_size) пулу з'єднань для Vercel або Docker."""
    # 1. Для serverless Vercel Functions використовуємо мінімальний лінивий пул (0..4)
    if os.getenv("VERCEL", "").strip() == "1":
        return 0, 4
    # 2. Для локального Docker і dedicated-серверів зберігаємо стандартні межі (1..20)
    return 1, 20


def _build_connect_kwargs(database_url: str | None = None) -> dict[str, Any]:
    """Сформувати параметри підключення psycopg із таймаутами й трасуванням SQL."""
    # 1. Завжди вмикаємо BankTracingCursor для sql_count і slow SQL warning
    target_url = (
        bank_config.bank_settings.database_url if database_url is None else database_url
    )
    kwargs: dict[str, Any] = {
        "row_factory": dict_row,
        "cursor_factory": BankTracingCursor,
    }

    # 2. У Supavisor Transaction Mode вимикаємо prepared statements і startup -c flags
    if _is_transaction_pooler(target_url):
        kwargs["prepare_threshold"] = None
    else:
        kwargs["options"] = DB_SESSION_OPTIONS
    return kwargs


def _get_pool() -> _PoolProtocol:
    """Ліниво ініціалізувати та повернути пул з'єднань bank_db."""
    global _bank_pool
    if _bank_pool is not None:
        return _bank_pool

    with _pool_lock:
        if _bank_pool is not None:
            return _bank_pool
        target_url = bank_config.bank_settings.database_url
        conn_kwargs = _build_connect_kwargs(target_url)
        min_size, max_size = _resolve_pool_bounds()
        if _PsycopgConnectionPool is not None:
            # 1. Використовуємо офіційний psycopg_pool.ConnectionPool
            _bank_pool = _PsycopgConnectionPool(
                conninfo=target_url,
                min_size=min_size,
                max_size=max_size,
                open=True,
                kwargs=conn_kwargs,
            )
        else:
            # 2. Fallback для контейнерів без перезбірки образу (--no-build)
            _bank_pool = _FallbackConnectionPool(
                target_url,
                kwargs=conn_kwargs,
                max_size=max_size,
            )
        return _bank_pool


def close_bank_pool() -> None:
    """Коректно закрити пул з'єднань bank_db при зупинці сервісу або тестів."""
    global _bank_pool
    with _pool_lock:
        pool = _bank_pool
        _bank_pool = None
    if pool is not None:
        pool.close()


def get_bank_connection() -> _PooledConnection:
    """Отримати пулове з'єднання з ізольованою базою bank_db."""
    # 1. Дістаємо з'єднання з пулу й огортаємо у safe-менеджер транзакцій
    pool = _get_pool()
    conn = pool.getconn()
    return _PooledConnection(pool, conn)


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

SEED_DEV_CUSTOMER_USERS: tuple[tuple[str, str, str], ...] = (
    ("hmarasvatoslav@gmail.com", "Мицик Святослав", "bank2026"),
    ("client@corpusterrae.ua", "Ткач Олександр", "bank2026"),
    ("lowbalance@corpusterrae.ua", "Тестовий рахунок (малий залишок)", "bank2026"),
)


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


def _ensure_bank_constraints(cur: Any) -> None:
    """Ідемпотентно додати відсутні CHECK-обмеження через безпечний psycopg.sql."""
    # 1. Завантажуємо існуючі імена CHECK-обмежень у поточній схемі
    cur.execute("SELECT conname FROM pg_constraint WHERE contype = 'c'")
    existing = {row["conname"] for row in cur.fetchall()}

    # 2. Додаємо відсутні обмеження виключно через sql.SQL + sql.Identifier
    for table_name, conname, expr in BANK_DOMAIN_CONSTRAINTS:
        if conname in existing:
            continue
        stmt = sql.SQL("ALTER TABLE {} ADD CONSTRAINT {} CHECK ({})").format(
            sql.Identifier(table_name),
            sql.Identifier(conname),
            sql.SQL(expr),
        )
        cur.execute(stmt)


def _ensure_bank_user(
    cur: Any,
    *,
    email: str,
    full_name: str,
    plain_password: str,
    role: str,
) -> int:
    """Ідемпотентно створити користувача bank_users без повторного хешування."""
    # 1. Перевіряємо наявність користувача за нормалізованим email
    clean_email = email.strip().lower()
    cur.execute(
        "SELECT id FROM bank_users WHERE LOWER(email) = LOWER(%s)",
        (clean_email,),
    )
    existing = cur.fetchone()
    if existing is not None:
        return int(existing["id"])

    # 2. Хешуємо пароль через PBKDF2-HMAC-SHA256 (600k) лише при створенні
    cur.execute(
        """
        INSERT INTO bank_users (email, password_hash, full_name, role)
        VALUES (%s, %s, %s, %s)
        ON CONFLICT (email) DO NOTHING
        RETURNING id
        """,
        (clean_email, hash_password(plain_password), full_name, role),
    )
    inserted = cur.fetchone()
    if inserted is not None:
        return int(inserted["id"])

    cur.execute(
        "SELECT id FROM bank_users WHERE LOWER(email) = LOWER(%s)",
        (clean_email,),
    )
    return int(cur.fetchone()["id"])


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


def _seed_bank_entities(cur: Any) -> None:
    """Засіяти казначейство, мерчанта, користувачів bank_users і стартові картки."""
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

    # 5. Засіюємо адміністратора банку (у всіх середовищах)
    _ensure_bank_user(
        cur,
        email=bank_settings.bank_admin_email,
        full_name="CORPUS BANK Admin",
        plain_password=bank_settings.bank_admin_password,
        role="admin",
    )

    # 6. У не-production середовищі засіюємо dev-клієнтів і прив'язуємо accounts.user_id
    if bank_settings.app_env != "production":
        for email, full_name, dev_password in SEED_DEV_CUSTOMER_USERS:
            user_id = _ensure_bank_user(
                cur,
                email=email,
                full_name=full_name,
                plain_password=dev_password,
                role="customer",
            )
            cur.execute(
                """
                UPDATE accounts
                SET user_id = %s
                WHERE LOWER(owner_email) = LOWER(%s)
                  AND user_id IS NULL
                """,
                (user_id, email),
            )
