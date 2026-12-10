"""Структуроване логування, фільтр /health і ContextVar-трасування SQL CORPUS BANK."""

from __future__ import annotations

import json
import logging
import re
import threading
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

SERVICE_NAME = "corpus_bank"
SLOW_SQL_THRESHOLD_MS = 50.0
_HEALTH_PATH = "/api/v1/health"
_HEALTH_ACCESS_MSG_RE = re.compile(
    r'"(?:GET|HEAD)\s+/api/v1/health(?:\?[^"]*)?\s+HTTP/[0-9.]+"\s+200\b'
)
_HANDLER_MARKER = "_corpus_bank_log_handler"


@dataclass(slots=True)
class RequestSqlStats:
    """Потокобезпечні лічильники SQL-запитів у межах одного HTTP-запиту."""

    count: int = 0
    total_ms: float = 0.0
    suppress_sql_info: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def record(self, elapsed_ms: float) -> tuple[int, float]:
        """Додати виконаний SQL-запит до лічильників поточного HTTP-запиту."""
        with self._lock:
            self.count += 1
            self.total_ms += elapsed_ms
            return self.count, self.total_ms

    def snapshot(self) -> tuple[int, float]:
        """Повернути поточні значення кількості та сумарного часу SQL-запитів."""
        with self._lock:
            return self.count, self.total_ms


@dataclass(frozen=True, slots=True)
class RequestContextToken:
    """Токени скидання ContextVar і посилання на лічильники поточного запиту."""

    request_id_token: Token[str | None]
    sql_stats_token: Token[RequestSqlStats | None]
    stats: RequestSqlStats


_REQUEST_ID_VAR: ContextVar[str | None] = ContextVar("bank_request_id", default=None)
_SQL_STATS_VAR: ContextVar[RequestSqlStats | None] = ContextVar(
    "bank_sql_stats", default=None
)


def begin_request_context(
    request_id: str,
    *,
    suppress_sql_info: bool = False,
) -> RequestContextToken:
    """Ініціалізувати ContextVar запиту (X-Request-ID та лічильники SQL)."""
    # 1. Створюємо змінний контейнер статистики (видимий і з sync threadpool)
    stats = RequestSqlStats(suppress_sql_info=suppress_sql_info)
    req_token = _REQUEST_ID_VAR.set(request_id)
    stats_token = _SQL_STATS_VAR.set(stats)
    return RequestContextToken(
        request_id_token=req_token,
        sql_stats_token=stats_token,
        stats=stats,
    )


def end_request_context(token: RequestContextToken) -> tuple[int, float]:
    """Скинути ContextVar запиту й повернути підсумкові (sql_count, sql_total_ms)."""
    # 1. Знімаємо фінальний зріз SQL-метрик та відновлюємо попередній контекст
    sql_count, sql_total_ms = token.stats.snapshot()
    _REQUEST_ID_VAR.reset(token.request_id_token)
    _SQL_STATS_VAR.reset(token.sql_stats_token)
    return sql_count, sql_total_ms


def get_request_id() -> str | None:
    """Повернути X-Request-ID поточного HTTP-запиту або None поза запитом."""
    return _REQUEST_ID_VAR.get()


def get_request_sql_stats() -> tuple[int, float]:
    """Повернути поточні (sql_count, sql_total_ms) активного HTTP-запиту."""
    stats = _SQL_STATS_VAR.get()
    if stats is None:
        return 0, 0.0
    return stats.snapshot()


def is_sql_info_suppressed() -> bool:
    """Перевірити, чи приглушено INFO-логи SQL (наприклад, для /api/v1/health)."""
    stats = _SQL_STATS_VAR.get()
    return bool(stats is not None and stats.suppress_sql_info)


def record_sql_query(elapsed_ms: float) -> tuple[int, float]:
    """Зафіксувати один виконаний SQL-запит у лічильниках поточного контексту."""
    stats = _SQL_STATS_VAR.get()
    if stats is None:
        return 0, 0.0
    return stats.record(elapsed_ms)


class HealthCheckAccessFilter(logging.Filter):
    """Фільтр uvicorn.access, що приглушує лише успішні пінги GET /api/v1/health 200."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Повернути False для GET/HEAD /api/v1/health зі статусом 200, інакше True."""
        # 1. Перевіряємо структурований 5-кортеж uvicorn.access
        if isinstance(record.args, tuple) and len(record.args) >= 5:
            method = str(record.args[1]).upper()
            raw_path = str(record.args[2]).split("?", 1)[0]
            status = str(record.args[4]).strip()
            if (
                method in ("GET", "HEAD")
                and raw_path == _HEALTH_PATH
                and status == "200"
            ):
                return False

        # 2. Резервна перевірка вже відформатованого access-рядка
        message = record.getMessage()
        return not (
            _HEALTH_PATH in message
            and _HEALTH_ACCESS_MSG_RE.search(message) is not None
        )


class PrettyLogFormatter(logging.Formatter):
    """Читабельний консольний форматер логів CORPUS BANK із міткою часу."""

    def __init__(self) -> None:
        """Ініціалізувати формат рядка часу й повідомлення."""
        super().__init__(fmt="%(asctime)s %(message)s", datefmt="%H:%M:%S")


class JsonLogFormatter(logging.Formatter):
    """Структурований JSON-форматер логів CORPUS BANK для Docker/SIEM."""

    _EXTRA_FIELDS = (
        "request_id",
        "method",
        "path",
        "status_code",
        "elapsed_ms",
        "sql_count",
        "sql_ms",
    )

    def format(self, record: logging.LogRecord) -> str:
        """Серіалізувати запис журналу в один рядок JSON із UTC timestamp."""
        # 1. Збираємо базові поля події та активний request_id із контексту
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "service": SERVICE_NAME,
            "logger": record.name,
            "message": record.getMessage(),
        }
        req_id = getattr(record, "request_id", None) or get_request_id()
        if req_id:
            payload["request_id"] = req_id

        # 2. Додаємо структуровані метрики HTTP/SQL, якщо передані в extra
        for field_name in self._EXTRA_FIELDS:
            if field_name == "request_id":
                continue
            val = getattr(record, field_name, None)
            if val is not None:
                payload[field_name] = val

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, ensure_ascii=False)


def install_health_check_filter() -> HealthCheckAccessFilter:
    """Ідемпотентно підключити HealthCheckAccessFilter до логера uvicorn.access."""
    # 1. Не дублюємо фільтр при повторних викликах або hot-reload
    access_logger = logging.getLogger("uvicorn.access")
    for existing in access_logger.filters:
        if isinstance(existing, HealthCheckAccessFilter):
            return existing

    # 2. Реєструємо новий фільтр на uvicorn.access
    access_filter = HealthCheckAccessFilter()
    access_logger.addFilter(access_filter)
    return access_filter


def configure_logging(
    log_format: str = "pretty",
    *,
    level: int = logging.INFO,
) -> None:
    """Налаштувати формат логування CORPUS BANK (pretty|json) та фільтр /health."""
    # 1. Обираємо форматер відповідно до LOG_FORMAT (pretty або json)
    normalized = (log_format or "pretty").strip().lower()
    formatter: logging.Formatter = (
        JsonLogFormatter() if normalized == "json" else PrettyLogFormatter()
    )

    # 2. Налаштовуємо наш StreamHandler, не зачіпаючи зовнішні хендлери (напр. caplog)
    root_logger = logging.getLogger()
    if root_logger.level == logging.NOTSET or root_logger.level > level:
        root_logger.setLevel(level)

    own_handler: logging.Handler | None = None
    for handler in root_logger.handlers:
        if getattr(handler, _HANDLER_MARKER, False):
            own_handler = handler
            break

    if own_handler is None:
        own_handler = logging.StreamHandler()
        setattr(own_handler, _HANDLER_MARKER, True)
        root_logger.addHandler(own_handler)

    own_handler.setLevel(level)
    own_handler.setFormatter(formatter)

    # 3. Завжди активуємо приглушення шуму GET /api/v1/health 200 у uvicorn.access
    install_health_check_filter()
