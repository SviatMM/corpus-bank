"""Юніт-тести логування, HealthCheckAccessFilter і статики CORPUS BANK."""

from __future__ import annotations

import asyncio
import contextvars
import json
import logging
from typing import Any

import pytest

from bank_api import app
from logging_setup import (
    HealthCheckAccessFilter,
    JsonLogFormatter,
    begin_request_context,
    end_request_context,
    get_request_id,
    get_request_sql_stats,
    install_health_check_filter,
    record_sql_query,
)


def _make_access_record(
    method: str,
    path: str,
    status: int,
    *,
    as_formatted_msg: bool = False,
) -> logging.LogRecord:
    """Створити синтетичний LogRecord формату uvicorn.access."""
    if as_formatted_msg:
        return logging.LogRecord(
            name="uvicorn.access",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg=f'127.0.0.1:54321 - "{method} {path} HTTP/1.1" {status}',
            args=(),
            exc_info=None,
        )
    return logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='%s - "%s %s HTTP/%s" %s',
        args=("127.0.0.1:54321", method, path, "1.1", status),
        exc_info=None,
    )


def test_health_check_access_filter_suppresses_200_and_keeps_errors_and_api() -> None:
    """HealthCheckAccessFilter глушить /api/v1/health 200, але лишає 503 і API."""
    flt = HealthCheckAccessFilter()

    # 1. Здорові GET/HEAD /api/v1/health 200 відфільтровуються в обох форматах запису
    assert flt.filter(_make_access_record("GET", "/api/v1/health", 200)) is False
    assert flt.filter(_make_access_record("HEAD", "/api/v1/health", 200)) is False
    assert (
        flt.filter(
            _make_access_record("GET", "/api/v1/health", 200, as_formatted_msg=True)
        )
        is False
    )

    # 2. Деградація /api/v1/health 503 та всі реальні API-запити зберігаються
    assert flt.filter(_make_access_record("GET", "/api/v1/health", 503)) is True
    assert (
        flt.filter(
            _make_access_record("GET", "/api/v1/health", 503, as_formatted_msg=True)
        )
        is True
    )
    assert flt.filter(_make_access_record("GET", "/api/v1/dashboard", 200)) is True
    assert flt.filter(_make_access_record("POST", "/api/v1/invoices", 201)) is True


def test_install_health_check_filter_is_idempotent() -> None:
    """Повторний виклик install_health_check_filter не дублює фільтр логера."""
    f1 = install_health_check_filter()
    f2 = install_health_check_filter()
    assert f1 is f2

    access_logger = logging.getLogger("uvicorn.access")
    matches = [
        f for f in access_logger.filters if isinstance(f, HealthCheckAccessFilter)
    ]
    assert len(matches) == 1


def test_request_context_tracks_sql_across_copied_thread_context() -> None:
    """ContextVar запиту зберігає sql_count/sql_total_ms із worker-потоку."""
    # 1. Стартуємо контекст і симулюємо sync-обробник у скопійованому контексті
    token = begin_request_context("req-bank-ctx-01")
    try:
        copied = contextvars.copy_context()

        def _worker_queries() -> str | None:
            record_sql_query(3.2)
            record_sql_query(4.8)
            return get_request_id()

        worker_rid = copied.run(_worker_queries)
        assert worker_rid == "req-bank-ctx-01"
        count, total_ms = get_request_sql_stats()
        assert count == 2
        assert total_ms == pytest.approx(8.0)
    finally:
        final_count, final_ms = end_request_context(token)

    # 2. Після end_request_context метрики повертаються й контекст чисто скинуто
    assert final_count == 2
    assert final_ms == pytest.approx(8.0)
    assert get_request_id() is None
    assert get_request_sql_stats() == (0, 0.0)


def test_json_log_formatter_emits_valid_structured_json() -> None:
    """JsonLogFormatter серіалізує запис із service, request_id та HTTP/SQL полями."""
    formatter = JsonLogFormatter()
    token = begin_request_context("json-trace-99")
    try:
        record = logging.LogRecord(
            name="corpus.bank.http",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="[BANK HTTP] [req=%s] GET /api/v1/dashboard -> 200",
            args=("json-trace-99",),
            exc_info=None,
        )
        record.method = "GET"
        record.path = "/api/v1/dashboard"
        record.status_code = 200
        record.elapsed_ms = 11.4
        record.sql_count = 3
        record.sql_ms = 2.7

        parsed = json.loads(formatter.format(record))
        assert parsed["service"] == "corpus_bank"
        assert parsed["level"] == "INFO"
        assert parsed["request_id"] == "json-trace-99"
        assert parsed["method"] == "GET"
        assert parsed["sql_count"] == 3
        assert parsed["sql_ms"] == 2.7
    finally:
        end_request_context(token)


def _asgi_get_raw(path: str) -> tuple[int, str, dict[str, str]]:
    """Виконати GET через ASGI для перевірки HTML/CSS/JS статики та заголовків CSP."""
    status_code = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def _run() -> None:
        nonlocal status_code
        scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("latin-1"),
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 51000),
            "server": ("127.0.0.1", 8101),
        }
        sent = False
        done = asyncio.Event()

        async def receive() -> dict[str, Any]:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": b"", "more_body": False}
            await done.wait()
            return {"type": "http.disconnect"}

        async def send(msg: dict[str, Any]) -> None:
            nonlocal status_code
            if msg["type"] == "http.response.start":
                status_code = int(msg["status"])
                for k, v in msg.get("headers", []):
                    resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))
                if not msg.get("more_body", False):
                    done.set()

        await app(scope, receive, send)

    asyncio.run(_run())
    return status_code, b"".join(chunks).decode("utf-8", errors="replace"), resp_headers


def test_design_system_static_assets_and_csp_fonts_served_200() -> None:
    """tokens.css, icons.js і HTML-оболонки віддаються 200 OK із Google Fonts CSP."""
    # 1. Перевіряємо tokens.css та icons.js
    st_tok, tok_body, _ = _asgi_get_raw("/static/tokens.css")
    assert st_tok == 200
    assert "--bg-canvas: #121110;" in tok_body
    assert '[data-theme="light"]' in tok_body

    st_ico, ico_body, _ = _asgi_get_raw("/static/icons.js")
    assert st_ico == 200
    assert "export function createIcon" in ico_body
    assert "createElementNS" in ico_body

    st_css, css_body, _ = _asgi_get_raw("/static/bank.css")
    assert st_css == 200
    assert "var(--bg-canvas)" in css_body

    st_js, js_body, _ = _asgi_get_raw("/static/bank.js")
    assert st_js == 200
    assert "corpus_bank_theme" in js_body

    # 2. Перевіряємо HTML-оболонки з CENERE Dark default і Google Fonts CSP
    st_idx, idx_body, idx_headers = _asgi_get_raw("/")
    assert st_idx == 200
    assert 'data-theme="dark"' in idx_body
    assert "/static/tokens.css" in idx_body
    csp = idx_headers.get("content-security-policy", "")
    assert "https://fonts.googleapis.com" in csp
    assert "https://fonts.gstatic.com" in csp

    st_pay, pay_body, _ = _asgi_get_raw("/pay/demo-invoice")
    assert st_pay == 200
    assert 'data-theme="dark"' in pay_body
    assert "/static/tokens.css" in pay_body


def test_sanitize_sql_for_log_redacts_literals_and_passwords() -> None:
    """_sanitize_sql_for_log ніколи не виводить паролі з sql.Literal або DDL."""
    from psycopg import sql

    from db import _sanitize_sql_for_log

    # 1. Composed із sql.Literal (як у ALTER ROLE ... WITH PASSWORD)
    composed = sql.SQL("ALTER ROLE {} WITH PASSWORD {}").format(
        sql.Identifier("bank_app"),
        sql.Literal("MY_PROD_SECRET_999)"),
    )
    sanitized_composed = _sanitize_sql_for_log(composed)
    assert "MY_PROD_SECRET_999" not in sanitized_composed
    assert "[REDACTED]" in sanitized_composed

    # 2. Звичайний рядок DDL із PASSWORD '...'
    ddl = "CREATE ROLE bank_app LOGIN PASSWORD 'super_secret_pw';"
    sanitized_ddl = _sanitize_sql_for_log(ddl)
    assert "super_secret_pw" not in sanitized_ddl
    assert "PASSWORD '[REDACTED]'" in sanitized_ddl
