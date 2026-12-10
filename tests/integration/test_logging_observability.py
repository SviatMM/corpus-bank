"""Інтеграційні тести структурованого логування HTTP/SQL та X-Request-ID вебхуків."""

from __future__ import annotations

import logging
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from conftest import BankTestSandbox, asgi_request

import config as bank_config
import db as bank_db
from logging_setup import begin_request_context, end_request_context
from service import send_signed_webhook_http


def test_http_log_includes_real_sql_metrics_and_suppresses_health_noise(
    bank_sandbox: BankTestSandbox,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """API-запит пише [BANK HTTP] із sql=N | X.Xms, а /api/v1/health 200 не шумить."""
    # 1. Готуємо ізольованого користувача та вмикаємо LOG_HTTP і LOG_SQL
    user = bank_sandbox.create_user(role="customer", full_name="Тест Логування")
    log_settings = bank_config.BankSettings(
        app_env=bank_config.bank_settings.app_env,
        database_url=bank_config.bank_settings.database_url,
        merchant_api_key=bank_config.bank_settings.merchant_api_key,
        webhook_secret=bank_config.bank_settings.webhook_secret,
        store_webhook_url=bank_config.bank_settings.store_webhook_url,
        public_bank_url=bank_config.bank_settings.public_bank_url,
        store_public_url=bank_config.bank_settings.store_public_url,
        log_sql=True,
        skip_startup_ddl=bank_config.bank_settings.skip_startup_ddl,
        bank_admin_email=bank_config.bank_settings.bank_admin_email,
        bank_admin_password=bank_config.bank_settings.bank_admin_password,
        allowed_return_hosts=bank_config.bank_settings.allowed_return_hosts,
        log_http=True,
        log_format="pretty",
    )
    monkeypatch.setattr(bank_config, "bank_settings", log_settings)

    # 2. Переконуємося, що здоровий /api/v1/health не спамить у http/sql INFO-логи
    with caplog.at_level(logging.INFO):
        st_health, body_health, _ = asgi_request(
            "GET", "/api/v1/health", headers={"X-Request-ID": "health-quiet-01"}
        )
    assert st_health == 200
    assert body_health["status"] == "ok"
    assert not any("health-quiet-01" in rec.message for rec in caplog.records)

    # 3. Реальний запит /api/v1/auth/login виконує SQL і фіксує sql>=1 у [BANK HTTP]
    caplog.clear()
    trace_id = "bank-sql-metrics-77"
    with caplog.at_level(logging.INFO, logger="corpus.bank.http"):
        st_login, _, resp_headers = asgi_request(
            "POST",
            "/api/v1/auth/login",
            headers={"X-Request-ID": trace_id},
            payload={"email": user["email"], "password": user["password"]},
        )
    assert st_login == 200
    assert resp_headers.get("x-request-id") == [trace_id]

    http_lines = [
        rec.message for rec in caplog.records if rec.name == "corpus.bank.http"
    ]
    assert len(http_lines) == 1
    match = re.search(
        r"\[BANK HTTP\] \[req=bank-sql-metrics-77\] POST /api/v1/auth/login -> 200 "
        r"\([0-9.]+ms \| sql=(\d+) \| [0-9.]+ms\)",
        http_lines[0],
    )
    assert match is not None, f"Неочікуваний формат HTTP-логу: {http_lines[0]}"
    assert int(match.group(1)) >= 1


def test_slow_sql_query_emits_warning_even_when_log_sql_disabled(
    bank_db_ready: None,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Повільний SQL > 50ms завжди пише WARNING, навіть при LOG_SQL=0."""
    _ = bank_db_ready
    quiet_sql_settings = bank_config.BankSettings(
        app_env=bank_config.bank_settings.app_env,
        database_url=bank_config.bank_settings.database_url,
        merchant_api_key=bank_config.bank_settings.merchant_api_key,
        webhook_secret=bank_config.bank_settings.webhook_secret,
        store_webhook_url=bank_config.bank_settings.store_webhook_url,
        public_bank_url=bank_config.bank_settings.public_bank_url,
        store_public_url=bank_config.bank_settings.store_public_url,
        log_sql=False,
        skip_startup_ddl=bank_config.bank_settings.skip_startup_ddl,
        bank_admin_email=bank_config.bank_settings.bank_admin_email,
        bank_admin_password=bank_config.bank_settings.bank_admin_password,
        allowed_return_hosts=bank_config.bank_settings.allowed_return_hosts,
        log_http=True,
    )
    monkeypatch.setattr(bank_config, "bank_settings", quiet_sql_settings)

    token = begin_request_context("slow-sql-trace-1")
    try:
        with (
            caplog.at_level(logging.WARNING, logger="corpus.bank.sql"),
            bank_db.get_bank_connection() as conn,
            conn.cursor() as cur,
        ):
            cur.execute("SELECT pg_sleep(0.06)")
    finally:
        sql_count, sql_ms = end_request_context(token)

    assert sql_count == 1
    assert sql_ms >= 50.0
    assert any(
        rec.levelno == logging.WARNING
        and "[BANK SLOW SQL]" in rec.message
        and "slow-sql-trace-1" in rec.message
        for rec in caplog.records
    )


def test_outbound_webhook_propagates_context_x_request_id() -> None:
    """Вихідний вебхук Bank -> Store автоматично прокидає поточний X-Request-ID."""
    captured: dict[str, Any] = {}

    class _CaptureHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            captured["x_request_id"] = self.headers.get("X-Request-ID")
            captured["event_id"] = self.headers.get("X-Corpus-Bank-Event-Id")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, _format: str, *_args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _CaptureHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        token = begin_request_context("store-bank-e2e-trace")
        try:
            outcome = send_signed_webhook_http(
                event_id="evt-trace-001",
                event_type="invoice.paid",
                target_url=f"http://127.0.0.1:{port}/webhook",
                webhook_secret="cb_whsec_test_secret_123456",
                payload={"event": "invoice.paid", "order_id": 172},
                timeout=3.0,
            )
        finally:
            end_request_context(token)
    finally:
        server.shutdown()
        server.server_close()

    assert outcome["delivered"] is True
    assert captured["x_request_id"] == "store-bank-e2e-trace"
    assert captured["event_id"] == "evt-trace-001"
