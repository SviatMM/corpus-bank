"""Фоновий Transactional Outbox воркер CORPUS BANK (2-TX lease, backoff, DLQ)."""

import logging
import os
import signal
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from config import bank_settings
from db import close_bank_pool, get_bank_connection
from logging_setup import configure_logging, get_request_id
from service import send_signed_webhook_http

logger = logging.getLogger("corpus.bank.outbox_worker")
DEFAULT_HEARTBEAT_PATH = "/tmp/corpus-bank-outbox.heartbeat"
DEFAULT_MAX_ATTEMPTS = 10
_STOP_REQUESTED = False

DispatchFn = Callable[[dict[str, Any]], dict[str, Any]]


def _handle_stop_signal(_signum: int, _frame: object) -> None:
    """Коректно зупинити цикл Outbox-воркера при отриманні SIGTERM або SIGINT."""
    global _STOP_REQUESTED
    _STOP_REQUESTED = True


def write_heartbeat(path: str | Path | None = None) -> Path:
    """Записати поточний UNIX-timestamp у heartbeat-файл для Docker healthcheck."""
    # 1. Визначаємо цільовий шлях heartbeat-файлу з аргументу або змінної середовища
    target = Path(
        path
        if path is not None
        else os.getenv("BANK_OUTBOX_HEARTBEAT_PATH", DEFAULT_HEARTBEAT_PATH)
    )

    # 2. Записуємо мітку часу для моніторингу живості фонового процесу
    target.write_text(f"{time.time():.3f}\n", encoding="utf-8")
    return target


def _default_dispatch(job: dict[str, Any]) -> dict[str, Any]:
    """Надіслати подію Outbox через Timestamp-HMAC HTTP POST із X-Request-ID."""
    req_id = get_request_id() or f"outbox-{str(job['event_id'])[:12]}"
    return send_signed_webhook_http(
        event_id=job["event_id"],
        event_type=job["event_type"],
        target_url=job["target_url"],
        webhook_secret=job["webhook_secret"],
        payload=job["payload"],
        timeout=3.0,
        request_id=req_id,
    )


def relay_once(
    *,
    limit: int = 50,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    lease_seconds: int = 60,
    dispatch_fn: DispatchFn | None = None,
) -> dict[str, Any]:
    """Обробити один батч pending-подій bank_outbox_events за 2-TX lease патерном."""
    safe_limit = max(1, min(int(limit), 100))
    claimed_jobs: list[dict[str, Any]] = []
    claimed_ids: list[str] = []

    # 1. Коротка TX #1: захоплюємо готові події FOR UPDATE OF o SKIP LOCKED + lease
    with get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT o.id, o.aggregate_type, o.aggregate_id, o.event_type,
                   o.target_url, o.payload_json, o.attempts,
                   i.id AS invoice_id, m.webhook_secret
            FROM bank_outbox_events o
            LEFT JOIN invoices i
                ON o.aggregate_type = 'invoice' AND i.id::text = o.aggregate_id
            LEFT JOIN merchants m ON m.id = i.merchant_id
            WHERE o.status = 'pending'
              AND (o.next_retry_at IS NULL OR o.next_retry_at <= now())
            ORDER BY o.created_at ASC, o.id ASC
            LIMIT %s
            FOR UPDATE OF o SKIP LOCKED
            """,
            (safe_limit,),
        )
        rows = cur.fetchall()
        if not rows:
            return {
                "claimed": 0,
                "published": 0,
                "failed": 0,
                "dead_lettered": 0,
                "last_error": None,
            }

        for row in rows:
            event_id = str(row["id"])
            claimed_ids.append(event_id)
            claimed_jobs.append(
                {
                    "event_id": event_id,
                    "invoice_id": str(row["invoice_id"])
                    if row["invoice_id"] is not None
                    else None,
                    "event_type": row["event_type"],
                    "target_url": row["target_url"],
                    "webhook_secret": row["webhook_secret"]
                    or bank_settings.webhook_secret,
                    "payload": row["payload_json"]
                    if isinstance(row["payload_json"], dict)
                    else {},
                    "next_attempt": int(row["attempts"]) + 1,
                }
            )

        cur.execute(
            """
            UPDATE bank_outbox_events
            SET next_retry_at = now() + make_interval(secs => %s)
            WHERE id = ANY(%s::uuid[])
            """,
            (lease_seconds, claimed_ids),
        )

    # 2. Поза будь-якою транзакцією БД: доставляємо кожну подію незалежно
    sender = dispatch_fn or _default_dispatch
    outcomes: list[dict[str, Any]] = []
    last_error: str | None = None
    for job in claimed_jobs:
        try:
            res = sender(job)
            delivered = bool(res.get("delivered"))
            err_msg = None if delivered else str(res.get("error") or "Delivery failed")
            outcomes.append(
                {
                    "job": job,
                    "delivered": delivered,
                    "http_status": res.get("http_status"),
                    "signature": str(res.get("signature") or "sha256=outbox-worker"),
                    "response_body": str(res.get("response_body") or "")[:500],
                    "error": err_msg[:900] if err_msg else None,
                }
            )
            if not delivered and err_msg:
                last_error = err_msg[:300]
        except Exception as exc:  # noqa: BLE001
            err_msg = (str(exc).strip() or type(exc).__name__)[:900]
            last_error = err_msg[:300]
            outcomes.append(
                {
                    "job": job,
                    "delivered": False,
                    "http_status": 0,
                    "signature": "sha256=dispatch-error",
                    "response_body": err_msg[:500],
                    "error": err_msg,
                }
            )

    # 3. Коротка TX #2: фіксуємо аудит webhook_deliveries і published / backoff / DLQ
    published = 0
    failed = 0
    dead_lettered = 0
    safe_max_attempts = max(1, min(int(max_attempts), 20))

    with get_bank_connection() as conn, conn.cursor() as cur:
        for item in outcomes:
            job = item["job"]
            event_id = job["event_id"]
            if job["invoice_id"] is not None:
                audit_attempt = min(max(int(job["next_attempt"]), 1), 10)
                sig_val = item["signature"]
                if len(sig_val) < 10:
                    sig_val = "sha256=outbox-worker"
                cur.execute(
                    """
                    INSERT INTO webhook_deliveries (
                        invoice_id, event_type, target_url, signature,
                        http_status, attempts, response_body
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        job["invoice_id"],
                        job["event_type"],
                        job["target_url"],
                        sig_val[:160],
                        item["http_status"],
                        audit_attempt,
                        item["response_body"],
                    ),
                )

            if item["delivered"]:
                cur.execute(
                    """
                    UPDATE bank_outbox_events
                    SET status = 'published',
                        attempts = LEAST(20, attempts + 1),
                        published_at = now(),
                        next_retry_at = NULL,
                        last_error = NULL
                    WHERE id = %s::uuid
                      AND status = 'pending'
                    """,
                    (event_id,),
                )
                published += 1
            else:
                failed += 1
                cur.execute(
                    """
                    UPDATE bank_outbox_events
                    SET attempts = LEAST(20, attempts + 1),
                        last_error = %s,
                        status = CASE
                            WHEN attempts + 1 >= %s THEN 'failed'
                            ELSE 'pending'
                        END,
                        next_retry_at = CASE
                            WHEN attempts + 1 >= %s THEN NULL
                            ELSE now() + make_interval(
                                secs => LEAST(
                                    300,
                                    5 * POWER(2, LEAST(attempts, 6))::int
                                )
                            )
                        END
                    WHERE id = %s::uuid
                      AND status = 'pending'
                    RETURNING status
                    """,
                    (
                        item["error"] or "Delivery failed",
                        safe_max_attempts,
                        safe_max_attempts,
                        event_id,
                    ),
                )
                updated = cur.fetchone()
                if updated is not None and updated["status"] == "failed":
                    dead_lettered += 1

    return {
        "claimed": len(claimed_ids),
        "published": published,
        "failed": failed,
        "dead_lettered": dead_lettered,
        "last_error": last_error,
    }


def main() -> None:
    """Запустити безперервний цикл фонової доставки bank_outbox_events."""
    # 1. Налаштовуємо структуроване логування, сигнали завершення і стартовий heartbeat
    configure_logging(bank_settings.log_format)
    signal.signal(signal.SIGTERM, _handle_stop_signal)
    signal.signal(signal.SIGINT, _handle_stop_signal)

    poll_interval = float(os.getenv("BANK_OUTBOX_POLL_INTERVAL", "3.0"))
    backoff = poll_interval
    write_heartbeat()
    logger.info(
        "CORPUS BANK Outbox Worker запущено (інтервал %.1f с)...", poll_interval
    )

    try:
        # 2. Опитуємо bank_outbox_events з експоненційним backoff при збоях
        while not _STOP_REQUESTED:
            try:
                stats = relay_once(limit=50)
                write_heartbeat()
                if stats["published"] > 0:
                    logger.info(
                        "[BANK-OUTBOX] Доставлено %s/%s подій",
                        stats["published"],
                        stats["claimed"],
                    )
                if stats["dead_lettered"] > 0:
                    logger.error(
                        "[BANK-OUTBOX] Переведено в DLQ (failed): %s подій",
                        stats["dead_lettered"],
                    )
                if stats["failed"] > 0:
                    logger.warning(
                        "[BANK-OUTBOX] Помилка доставки (%s), пауза %.1f с",
                        stats["last_error"],
                        backoff,
                    )
                    time.sleep(backoff)
                    backoff = min(backoff * 2.0, 30.0)
                else:
                    backoff = poll_interval
                    if stats["claimed"] < 50:
                        time.sleep(poll_interval)
            except Exception as exc:  # noqa: BLE001
                logger.warning("[BANK-OUTBOX] Збій циклу опитування: %s", exc)
                time.sleep(backoff)
                backoff = min(backoff * 2.0, 30.0)
    finally:
        # 3. Коректно вивільняємо пул з'єднань bank_db
        close_bank_pool()
        logger.info("CORPUS BANK Outbox Worker коректно зупинено.")


if __name__ == "__main__":
    main()
