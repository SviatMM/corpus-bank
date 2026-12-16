"""Інтеграційні та конкурентні тести Sprint 2 CORPUS BANK (Auth, Ledger, Outbox)."""

import asyncio
import json
import secrets
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from conftest import BankTestSandbox, asgi_request, extract_cookie

import bank_api
import config as bank_config
import db as bank_db
import outbox_worker
import service as bank_service
from crypto import verify_timestamped_webhook_signature

STATIC_DIR = Path(__file__).resolve().parents[2] / "src" / "static"


def _login_user_token(email: str, password: str) -> tuple[str, str]:
    """Виконати HTTP login і повернути пару (access_token, cookie_token)."""
    status, data, headers = asgi_request(
        "POST",
        "/api/v1/auth/login",
        payload={"email": email, "password": password},
    )
    assert status == 200, data
    cookie_val = extract_cookie(headers)
    assert cookie_val == data["access_token"]
    return data["access_token"], cookie_val


def test_closed_perimeter_rejects_anonymous_401(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Анонімні запити на всі захищені маршрути банку повертають 401."""
    # 1. Готуємо реальні id інвойсу, рахунку та картки для перевірки периметра
    user = bank_sandbox.create_user()
    acc = bank_sandbox.create_account_and_card(
        user_id=user["id"],
        email=user["email"],
        owner_name=user["full_name"],
    )
    merchant = bank_sandbox.create_merchant()
    inv = bank_service.create_invoice(
        merchant_api_key=merchant["api_key"],
        external_order_id="ANON-1",
        idempotency_key=f"anon-{secrets.token_hex(6)}",
        amount=Decimal("250.00"),
        description="Тест закритого периметра",
        customer_email=user["email"],
        return_url="http://127.0.0.1:8000",
    )
    bank_sandbox.invoice_ids.append(inv["invoice_id"])

    # 2. Кожен захищений маршрут без токена/ключа повертає 401
    checks = [
        ("GET", "/api/v1/auth/me", None),
        ("GET", "/api/v1/dashboard", None),
        ("GET", f"/api/v1/invoices/{inv['invoice_id']}", None),
        (
            "POST",
            f"/api/v1/invoices/{inv['invoice_id']}/pay",
            {"card_id": acc["card_id"]},
        ),
        ("POST", f"/api/v1/accounts/{acc['account_id']}/topup", {"amount": 500}),
        ("PATCH", f"/api/v1/cards/{acc['card_id']}/freeze", {"is_frozen": True}),
        ("GET", "/api/v1/events/recent", None),
    ]
    for method, path, payload in checks:
        status, _data, _headers = asgi_request(method, path, payload=payload)
        assert status == 401, f"Очікували 401 на {method} {path}, отримали {status}"


def test_login_cookie_auth_me_and_logout_revocation(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Вхід видає HttpOnly cookie, /auth/me приймає Bearer/cookie, logout відкликає."""
    user = bank_sandbox.create_user(role="customer", full_name="Марія Тест")

    # 1. Логінимось і перевіряємо атрибути HttpOnly + SameSite=lax у Set-Cookie
    status, data, headers = asgi_request(
        "POST",
        "/api/v1/auth/login",
        payload={"email": user["email"], "password": user["password"]},
    )
    assert status == 200
    assert data["user"]["email"] == user["email"]
    set_cookie_raw = " ".join(headers.get("set-cookie", [])).lower()
    assert "corpus_bank_session=" in set_cookie_raw
    assert "httponly" in set_cookie_raw
    assert "samesite=lax" in set_cookie_raw

    token = data["access_token"]
    cookie_token = extract_cookie(headers)
    assert cookie_token == token

    # 2. /auth/me працює як із Bearer-заголовком, так і з HttpOnly cookie
    st_bearer, me_bearer, _ = asgi_request(
        "GET", "/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}
    )
    assert st_bearer == 200
    assert me_bearer["user"]["id"] == user["id"]

    st_cookie, me_cookie, _ = asgi_request(
        "GET", "/api/v1/auth/me", cookies={"corpus_bank_session": cookie_token}
    )
    assert st_cookie == 200
    assert me_cookie["user"]["email"] == user["email"]

    # 3. Logout відкликає сесію в bank_sessions, повторний запит -> 401
    st_out, out_body, _ = asgi_request(
        "POST",
        "/api/v1/auth/logout",
        cookies={"corpus_bank_session": cookie_token},
    )
    assert st_out == 200
    assert out_body["ok"] is True

    st_after, _, _ = asgi_request(
        "GET", "/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}
    )
    assert st_after == 401


def test_login_lockout_after_five_failed_attempts(
    bank_sandbox: BankTestSandbox,
) -> None:
    """5 невдалих спроб блокують акаунт на 15 хв (429), невідомий email -> 401."""
    user = bank_sandbox.create_user(password="ValidSecret!2026")

    # 1. Невідомий email відпрацьовує dummy PBKDF2 та повертає 401
    st_unknown, _, _ = asgi_request(
        "POST",
        "/api/v1/auth/login",
        payload={"email": "nobody_here@corpusbank.test", "password": "wrong"},
    )
    assert st_unknown == 401

    # 2. П'ять невдалих паролів підряд інкрементують лічильник і ставлять lockout
    for _ in range(5):
        st_bad, _, _ = asgi_request(
            "POST",
            "/api/v1/auth/login",
            payload={"email": user["email"], "password": "wrong-password"},
        )
        assert st_bad == 401

    with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT failed_login_attempts, locked_until FROM bank_users WHERE id = %s",
            (user["id"],),
        )
        row = cur.fetchone()
    assert row["failed_login_attempts"] == 5
    assert row["locked_until"] is not None

    # 3. Шоста спроба навіть із ПРАВИЛЬНИМ паролем блокується (429)
    st_locked, _, _ = asgi_request(
        "POST",
        "/api/v1/auth/login",
        payload={"email": user["email"], "password": user["password"]},
    )
    assert st_locked == 429


def test_bola_idor_foreign_card_pay_freeze_and_customer_topup_403(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Клієнт не бачить і не може платити/заморожувати чужу картку або робити topup."""
    # 1. Створюємо двох клієнтів із власними картками та інвойс
    user_a = bank_sandbox.create_user(full_name="Клієнт А")
    user_b = bank_sandbox.create_user(full_name="Клієнт Б")
    acc_a = bank_sandbox.create_account_and_card(
        user_id=user_a["id"],
        email=user_a["email"],
        owner_name=user_a["full_name"],
        balance=Decimal("5000.00"),
    )
    acc_b = bank_sandbox.create_account_and_card(
        user_id=user_b["id"],
        email=user_b["email"],
        owner_name=user_b["full_name"],
        balance=Decimal("5000.00"),
    )
    merchant = bank_sandbox.create_merchant()
    inv = bank_service.create_invoice(
        merchant_api_key=merchant["api_key"],
        external_order_id="IDOR-1",
        idempotency_key=f"idor-{secrets.token_hex(6)}",
        amount=Decimal("400.00"),
        description="Тест BOLA/IDOR",
        customer_email=user_b["email"],
        return_url="http://127.0.0.1:8000",
    )
    bank_sandbox.invoice_ids.append(inv["invoice_id"])

    token_a, _ = _login_user_token(user_a["email"], user_a["password"])
    auth_a = {"Authorization": f"Bearer {token_a}"}

    # 2. GET /invoices/{id} повертає клієнту А виключно його картку (нуль чужих карток)
    st_inv, inv_data, _ = asgi_request(
        "GET", f"/api/v1/invoices/{inv['invoice_id']}", headers=auth_a
    )
    assert st_inv == 200
    returned_card_ids = [c["card_id"] for c in inv_data["cards"]]
    assert returned_card_ids == [acc_a["card_id"]]
    assert acc_b["card_id"] not in returned_card_ids

    # 3. Оплата чужою карткою, заморозка чужої картки, topup та events -> 403
    st_pay, _, _ = asgi_request(
        "POST",
        f"/api/v1/invoices/{inv['invoice_id']}/pay",
        headers=auth_a,
        payload={"card_id": acc_b["card_id"]},
    )
    assert st_pay == 403

    st_freeze_b, _, _ = asgi_request(
        "PATCH",
        f"/api/v1/cards/{acc_b['card_id']}/freeze",
        headers=auth_a,
        payload={"is_frozen": True},
    )
    assert st_freeze_b == 403

    st_topup, _, _ = asgi_request(
        "POST",
        f"/api/v1/accounts/{acc_a['account_id']}/topup",
        headers=auth_a,
        payload={"amount": 1000},
    )
    assert st_topup == 403

    st_events, _, _ = asgi_request("GET", "/api/v1/events/recent", headers=auth_a)
    assert st_events == 403

    # 4. Власну картку клієнт А може заморожувати (200)
    st_freeze_a, freeze_data, _ = asgi_request(
        "PATCH",
        f"/api/v1/cards/{acc_a['card_id']}/freeze",
        headers=auth_a,
        payload={"is_frozen": True},
    )
    assert st_freeze_a == 200
    assert freeze_data["is_frozen"] is True


def test_customer_dashboard_scoping_and_admin_full_view(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Клієнт бачить лише власні рахунки/проводки без вебхуків, admin — повний огляд."""
    cust_a = bank_sandbox.create_user(role="customer", full_name="Власник А")
    cust_b = bank_sandbox.create_user(role="customer", full_name="Власник Б")
    admin = bank_sandbox.create_user(role="admin", full_name="Банк Адмін")

    acc_a = bank_sandbox.create_account_and_card(
        user_id=cust_a["id"],
        email=cust_a["email"],
        owner_name=cust_a["full_name"],
        balance=Decimal("2000.00"),
    )
    acc_b = bank_sandbox.create_account_and_card(
        user_id=cust_b["id"],
        email=cust_b["email"],
        owner_name=cust_b["full_name"],
        balance=Decimal("3000.00"),
    )

    tok_a, _ = _login_user_token(cust_a["email"], cust_a["password"])
    st_a, dash_a, _ = asgi_request(
        "GET", "/api/v1/dashboard", headers={"Authorization": f"Bearer {tok_a}"}
    )
    assert st_a == 200
    assert dash_a["scope"] == "customer"
    assert [a["id"] for a in dash_a["accounts"]] == [acc_a["account_id"]]
    assert dash_a["webhooks"] == []
    assert all(e["owner_name"] == cust_a["full_name"] for e in dash_a["ledger"])

    tok_adm, _ = _login_user_token(admin["email"], admin["password"])
    st_adm, dash_adm, _ = asgi_request(
        "GET", "/api/v1/dashboard", headers={"Authorization": f"Bearer {tok_adm}"}
    )
    assert st_adm == 200
    assert dash_adm["scope"] == "admin"
    adm_acc_ids = {a["id"] for a in dash_adm["accounts"]}
    assert acc_a["account_id"] in adm_acc_ids
    assert acc_b["account_id"] in adm_acc_ids

    st_ev, ev_data, _ = asgi_request(
        "GET",
        "/api/v1/events/recent?latest_only=true",
        headers={"Authorization": f"Bearer {tok_adm}"},
    )
    assert st_ev == 200
    assert "latest_id" in ev_data


def test_merchant_key_dashboard_reconciliation_zero_customer_pii(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Дашборд за X-Merchant-Key повертає лише звірку мерчанта без клієнтських PII."""
    user = bank_sandbox.create_user(full_name="Приватний Клієнт PII")
    acc = bank_sandbox.create_account_and_card(
        user_id=user["id"],
        email=user["email"],
        owner_name=user["full_name"],
        balance=Decimal("5000.00"),
    )
    merchant = bank_sandbox.create_merchant()
    inv = bank_service.create_invoice(
        merchant_api_key=merchant["api_key"],
        external_order_id="REC-101",
        idempotency_key=f"rec-{secrets.token_hex(6)}",
        amount=Decimal("750.00"),
        description="Оплата для звірки",
        customer_email=user["email"],
        return_url="http://127.0.0.1:8000",
    )
    bank_sandbox.invoice_ids.append(inv["invoice_id"])
    bank_service.pay_invoice(inv["invoice_id"], acc["card_id"], current_user=user)

    # 1. Валідний X-Merchant-Key бачить лише свій settlement-рахунок і свої інвойси
    st_ok, dash, _ = asgi_request(
        "GET",
        "/api/v1/dashboard?limit=10",
        headers={"X-Merchant-Key": merchant["api_key"]},
    )
    assert st_ok == 200
    assert dash["scope"] == "merchant"
    assert [a["id"] for a in dash["accounts"]] == [merchant["settlement_account_id"]]
    assert len(dash["invoices"]) == 1
    assert dash["invoices"][0]["invoice_id"] == inv["invoice_id"]
    assert dash["invoices"][0]["payer_name"] is None
    assert dash["ledger"] == []
    assert dash["ledger_checksum"] == 0.0
    assert len(dash["webhooks"]) == 1

    # 2. Перевіряємо повну відсутність email та ПІБ клієнта у всій відповіді мерчанта
    serialized = json.dumps(dash, ensure_ascii=False)
    assert user["email"] not in serialized
    assert user["full_name"] not in serialized

    # 3. Невалідний X-Merchant-Key -> 401
    st_bad, _, _ = asgi_request(
        "GET", "/api/v1/dashboard", headers={"X-Merchant-Key": "invalid_key_000"}
    )
    assert st_bad == 401


def test_double_entry_ledger_zero_sum_across_topup_pay_partial_and_full_refund(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Інваріант подвійної бухгалтерії SUM(signed_amount) == 0 діє на всіх етапах."""
    admin = bank_sandbox.create_user(role="admin", full_name="Адмін Емісії")
    customer = bank_sandbox.create_user(role="customer", full_name="Покупець Ledger")
    acc = bank_sandbox.create_account_and_card(
        user_id=customer["id"],
        email=customer["email"],
        owner_name=customer["full_name"],
        balance=Decimal("1000.00"),
    )
    merchant = bank_sandbox.create_merchant()

    # 1. Topup (+2500.00 -> 3500.00)
    topup_res = bank_service.topup_account(
        acc["account_id"], Decimal("2500.00"), current_user=admin
    )
    bank_sandbox.tx_group_ids.append(topup_res["tx_group_id"])
    assert topup_res["balance_after"] == 3500.0

    # 2. Pay (-1200.00 -> 2300.00)
    inv = bank_service.create_invoice(
        merchant_api_key=merchant["api_key"],
        external_order_id="LEDGER-1",
        idempotency_key=f"ledger-{secrets.token_hex(6)}",
        amount=Decimal("1200.00"),
        description="Повна перевірка ledger",
        customer_email=customer["email"],
        return_url="http://127.0.0.1:8000",
    )
    bank_sandbox.invoice_ids.append(inv["invoice_id"])
    paid = bank_service.pay_invoice(
        inv["invoice_id"], acc["card_id"], current_user=customer
    )
    assert paid["balance_after"] == 2300.0

    # 3. Partial refund (+500.00 -> 2800.00) + final refund (+700.00 -> 3500.00)
    ref1 = bank_service.refund_invoice(
        merchant_api_key=merchant["api_key"],
        invoice_id=inv["invoice_id"],
        amount=Decimal("500.00"),
        idempotency_key=f"ref1-{secrets.token_hex(4)}",
        reason="Часткове повернення",
    )
    assert ref1["customer_balance_after"] == 2800.0

    ref2 = bank_service.refund_invoice(
        merchant_api_key=merchant["api_key"],
        invoice_id=inv["invoice_id"],
        amount=Decimal("700.00"),
        idempotency_key=f"ref2-{secrets.token_hex(4)}",
        reason="Залишкове повернення",
    )
    assert ref2["customer_balance_after"] == 3500.0

    # 4. Перевіряємо глобальну суму та суму кожної tx_group_id == Decimal("0.00")
    with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT COALESCE(SUM(signed_amount), 0) AS total FROM ledger_entries"
        )
        assert Decimal(str(cur.fetchone()["total"])) == Decimal("0.00")
        cur.execute(
            """
            SELECT tx_group_id, SUM(signed_amount) AS grp_sum
            FROM ledger_entries
            GROUP BY tx_group_id
            HAVING SUM(signed_amount) <> 0
            """
        )
        assert cur.fetchall() == []


def test_concurrent_idempotent_create_invoice_barrier(
    bank_sandbox: BankTestSandbox,
) -> None:
    """6 паралельних запитів із однаковим Idempotency-Key створюють рівно 1 інвойс."""
    merchant = bank_sandbox.create_merchant()
    shared_key = f"race-idem-{secrets.token_hex(6)}"
    workers = 6
    barrier = threading.Barrier(workers)

    def _call(_idx: int) -> str:
        barrier.wait()
        res = bank_service.create_invoice(
            merchant_api_key=merchant["api_key"],
            external_order_id="CONC-CREATE-1",
            idempotency_key=shared_key,
            amount=Decimal("999.50"),
            description="Конкурентне створення",
            customer_email="race@corpusbank.test",
            return_url="http://127.0.0.1:8000",
        )
        return str(res["invoice_id"])

    with ThreadPoolExecutor(max_workers=workers) as executor:
        invoice_ids = list(executor.map(_call, range(workers)))

    unique_ids = set(invoice_ids)
    assert len(unique_ids) == 1
    inv_id = next(iter(unique_ids))
    bank_sandbox.invoice_ids.append(inv_id)

    with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM invoices
            WHERE merchant_id = %s AND idempotency_key = %s
            """,
            (merchant["id"], shared_key),
        )
        assert int(cur.fetchone()["cnt"]) == 1


def test_concurrent_pay_invoice_double_spend_barrier(
    bank_sandbox: BankTestSandbox,
) -> None:
    """5 паралельних оплат одного інвойсу: рівно 1 успішна, 4 отримують 409."""
    customer = bank_sandbox.create_user(full_name="Double Spend User")
    acc = bank_sandbox.create_account_and_card(
        user_id=customer["id"],
        email=customer["email"],
        owner_name=customer["full_name"],
        balance=Decimal("5000.00"),
    )
    merchant = bank_sandbox.create_merchant()
    inv = bank_service.create_invoice(
        merchant_api_key=merchant["api_key"],
        external_order_id="DOUBLE-SPEND-1",
        idempotency_key=f"ds-{secrets.token_hex(6)}",
        amount=Decimal("1500.00"),
        description="Захист від подвійного списання",
        customer_email=customer["email"],
        return_url="http://127.0.0.1:8000",
    )
    bank_sandbox.invoice_ids.append(inv["invoice_id"])

    workers = 5
    barrier = threading.Barrier(workers)

    def _attempt(_idx: int) -> tuple[str, int]:
        barrier.wait()
        try:
            res = bank_service.pay_invoice(
                inv["invoice_id"], acc["card_id"], current_user=customer
            )
            return res["status"], 200
        except bank_service.BankError as exc:
            return "error", exc.status_code

    with ThreadPoolExecutor(max_workers=workers) as executor:
        outcomes = list(executor.map(_attempt, range(workers)))

    successes = [o for o in outcomes if o == ("paid", 200)]
    conflicts = [o for o in outcomes if o == ("error", 409)]
    assert len(successes) == 1
    assert len(conflicts) == workers - 1

    with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT balance FROM accounts WHERE id = %s", (acc["account_id"],))
        assert Decimal(str(cur.fetchone()["balance"])) == Decimal("3500.00")


def test_concurrent_pay_vs_freeze_card_race_barrier(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Гонка pay_invoice vs toggle_card_freeze завжди дає узгоджений баланс і статус."""
    customer = bank_sandbox.create_user(full_name="Freeze Race User")
    acc = bank_sandbox.create_account_and_card(
        user_id=customer["id"],
        email=customer["email"],
        owner_name=customer["full_name"],
        balance=Decimal("3000.00"),
    )
    merchant = bank_sandbox.create_merchant()
    expected_balance = Decimal("3000.00")

    for round_idx in range(5):
        # Розморожуємо картку перед кожним раундом гонки
        bank_service.toggle_card_freeze(acc["card_id"], False, current_user=customer)
        inv = bank_service.create_invoice(
            merchant_api_key=merchant["api_key"],
            external_order_id=f"RACE-FRZ-{round_idx}",
            idempotency_key=f"frz-{round_idx}-{secrets.token_hex(5)}",
            amount=Decimal("200.00"),
            description="Гонка заморозки й оплати",
            customer_email=customer["email"],
            return_url="http://127.0.0.1:8000",
        )
        bank_sandbox.invoice_ids.append(inv["invoice_id"])

        barrier = threading.Barrier(2)

        def _run_pay(
            inv_id: str = inv["invoice_id"],
            sync_barrier: threading.Barrier = barrier,
        ) -> tuple[str, int]:
            sync_barrier.wait()
            try:
                bank_service.pay_invoice(inv_id, acc["card_id"], current_user=customer)
                return "paid", 200
            except bank_service.BankError as exc:
                return "declined", exc.status_code

        def _run_freeze(sync_barrier: threading.Barrier = barrier) -> bool:
            sync_barrier.wait()
            res = bank_service.toggle_card_freeze(
                acc["card_id"], True, current_user=customer
            )
            return bool(res["is_frozen"])

        with ThreadPoolExecutor(max_workers=2) as executor:
            f_pay = executor.submit(_run_pay)
            f_frz = executor.submit(_run_freeze)
            pay_outcome, pay_code = f_pay.result()
            assert f_frz.result() is True

        if pay_outcome == "paid":
            assert pay_code == 200
            expected_balance -= Decimal("200.00")
        else:
            assert pay_code == 402

        with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT balance FROM accounts WHERE id = %s", (acc["account_id"],)
            )
            actual_bal = Decimal(str(cur.fetchone()["balance"]))
            cur.execute(
                "SELECT status FROM invoices WHERE id = %s", (inv["invoice_id"],)
            )
            actual_status = cur.fetchone()["status"]
        assert actual_bal == expected_balance
        assert actual_bal >= Decimal("0.00")
        assert actual_status == pay_outcome


def test_partial_and_full_refunds_idempotency_and_over_refund_rejection(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Часткові/повні рефанди ідемпотентні, тримають статус paid і ріжуть переліміт."""
    customer = bank_sandbox.create_user(full_name="Refund Client")
    acc = bank_sandbox.create_account_and_card(
        user_id=customer["id"],
        email=customer["email"],
        owner_name=customer["full_name"],
        balance=Decimal("2000.00"),
    )
    merchant = bank_sandbox.create_merchant()
    inv = bank_service.create_invoice(
        merchant_api_key=merchant["api_key"],
        external_order_id="PARTIAL-REF-1",
        idempotency_key=f"pref-{secrets.token_hex(6)}",
        amount=Decimal("1000.00"),
        description="Часткове повернення",
        customer_email=customer["email"],
        return_url="http://127.0.0.1:8000",
    )
    bank_sandbox.invoice_ids.append(inv["invoice_id"])
    bank_service.pay_invoice(inv["invoice_id"], acc["card_id"], current_user=customer)

    # 1. Перший частковий рефанд на 400.00 (статус інвойсу лишається paid!)
    st1, r1, _ = asgi_request(
        "POST",
        f"/api/v1/invoices/{inv['invoice_id']}/refund",
        headers={"X-Merchant-Key": merchant["api_key"]},
        payload={
            "amount": "400.00",
            "idempotency_key": "part-refund-001",
            "reason": "Повернення 1 позиції",
        },
    )
    assert st1 == 200
    assert r1["status"] == "partially_refunded"
    assert r1["invoice_status"] == "paid"
    assert r1["refunded_total"] == 400.0
    assert r1["remaining_amount"] == 600.0

    # 2. Ідемпотентний повтор того самого ключа повертає той самий рефанд без дубляжу
    st1_dup, r1_dup, _ = asgi_request(
        "POST",
        f"/api/v1/invoices/{inv['invoice_id']}/refund",
        headers={"X-Merchant-Key": merchant["api_key"]},
        payload={
            "amount": "400.00",
            "idempotency_key": "part-refund-001",
            "reason": "Повтор запиту",
        },
    )
    assert st1_dup == 200
    assert r1_dup["already_refunded"] is True
    assert r1_dup["refund_id"] == r1["refund_id"]

    # 3. Конфлікт суми для того самого idempotency_key -> 409
    st_conflict, _, _ = asgi_request(
        "POST",
        f"/api/v1/invoices/{inv['invoice_id']}/refund",
        headers={"X-Merchant-Key": merchant["api_key"]},
        payload={
            "amount": "350.00",
            "idempotency_key": "part-refund-001",
            "reason": "Інша сума",
        },
    )
    assert st_conflict == 409

    # 4. Спроба перевищити залишок (600.01 > 600.00) -> 400
    st_over, _, _ = asgi_request(
        "POST",
        f"/api/v1/invoices/{inv['invoice_id']}/refund",
        headers={"X-Merchant-Key": merchant["api_key"]},
        payload={
            "amount": "600.01",
            "idempotency_key": "part-refund-over",
            "reason": "Переліміт",
        },
    )
    assert st_over == 400

    # 5. Другий частковий рефанд закриває решту 600.00 і переводить інвойс у refunded
    st2, r2, _ = asgi_request(
        "POST",
        f"/api/v1/invoices/{inv['invoice_id']}/refund",
        headers={"X-Merchant-Key": merchant["api_key"]},
        payload={
            "amount": "600.00",
            "idempotency_key": "part-refund-002",
            "reason": "Повернення решти",
        },
    )
    assert st2 == 200
    assert r2["status"] == "refunded"
    assert r2["invoice_status"] == "refunded"
    assert r2["remaining_amount"] == 0.0

    # 6. Ще один рефанд після повного повернення -> 400
    st_after, _, _ = asgi_request(
        "POST",
        f"/api/v1/invoices/{inv['invoice_id']}/refund",
        headers={"X-Merchant-Key": merchant["api_key"]},
        payload={"amount": "10.00", "idempotency_key": "part-refund-003"},
    )
    assert st_after == 400

    # 7. Перевіряємо таблиці refunds та bank_outbox_events у БД
    with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT COUNT(*) AS cnt, SUM(amount) AS total
            FROM refunds
            WHERE invoice_id = %s
            """,
            (inv["invoice_id"],),
        )
        ref_row = cur.fetchone()
        assert int(ref_row["cnt"]) == 2
        assert Decimal(str(ref_row["total"])) == Decimal("1000.00")

        cur.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM bank_outbox_events
            WHERE aggregate_id = %s AND event_type = 'invoice.refunded'
            """,
            (inv["invoice_id"],),
        )
        assert int(cur.fetchone()["cnt"]) == 2


def test_cross_currency_transfer_rejected_400(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Міжвалютна оплата USD-карткою за UAH-інвойс відхиляється з HTTP 400."""
    customer = bank_sandbox.create_user(full_name="USD Card Owner")
    usd_acc = bank_sandbox.create_account_and_card(
        user_id=customer["id"],
        email=customer["email"],
        owner_name=customer["full_name"],
        balance=Decimal("500.00"),
        currency="USD",
    )
    merchant = bank_sandbox.create_merchant(currency="UAH")
    inv = bank_service.create_invoice(
        merchant_api_key=merchant["api_key"],
        external_order_id="FX-1",
        idempotency_key=f"fx-{secrets.token_hex(6)}",
        amount=Decimal("100.00"),
        currency="UAH",
        description="Валютна перевірка",
        customer_email=customer["email"],
        return_url="http://127.0.0.1:8000",
    )
    bank_sandbox.invoice_ids.append(inv["invoice_id"])

    token, _ = _login_user_token(customer["email"], customer["password"])
    status, data, _ = asgi_request(
        "POST",
        f"/api/v1/invoices/{inv['invoice_id']}/pay",
        headers={"Authorization": f"Bearer {token}"},
        payload={"card_id": usd_acc["card_id"]},
    )
    assert status == 400
    assert "Міжвалютні" in data["detail"]

    with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT balance FROM accounts WHERE id = %s", (usd_acc["account_id"],)
        )
        assert Decimal(str(cur.fetchone()["balance"])) == Decimal("500.00")


def test_open_redirect_return_url_rejected_422(
    bank_sandbox: BankTestSandbox,
) -> None:
    """POST /api/v1/invoices відхиляє недозволені хости return_url із 422."""
    merchant = bank_sandbox.create_merchant()

    st_evil, _, _ = asgi_request(
        "POST",
        "/api/v1/invoices",
        headers={"X-Merchant-Key": merchant["api_key"]},
        payload={
            "external_order_id": "OR-1",
            "idempotency_key": f"or1-{secrets.token_hex(4)}",
            "amount": "150.00",
            "return_url": "https://evil.example/phish",
        },
    )
    assert st_evil == 422

    st_ok, ok_data, _ = asgi_request(
        "POST",
        "/api/v1/invoices",
        headers={"X-Merchant-Key": merchant["api_key"]},
        payload={
            "external_order_id": "OR-2",
            "idempotency_key": f"or2-{secrets.token_hex(4)}",
            "amount": "150.00",
            "return_url": "http://127.0.0.1:8000/orders/2",
        },
    )
    assert st_ok == 201
    bank_sandbox.invoice_ids.append(ok_data["invoice_id"])


def test_receipt_code_collision_retry_on_unique_violation(
    bank_sandbox: BankTestSandbox,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Колізія bank_receipt_code обробляється через SAVEPOINT retry без збою оплати."""
    customer = bank_sandbox.create_user(full_name="Receipt Retry User")
    acc = bank_sandbox.create_account_and_card(
        user_id=customer["id"],
        email=customer["email"],
        owner_name=customer["full_name"],
        balance=Decimal("2000.00"),
    )
    merchant = bank_sandbox.create_merchant()

    inv1 = bank_service.create_invoice(
        merchant_api_key=merchant["api_key"],
        external_order_id="RCPT-1",
        idempotency_key=f"rcpt1-{secrets.token_hex(5)}",
        amount=Decimal("100.00"),
        description="Перша квитанція",
        customer_email=customer["email"],
        return_url="http://127.0.0.1:8000",
    )
    inv2 = bank_service.create_invoice(
        merchant_api_key=merchant["api_key"],
        external_order_id="RCPT-2",
        idempotency_key=f"rcpt2-{secrets.token_hex(5)}",
        amount=Decimal("150.00"),
        description="Колізійна квитанція",
        customer_email=customer["email"],
        return_url="http://127.0.0.1:8000",
    )
    bank_sandbox.invoice_ids.extend([inv1["invoice_id"], inv2["invoice_id"]])

    paid1 = bank_service.pay_invoice(
        inv1["invoice_id"], acc["card_id"], current_user=customer
    )
    existing_code = paid1["bank_receipt_code"]
    fresh_code = f"CB-2026-{secrets.token_hex(6).upper()}"
    codes = iter([existing_code, fresh_code])
    monkeypatch.setattr(
        bank_service, "generate_receipt_code", lambda _p="CB": next(codes)
    )

    paid2 = bank_service.pay_invoice(
        inv2["invoice_id"], acc["card_id"], current_user=customer
    )
    assert paid2["status"] == "paid"
    assert paid2["bank_receipt_code"] == fresh_code


def test_timestamped_hmac_webhook_live_delivery_and_replay_rejection(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Живий HTTP-вебхук підписано Timestamp-HMAC, він валідується і ріже replay."""
    captured: list[dict[str, Any]] = []

    class _WebhookHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            captured.append(
                {
                    "raw": raw,
                    "signature": self.headers.get("X-Corpus-Bank-Signature", ""),
                    "timestamp": self.headers.get("X-Corpus-Bank-Timestamp", ""),
                    "event": self.headers.get("X-Corpus-Bank-Event", ""),
                    "event_id": self.headers.get("X-Corpus-Bank-Event-Id", ""),
                }
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"received":true}')

        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _WebhookHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        customer = bank_sandbox.create_user(full_name="Webhook Live User")
        acc = bank_sandbox.create_account_and_card(
            user_id=customer["id"],
            email=customer["email"],
            owner_name=customer["full_name"],
            balance=Decimal("3000.00"),
        )
        merchant = bank_sandbox.create_merchant(
            webhook_url=f"http://127.0.0.1:{port}/webhook"
        )
        inv = bank_service.create_invoice(
            merchant_api_key=merchant["api_key"],
            external_order_id="WH-LIVE-1",
            idempotency_key=f"wh-{secrets.token_hex(5)}",
            amount=Decimal("550.00"),
            description="Жива доставка вебхука",
            customer_email=customer["email"],
            return_url="http://127.0.0.1:8000",
        )
        bank_sandbox.invoice_ids.append(inv["invoice_id"])

        paid = bank_service.pay_invoice(
            inv["invoice_id"], acc["card_id"], current_user=customer
        )
        assert paid["webhook"]["delivered"] is True
        assert paid["webhook"]["http_status"] == 200
        assert len(captured) == 1

        hit = captured[0]
        assert hit["event"] == "invoice.paid"
        assert hit["event_id"] == paid["outbox_event_id"]
        ts_int = int(hit["timestamp"])
        assert verify_timestamped_webhook_signature(
            hit["raw"],
            hit["timestamp"],
            hit["signature"],
            merchant["webhook_secret"],
            max_age_seconds=300,
            now_ts=ts_int + 10,
        )
        assert not verify_timestamped_webhook_signature(
            hit["raw"],
            hit["timestamp"],
            hit["signature"],
            merchant["webhook_secret"],
            max_age_seconds=300,
            now_ts=ts_int + 301,
        )

        # Outbox-запис позначено published
        with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT status, published_at
                FROM bank_outbox_events
                WHERE id = %s::uuid
                """,
                (paid["outbox_event_id"],),
            )
            row = cur.fetchone()
        assert row["status"] == "published"
        assert row["published_at"] is not None
    finally:
        server.shutdown()
        server.server_close()


def test_outbox_worker_2tx_relay_backoff_dlq_and_heartbeat(
    bank_sandbox: BankTestSandbox,
    tmp_path: Path,
) -> None:
    """Outbox-воркер доставляє у 2 TX, рахує backoff і переводить у DLQ на 10 спробі."""
    merchant = bank_sandbox.create_merchant()
    inv_ok = bank_service.create_invoice(
        merchant_api_key=merchant["api_key"],
        external_order_id="OB-OK",
        idempotency_key=f"ob-ok-{secrets.token_hex(5)}",
        amount=Decimal("200.00"),
        description="Outbox успіх",
        customer_email="ob@corpusbank.test",
        return_url="http://127.0.0.1:8000",
    )
    inv_dlq = bank_service.create_invoice(
        merchant_api_key=merchant["api_key"],
        external_order_id="OB-DLQ",
        idempotency_key=f"ob-dlq-{secrets.token_hex(5)}",
        amount=Decimal("210.00"),
        description="Outbox DLQ",
        customer_email="ob@corpusbank.test",
        return_url="http://127.0.0.1:8000",
    )
    bank_sandbox.invoice_ids.extend([inv_ok["invoice_id"], inv_dlq["invoice_id"]])

    ev_ok_id = str(uuid.uuid4())
    ev_dlq_id = str(uuid.uuid4())
    bank_sandbox.outbox_ids.extend([ev_ok_id, ev_dlq_id])

    with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO bank_outbox_events (
                id, aggregate_type, aggregate_id, event_type,
                target_url, payload_json, status, attempts
            )
            VALUES
                (
                    %s, 'invoice', %s, 'invoice.paid', %s,
                    '{"ok":true}'::jsonb, 'pending', 0
                ),
                (
                    %s, 'invoice', %s, 'invoice.paid', %s,
                    '{"dlq":true}'::jsonb, 'pending', 8
                )
            """,
            (
                ev_ok_id,
                inv_ok["invoice_id"],
                merchant["webhook_url"],
                ev_dlq_id,
                inv_dlq["invoice_id"],
                merchant["webhook_url"],
            ),
        )

    def _dispatch(job: dict[str, Any]) -> dict[str, Any]:
        if job["event_id"] == ev_ok_id:
            return {
                "delivered": True,
                "http_status": 200,
                "signature": "sha256=" + "a" * 64,
                "response_body": "ok",
                "error": None,
            }
        return {
            "delivered": False,
            "http_status": 503,
            "signature": "sha256=" + "b" * 64,
            "response_body": "unavailable",
            "error": "HTTP 503: unavailable",
        }

    # 1. Перший прогін: ev_ok -> published, ev_dlq -> attempts=9 (pending + backoff)
    stats1 = outbox_worker.relay_once(limit=50, max_attempts=10, dispatch_fn=_dispatch)
    assert stats1["published"] >= 1
    assert stats1["failed"] >= 1
    assert stats1["dead_lettered"] == 0

    with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT status, attempts FROM bank_outbox_events WHERE id = %s::uuid",
            (ev_ok_id,),
        )
        assert cur.fetchone()["status"] == "published"

        cur.execute(
            """
            SELECT status, attempts, next_retry_at
            FROM bank_outbox_events
            WHERE id = %s::uuid
            """,
            (ev_dlq_id,),
        )
        dlq_mid = cur.fetchone()
        assert dlq_mid["status"] == "pending"
        assert dlq_mid["attempts"] == 9
        assert dlq_mid["next_retry_at"] is not None

        # Зсуваємо next_retry_at у минуле, щоб імітувати завершення backoff
        cur.execute(
            """
            UPDATE bank_outbox_events
            SET next_retry_at = now() - interval '1 second'
            WHERE id = %s::uuid
            """,
            (ev_dlq_id,),
        )

    # 2. Другий прогін (спроба 10/10): ev_dlq переходить у DLQ (status='failed')
    stats2 = outbox_worker.relay_once(limit=50, max_attempts=10, dispatch_fn=_dispatch)
    assert stats2["dead_lettered"] == 1

    with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT status, attempts, next_retry_at, last_error
            FROM bank_outbox_events
            WHERE id = %s::uuid
            """,
            (ev_dlq_id,),
        )
        dlq_end = cur.fetchone()
    assert dlq_end["status"] == "failed"
    assert dlq_end["attempts"] == 10
    assert dlq_end["next_retry_at"] is None
    assert "503" in (dlq_end["last_error"] or "")

    # 3. Heartbeat записує валідний UNIX-timestamp
    hb_path = outbox_worker.write_heartbeat(tmp_path / "bank-outbox.heartbeat")
    hb_ts = float(hb_path.read_text(encoding="utf-8").strip())
    assert abs(time.time() - hb_ts) < 5.0


def test_roles_sql_bank_app_append_only_ledger(bank_db_ready: None) -> None:
    """Роль bank_app має лише SELECT/INSERT на ledger_entries (без UPDATE/DELETE)."""
    _ = bank_db_ready
    with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                has_table_privilege(
                    'bank_app', 'public.ledger_entries', 'SELECT'
                ) AS can_sel,
                has_table_privilege(
                    'bank_app', 'public.ledger_entries', 'INSERT'
                ) AS can_ins,
                has_table_privilege(
                    'bank_app', 'public.ledger_entries', 'UPDATE'
                ) AS can_upd,
                has_table_privilege(
                    'bank_app', 'public.ledger_entries', 'DELETE'
                ) AS can_del,
                has_table_privilege(
                    'bank_app', 'public.invoices', 'UPDATE'
                ) AS inv_upd
            """
        )
        privs = cur.fetchone()
    assert privs["can_sel"] is True
    assert privs["can_ins"] is True
    assert privs["can_upd"] is False
    assert privs["can_del"] is False
    assert privs["inv_upd"] is True


def test_connection_pool_and_fallback_lifo_pool_timeouts(bank_db_ready: None) -> None:
    """Пул задає lock_timeout=5s і statement_timeout=15s; LIFO fallback працює."""
    _ = bank_db_ready
    # 1. Перевіряємо налаштовані таймаути в основному пулі
    with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute("SHOW lock_timeout")
        lock_timeout = cur.fetchone()["lock_timeout"]
        cur.execute("SHOW statement_timeout")
        stmt_timeout = cur.fetchone()["statement_timeout"]
    assert lock_timeout in ("5s", "5000ms")
    assert stmt_timeout in ("15s", "15000ms")

    # 2. Перевіряємо fallback LifoQueue-пул (повторне використання того ж PID)
    fallback = bank_db._FallbackConnectionPool(
        bank_config.bank_settings.database_url,
        kwargs=bank_db._build_connect_kwargs(),
        max_size=4,
    )
    try:
        c1 = fallback.getconn()
        with c1.cursor() as cur:
            cur.execute("SELECT pg_backend_pid() AS pid")
            pid1 = cur.fetchone()["pid"]
        fallback.putconn(c1)

        c2 = fallback.getconn()
        with c2.cursor() as cur:
            cur.execute("SELECT pg_backend_pid() AS pid")
            pid2 = cur.fetchone()["pid"]
        fallback.putconn(c2)
        assert pid1 == pid2
    finally:
        fallback.close()


def test_declined_frozen_and_insufficient_funds_write_outbox_events(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Відмови за заморозкою чи нестачею коштів пишуть invoice.declined у Outbox."""
    customer = bank_sandbox.create_user(full_name="Decline Outbox User")
    acc_low = bank_sandbox.create_account_and_card(
        user_id=customer["id"],
        email=customer["email"],
        owner_name=customer["full_name"],
        balance=Decimal("50.00"),
    )
    acc_frozen = bank_sandbox.create_account_and_card(
        user_id=customer["id"],
        email=customer["email"],
        owner_name=customer["full_name"],
        balance=Decimal("5000.00"),
        is_frozen=True,
    )
    merchant = bank_sandbox.create_merchant()

    inv_low = bank_service.create_invoice(
        merchant_api_key=merchant["api_key"],
        external_order_id="DEC-LOW",
        idempotency_key=f"declow-{secrets.token_hex(5)}",
        amount=Decimal("500.00"),
        description="Недостатньо коштів",
        customer_email=customer["email"],
        return_url="http://127.0.0.1:8000",
    )
    inv_frz = bank_service.create_invoice(
        merchant_api_key=merchant["api_key"],
        external_order_id="DEC-FRZ",
        idempotency_key=f"decfrz-{secrets.token_hex(5)}",
        amount=Decimal("500.00"),
        description="Заморожена картка",
        customer_email=customer["email"],
        return_url="http://127.0.0.1:8000",
    )
    bank_sandbox.invoice_ids.extend([inv_low["invoice_id"], inv_frz["invoice_id"]])

    with pytest.raises(bank_service.BankError) as exc_low:
        bank_service.pay_invoice(
            inv_low["invoice_id"], acc_low["card_id"], current_user=customer
        )
    assert exc_low.value.status_code == 402

    with pytest.raises(bank_service.BankError) as exc_frz:
        bank_service.pay_invoice(
            inv_frz["invoice_id"], acc_frozen["card_id"], current_user=customer
        )
    assert exc_frz.value.status_code == 402

    with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT aggregate_id, event_type
            FROM bank_outbox_events
            WHERE aggregate_id = ANY(%s)
            """,
            ([inv_low["invoice_id"], inv_frz["invoice_id"]],),
        )
        rows = cur.fetchall()
    assert len(rows) == 2
    assert all(r["event_type"] == "invoice.declined" for r in rows)


def test_static_ui_zero_xss_and_no_hardcoded_loopback() -> None:
    """UI банку не містить .innerHTML, inline-обробників і захардкоджених 127.0.0.1."""
    js_code = (STATIC_DIR / "bank.js").read_text(encoding="utf-8")
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    pay_html = (STATIC_DIR / "pay.html").read_text(encoding="utf-8")

    for forbidden in (".innerHTML", ".outerHTML", "insertAdjacentHTML", "127.0.0.1"):
        assert forbidden not in js_code
    for html in (index_html, pay_html):
        for forbidden in ("onclick=", "onsubmit=", "127.0.0.1"):
            assert forbidden not in html
    assert 'credentials: "same-origin"' in js_code


def test_lifespan_respects_skip_startup_ddl_and_closes_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """lifespan пропускає init_bank_db при SKIP_STARTUP_DDL=1 і закриває пул."""
    called = {"init": 0, "close": 0}
    skip_settings = bank_config.BankSettings(
        app_env=bank_config.bank_settings.app_env,
        database_url=bank_config.bank_settings.database_url,
        merchant_api_key=bank_config.bank_settings.merchant_api_key,
        webhook_secret=bank_config.bank_settings.webhook_secret,
        store_webhook_url=bank_config.bank_settings.store_webhook_url,
        public_bank_url=bank_config.bank_settings.public_bank_url,
        store_public_url=bank_config.bank_settings.store_public_url,
        log_sql=False,
        skip_startup_ddl=True,
        bank_admin_email=bank_config.bank_settings.bank_admin_email,
        bank_admin_password=bank_config.bank_settings.bank_admin_password,
        allowed_return_hosts=bank_config.bank_settings.allowed_return_hosts,
    )
    monkeypatch.setattr(bank_config, "bank_settings", skip_settings)
    monkeypatch.setattr(
        bank_api, "init_bank_db", lambda: called.__setitem__("init", called["init"] + 1)
    )
    monkeypatch.setattr(
        bank_api,
        "close_bank_pool",
        lambda: called.__setitem__("close", called["close"] + 1),
    )

    async def _run_lifespan() -> None:
        async with bank_api.lifespan(bank_api.app):
            pass

    asyncio.run(_run_lifespan())
    assert called["init"] == 0
    assert called["close"] == 1


def test_seeded_dev_users_exist_and_own_seeded_accounts(bank_db_ready: None) -> None:
    """Стартовий сідінг створює адміна й dev-клієнтів та лінкує accounts.user_id."""
    _ = bank_db_ready
    with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT email, role FROM bank_users WHERE email = %s",
            (bank_config.bank_settings.bank_admin_email,),
        )
        admin_row = cur.fetchone()
        assert admin_row is not None
        assert admin_row["role"] == "admin"

        cur.execute(
            """
            SELECT a.owner_email, a.user_id, u.email AS user_email, u.role
            FROM accounts a
            JOIN bank_users u ON u.id = a.user_id
            WHERE a.owner_email = 'hmarasvatoslav@gmail.com'
            """
        )
        linked = cur.fetchone()
    assert linked is not None
    assert linked["user_email"] == "hmarasvatoslav@gmail.com"
    assert linked["role"] == "customer"


def test_auth_session_returns_200_for_anonymous_active_and_revoked_cookie(
    bank_sandbox: BankTestSandbox,
) -> None:
    """GET /api/v1/auth/session віддає 200 без 401 і скидає прострочений cookie."""
    user = bank_sandbox.create_user(role="customer", full_name="Сесія Клієнт")

    # 1. Анонімний запит отримує 200 OK із authenticated=False
    st_anon, anon_body, _ = asgi_request("GET", "/api/v1/auth/session")
    assert st_anon == 200
    assert anon_body["authenticated"] is False
    assert anon_body["user"] is None

    # 2. З валідним HttpOnly cookie повертає authenticated=True і профіль користувача
    _token, cookie_token = _login_user_token(user["email"], user["password"])
    st_auth, auth_body, _ = asgi_request(
        "GET",
        "/api/v1/auth/session",
        cookies={bank_api.SESSION_COOKIE_NAME: cookie_token},
    )
    assert st_auth == 200
    assert auth_body["authenticated"] is True
    assert auth_body["user"]["email"] == user["email"]

    # 3. Після logout прострочений cookie повертає 200 (authenticated=False) і чиститься
    st_out, _, _ = asgi_request(
        "POST",
        "/api/v1/auth/logout",
        cookies={bank_api.SESSION_COOKIE_NAME: cookie_token},
    )
    assert st_out == 200

    st_stale, stale_body, stale_headers = asgi_request(
        "GET",
        "/api/v1/auth/session",
        cookies={bank_api.SESSION_COOKIE_NAME: cookie_token},
    )
    assert st_stale == 200
    assert stale_body["authenticated"] is False
    assert stale_body["user"] is None
    set_cookie_raw = " ".join(stale_headers.get("set-cookie", [])).lower()
    assert bank_api.SESSION_COOKIE_NAME in set_cookie_raw


def test_staff_dashboard_ledger_includes_treasury_and_balanced_tx_groups(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Дашборд staff включає treasury-плечі й лише повні пари tx_group_id (SUM=0)."""
    # 1. Створюємо адміна, клієнта, мерчанта й виконуємо topup + pay + partial refund
    admin = bank_sandbox.create_user(role="admin", full_name="Адмін Аудиту")
    customer = bank_sandbox.create_user(role="customer", full_name="Клієнт Аудиту")
    acc = bank_sandbox.create_account_and_card(
        user_id=customer["id"],
        email=customer["email"],
        owner_name=customer["full_name"],
        balance=Decimal("1000.00"),
    )
    merchant = bank_sandbox.create_merchant()

    topup = bank_service.topup_account(
        acc["account_id"], Decimal("1500.00"), current_user=admin
    )
    bank_sandbox.tx_group_ids.append(topup["tx_group_id"])

    inv = bank_service.create_invoice(
        merchant_api_key=merchant["api_key"],
        external_order_id="AUDIT-PAIR-1",
        idempotency_key=f"audit-pair-{secrets.token_hex(5)}",
        amount=Decimal("800.00"),
        description="Перевірка парності ledger",
        customer_email=customer["email"],
        return_url="http://127.0.0.1:8000",
    )
    bank_sandbox.invoice_ids.append(inv["invoice_id"])
    bank_service.pay_invoice(inv["invoice_id"], acc["card_id"], current_user=customer)
    bank_service.refund_invoice(
        merchant_api_key=merchant["api_key"],
        invoice_id=inv["invoice_id"],
        amount=Decimal("250.00"),
        idempotency_key=f"audit-ref-{secrets.token_hex(4)}",
        reason="Частковий рефанд аудиту",
    )

    # 2. Запитуємо дашборд адміністратора і перевіряємо treasury + нульовий баланс пар
    adm_token, _ = _login_user_token(admin["email"], admin["password"])
    st_dash, dash, _ = asgi_request(
        "GET",
        "/api/v1/dashboard",
        headers={"Authorization": f"Bearer {adm_token}"},
    )
    assert st_dash == 200
    ledger_rows = dash["ledger"]
    assert len(ledger_rows) >= 6

    account_types = {row["account_type"] for row in ledger_rows}
    assert "treasury" in account_types
    assert "customer" in account_types
    assert "merchant" in account_types

    # 3. Кожна tx_group_id у видимій вибірці має DEBIT + CREDIT і SUM == 0.00
    groups: dict[str, list[dict[str, Any]]] = {}
    total_visible = Decimal("0.00")
    for row in ledger_rows:
        groups.setdefault(row["tx_group_id"], []).append(row)
        total_visible += Decimal(str(row["signed_amount"])).quantize(Decimal("0.01"))

    assert topup["tx_group_id"] in groups
    for tx_gid, legs in groups.items():
        entry_types = {leg["entry_type"] for leg in legs}
        assert entry_types == {"debit", "credit"}, f"Розірвана пара {tx_gid}: {legs}"
        grp_sum = sum(
            (
                Decimal(str(leg["signed_amount"])).quantize(Decimal("0.01"))
                for leg in legs
            ),
            Decimal("0.00"),
        )
        assert grp_sum == Decimal("0.00"), f"Дисбаланс у {tx_gid}: {grp_sum}"

    assert total_visible == Decimal("0.00")


def test_static_ui_hardening_hidden_controls_lining_nums_and_safe_children() -> None:
    """HTML ховає auth-кнопки через hidden, CSS задає lnum/tnum, JS без null в DOM."""
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    bank_css = (STATIC_DIR / "bank.css").read_text(encoding="utf-8")
    bank_js = (STATIC_DIR / "bank.js").read_text(encoding="utf-8")

    # 1. Авторизовані кнопки в index.html сховані атрибутом hidden із самого старту
    for control_id in (
        'id="btn-enable-push"',
        'id="btn-refresh-bank"',
        'id="btn-logout-bank"',
        'id="link-back-store"',
    ):
        idx = index_html.index(control_id)
        snippet = index_html[idx : idx + 260]
        assert "hidden" in snippet, f"Очікували атрибут hidden для {control_id}"

    # 2. CSS застосовує lining-nums + OpenType lnum/tnum для KPI-значень
    assert "font-variant-numeric: lining-nums tabular-nums;" in bank_css
    assert 'font-feature-settings: "lnum" 1, "tnum" 1;' in bank_css

    # 3. JS використовує /api/v1/auth/session і безпечний setChildren без null у DOM
    assert "/api/v1/auth/session" in bank_js
    assert "devHintsEnabled" in bank_js
    assert "formatInvoiceSubtitle" in bank_js
    assert "getEffectiveInvoiceStatus" in bank_js


def test_admin_refund_and_webhook_retry_rbac_and_ledger_invariant(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Адмін-рефанд і ретрай вебхука: 401/403 RBAC, SUM(ledger)==0, Outbox, 404."""
    admin = bank_sandbox.create_user(role="admin", full_name="Bank Admin Test")
    customer = bank_sandbox.create_user(role="customer", full_name="Bank Customer Test")
    acc = bank_sandbox.create_account_and_card(
        user_id=customer["id"],
        email=customer["email"],
        owner_name=customer["full_name"],
        balance=Decimal("1000.00"),
    )
    merchant = bank_sandbox.create_merchant()
    inv = bank_service.create_invoice(
        merchant_api_key=merchant["api_key"],
        external_order_id="ADM-REF-1",
        idempotency_key=f"adm-ref-{secrets.token_hex(5)}",
        amount=Decimal("600.00"),
        description="CORPUS TERRAE · Замовлення #ADM-REF-1",
        customer_email=customer["email"],
        return_url="http://127.0.0.1:8000",
    )
    bank_sandbox.invoice_ids.append(inv["invoice_id"])
    bank_service.pay_invoice(inv["invoice_id"], acc["card_id"], current_user=customer)

    adm_token, _ = _login_user_token(admin["email"], admin["password"])
    cust_token, _ = _login_user_token(customer["email"], customer["password"])

    # 1. Анонімний запит і звичайний клієнт отримують 401 / 403
    st_anon, _, _ = asgi_request(
        "POST",
        f"/api/v1/admin/invoices/{inv['invoice_id']}/refund",
        payload={"amount": "100.00", "reason": "anon"},
    )
    assert st_anon == 401

    st_cust, _, _ = asgi_request(
        "POST",
        f"/api/v1/admin/invoices/{inv['invoice_id']}/refund",
        headers={"Authorization": f"Bearer {cust_token}"},
        payload={"amount": "100.00", "reason": "forbidden"},
    )
    assert st_cust == 403

    # 2. Адмін виконує часткове повернення 250.00 UAH + перевірка переплати 400
    st_adm, ref_data, _ = asgi_request(
        "POST",
        f"/api/v1/admin/invoices/{inv['invoice_id']}/refund",
        headers={"Authorization": f"Bearer {adm_token}"},
        payload={
            "amount": "250.00",
            "reason": "Часткове повернення адміном",
            "idempotency_key": f"adm-part-{secrets.token_hex(4)}",
        },
    )
    assert st_adm == 200
    assert Decimal(str(ref_data["amount"])) == Decimal("250.00")
    assert Decimal(str(ref_data["remaining_amount"])) == Decimal("350.00")

    st_over, _, _ = asgi_request(
        "POST",
        f"/api/v1/admin/invoices/{inv['invoice_id']}/refund",
        headers={"Authorization": f"Bearer {adm_token}"},
        payload={"amount": "500.00", "reason": "over"},
    )
    assert st_over == 400

    with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT COALESCE(SUM(signed_amount), 0) AS net
            FROM ledger_entries
            """
        )
        assert Decimal(str(cur.fetchone()["net"])) == Decimal("0.00")

        cur.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM bank_outbox_events
            WHERE aggregate_id = %s AND event_type = 'invoice.refunded'
            """,
            (inv["invoice_id"],),
        )
        assert int(cur.fetchone()["cnt"]) == 1

        cur.execute(
            """
            SELECT id FROM webhook_deliveries
            WHERE invoice_id = %s
            ORDER BY id DESC
            LIMIT 1
            """,
            (inv["invoice_id"],),
        )
        delivery_row = cur.fetchone()
        assert delivery_row is not None
        delivery_id = int(delivery_row["id"])

    # 3. Webhook retry: 401/403/404 та успішний адмін-ретрай 200
    st_wh_anon, _, _ = asgi_request(
        "POST",
        f"/api/v1/admin/webhooks/{delivery_id}/retry",
    )
    assert st_wh_anon == 401

    st_wh_cust, _, _ = asgi_request(
        "POST",
        f"/api/v1/admin/webhooks/{delivery_id}/retry",
        headers={"Authorization": f"Bearer {cust_token}"},
    )
    assert st_wh_cust == 403

    st_wh_404, _, _ = asgi_request(
        "POST",
        "/api/v1/admin/webhooks/999999999/retry",
        headers={"Authorization": f"Bearer {adm_token}"},
    )
    assert st_wh_404 == 404

    st_wh_ok, retry_data, _ = asgi_request(
        "POST",
        f"/api/v1/admin/webhooks/{delivery_id}/retry",
        headers={"Authorization": f"Bearer {adm_token}"},
    )
    assert st_wh_ok == 200
    assert retry_data["original_delivery_id"] == delivery_id
    assert retry_data["invoice_id"] == inv["invoice_id"]


def test_register_bank_client_creates_account_card_session_and_cookie(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Самореєстрація створює клієнта, рахунок UAH, картку й HttpOnly сесію."""
    _ = bank_sandbox
    reg_email = f"reg.{uuid.uuid4().hex[:10]}@corpusterrae.ua"
    created_user_id: int | None = None

    try:
        # 1. Реєструємо нового клієнта (з пробілами та верхнім регістром в email)
        status, data, headers = asgi_request(
            "POST",
            "/api/v1/auth/register",
            payload={
                "full_name": "  Олена Ковальчук  ",
                "email": f"  {reg_email.upper()}  ",
                "password": "StrongPassword123",
            },
        )
        assert status == 201
        assert data["token_type"] == "bearer"
        assert data["user"]["email"] == reg_email
        assert data["user"]["full_name"] == "Олена Ковальчук"
        assert data["user"]["role"] == "customer"
        created_user_id = int(data["user"]["id"])

        # 2. Перевіряємо HttpOnly + SameSite=lax у Set-Cookie та /auth/me і /dashboard
        set_cookie_raw = " ".join(headers.get("set-cookie", [])).lower()
        assert "corpus_bank_session=" in set_cookie_raw
        assert "httponly" in set_cookie_raw
        assert "samesite=lax" in set_cookie_raw
        cookie_token = extract_cookie(headers)
        assert cookie_token == data["access_token"]

        st_me, me_data, _ = asgi_request(
            "GET", "/api/v1/auth/me", cookies={"corpus_bank_session": cookie_token}
        )
        assert st_me == 200
        assert me_data["user"]["id"] == created_user_id

        st_dash, dash_data, _ = asgi_request(
            "GET", "/api/v1/dashboard", cookies={"corpus_bank_session": cookie_token}
        )
        assert st_dash == 200
        assert len(dash_data["accounts"]) == 1
        acc = dash_data["accounts"][0]
        assert acc["currency"] == "UAH"
        assert Decimal(str(acc["balance"])) == Decimal("0.00")
        assert acc["card_id"] is not None
        assert acc["is_frozen"] is False
        assert acc["brand"] in ("VISA", "MASTERCARD")
        assert len(acc["last4"]) == 4

        # 3. Повторна реєстрація того самого email повертає 409 Conflict
        st_dup, dup_data, _ = asgi_request(
            "POST",
            "/api/v1/auth/register",
            payload={
                "full_name": "Олена Дубль",
                "email": reg_email,
                "password": "AnotherPassword123",
            },
        )
        assert st_dup == 409
        assert "email" in dup_data["detail"].lower()
    finally:
        if created_user_id is not None:
            with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM accounts WHERE user_id = %s",
                    (created_user_id,),
                )
                cur.execute(
                    "DELETE FROM bank_users WHERE id = %s",
                    (created_user_id,),
                )


def test_register_bank_client_rejects_short_password_and_role_override(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Реєстрація відхиляє короткий пароль, порожнє ім'я і передачу role (422)."""
    _ = bank_sandbox
    unique_email = f"invalid.{uuid.uuid4().hex[:10]}@corpusterrae.ua"

    st_short, _, _ = asgi_request(
        "POST",
        "/api/v1/auth/register",
        payload={
            "full_name": "Тест Користувач",
            "email": unique_email,
            "password": "short",
        },
    )
    assert st_short == 422

    st_blank, _, _ = asgi_request(
        "POST",
        "/api/v1/auth/register",
        payload={
            "full_name": "   ",
            "email": unique_email,
            "password": "StrongPassword123",
        },
    )
    assert st_blank == 422

    st_role, _, _ = asgi_request(
        "POST",
        "/api/v1/auth/register",
        payload={
            "full_name": "Тест Адмін",
            "email": unique_email,
            "password": "StrongPassword123",
            "role": "admin",
        },
    )
    assert st_role == 422
