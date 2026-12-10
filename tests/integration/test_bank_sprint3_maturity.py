"""Інтеграційні тести Sprint 3 CORPUS BANK: X-Request-ID, OpenAPI DTO й Alembic."""

import importlib.util
import logging
import re
import secrets
from decimal import Decimal
from pathlib import Path

import pytest
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from conftest import BankTestSandbox, asgi_request

import config as bank_config
import db as bank_db

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_x_request_id_echo_autogeneration_sanitization_and_http_log(
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Middleware прокидає/генерує X-Request-ID, відкидає сміття і пише його в лог."""
    # 1. Запит без X-Request-ID отримує автозгенерований 16-hex ідентифікатор
    st_auto, body_auto, headers_auto = asgi_request("GET", "/api/v1/health")
    assert st_auto == 200
    assert body_auto["status"] == "ok"
    auto_rid = headers_auto.get("x-request-id", [""])[0]
    assert re.fullmatch(r"[0-9a-f]{16}", auto_rid) is not None

    # 2. Безпечний вхідний X-Request-ID повертається без змін
    custom_rid = "store_checkout-2026_03"
    st_echo, _, headers_echo = asgi_request(
        "GET",
        "/api/v1/health",
        headers={"X-Request-ID": custom_rid},
    )
    assert st_echo == 200
    assert headers_echo.get("x-request-id") == [custom_rid]

    # 3. Небезпечний або задовгий X-Request-ID ігнорується й замінюється на 16-hex
    for bad_rid in ("bad id;drop", "x" * 65):
        st_bad, _, headers_bad = asgi_request(
            "GET",
            "/api/v1/health",
            headers={"X-Request-ID": bad_rid},
        )
        assert st_bad == 200
        returned = headers_bad.get("x-request-id", [""])[0]
        assert returned != bad_rid
        assert re.fullmatch(r"[0-9a-f]{16}", returned) is not None

    # 4. У лог-рядку [BANK HTTP] фіксується точний X-Request-ID запиту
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
    )
    monkeypatch.setattr(bank_config, "bank_settings", log_settings)

    trace_id = "bank_http_log-42"
    with caplog.at_level(logging.INFO, logger="corpus.bank.http"):
        st_me, _, headers_me = asgi_request(
            "GET",
            "/api/v1/auth/me",
            headers={"X-Request-ID": trace_id},
        )
    assert st_me == 401
    assert headers_me.get("x-request-id") == [trace_id]
    assert any(
        "[BANK HTTP]" in rec.message and trace_id in rec.message
        for rec in caplog.records
    )


def test_live_json_routes_match_typed_response_models_and_openapi_endpoint(
    bank_sandbox: BankTestSandbox,
) -> None:
    """Усі типізовані JSON-маршрути і /openapi.json валідуються без помилок."""
    # 1. Перевіряємо живий маршрут /openapi.json та його заголовок X-Request-ID
    st_doc, spec, doc_headers = asgi_request(
        "GET", "/openapi.json", headers={"X-Request-ID": "openapi-check-1"}
    )
    assert st_doc == 200
    assert doc_headers.get("x-request-id") == ["openapi-check-1"]
    assert "DashboardResponse" in spec["components"]["schemas"]
    assert "RecentEventsResponse" in spec["components"]["schemas"]

    # 2. Готуємо ізольовані дані й проганяємо повний цикл через HTTP ASGI
    admin = bank_sandbox.create_user(role="admin", full_name="Sprint3 Адмін")
    customer = bank_sandbox.create_user(role="customer", full_name="Sprint3 Покупець")
    acc = bank_sandbox.create_account_and_card(
        user_id=customer["id"],
        email=customer["email"],
        owner_name=customer["full_name"],
        balance=Decimal("2000.00"),
    )
    merchant = bank_sandbox.create_merchant()

    st_adm, adm_login, _ = asgi_request(
        "POST",
        "/api/v1/auth/login",
        payload={"email": admin["email"], "password": admin["password"]},
    )
    assert st_adm == 200
    adm_auth = {"Authorization": f"Bearer {adm_login['access_token']}"}

    st_cust, cust_login, _ = asgi_request(
        "POST",
        "/api/v1/auth/login",
        payload={"email": customer["email"], "password": customer["password"]},
    )
    assert st_cust == 200
    cust_auth = {"Authorization": f"Bearer {cust_login['access_token']}"}

    # 3. Перевіряємо topup, create_invoice, get_invoice, pay, refund, freeze, events
    st_top, top_data, _ = asgi_request(
        "POST",
        f"/api/v1/accounts/{acc['account_id']}/topup",
        headers=adm_auth,
        payload={"amount": "500.00"},
    )
    assert st_top == 200
    bank_sandbox.tx_group_ids.append(top_data["tx_group_id"])
    assert top_data["balance_after"] == 2500.0

    st_inv, inv_data, _ = asgi_request(
        "POST",
        "/api/v1/invoices",
        headers={"X-Merchant-Key": merchant["api_key"]},
        payload={
            "external_order_id": "S3-101",
            "idempotency_key": f"s3-{secrets.token_hex(6)}",
            "amount": "300.00",
            "description": "Sprint 3 typed response check",
            "customer_email": customer["email"],
            "return_url": "http://127.0.0.1:8000",
        },
    )
    assert st_inv == 201
    bank_sandbox.invoice_ids.append(inv_data["invoice_id"])

    st_det, det_data, _ = asgi_request(
        "GET", f"/api/v1/invoices/{inv_data['invoice_id']}", headers=cust_auth
    )
    assert st_det == 200
    assert det_data["invoice"]["invoice_id"] == inv_data["invoice_id"]

    st_pay, pay_data, _ = asgi_request(
        "POST",
        f"/api/v1/invoices/{inv_data['invoice_id']}/pay",
        headers=cust_auth,
        payload={"card_id": acc["card_id"]},
    )
    assert st_pay == 200
    assert pay_data["status"] == "paid"

    st_ref, ref_data, _ = asgi_request(
        "POST",
        f"/api/v1/invoices/{inv_data['invoice_id']}/refund",
        headers={"X-Merchant-Key": merchant["api_key"]},
        payload={
            "amount": "100.00",
            "idempotency_key": f"s3-ref-{secrets.token_hex(4)}",
            "reason": "Sprint 3 partial refund",
        },
    )
    assert st_ref == 200
    assert ref_data["status"] == "partially_refunded"

    st_frz, frz_data, _ = asgi_request(
        "PATCH",
        f"/api/v1/cards/{acc['card_id']}/freeze",
        headers=cust_auth,
        payload={"is_frozen": True},
    )
    assert st_frz == 200
    assert frz_data["is_frozen"] is True

    # 4. Перевіряємо обидві гілки RecentEventsResponse (merchant без PII та staff)
    st_mev, mev_data, _ = asgi_request(
        "GET",
        "/api/v1/events/recent?since_id=0",
        headers={"X-Merchant-Key": merchant["api_key"]},
    )
    assert st_mev == 200
    assert len(mev_data["events"]) >= 1
    assert "owner_email" not in mev_data["events"][0]

    st_sev, sev_data, _ = asgi_request(
        "GET",
        "/api/v1/events/recent?since_id=0",
        headers=adm_auth,
    )
    assert st_sev == 200
    assert len(sev_data["events"]) >= 1
    assert "owner_email" in sev_data["events"][0]


def test_alembic_baseline_stamped_and_live_ledger_intact(bank_db_ready: None) -> None:
    """Alembic зафіксовано на 0001_baseline у bank_db, а ledger_sum == 0.00 цілий."""
    _ = bank_db_ready
    # 1. Перевіряємо конфігурацію Alembic і єдину head-ревізію 0001_baseline
    alembic_ini = REPO_ROOT / "alembic.ini"
    assert alembic_ini.is_file()
    cfg = AlembicConfig(str(alembic_ini))
    cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
    script = ScriptDirectory.from_config(cfg)
    assert script.get_heads() == ["0001_baseline"]

    # 2. Перевіряємо захист від руйнівного downgrade у базовій ревізії
    rev_path = REPO_ROOT / "alembic" / "versions" / "0001_baseline_schema.py"
    spec = importlib.util.spec_from_file_location("bank_baseline_rev", rev_path)
    assert spec is not None
    assert spec.loader is not None
    rev_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rev_mod)
    assert rev_mod.revision == "0001_baseline"
    assert rev_mod.down_revision is None
    with pytest.raises(NotImplementedError):
        rev_mod.downgrade()

    # 3. Перевіряємо запис у live alembic_version та незмінність фінансового леджера
    with bank_db.get_bank_connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT version_num FROM alembic_version")
        versions = [row["version_num"] for row in cur.fetchall()]
        cur.execute(
            "SELECT COALESCE(SUM(signed_amount), 0) AS ledger_sum FROM ledger_entries"
        )
        ledger_sum = Decimal(str(cur.fetchone()["ledger_sum"]))
        cur.execute("SELECT COUNT(*) AS cnt FROM invoices")
        invoice_count = int(cur.fetchone()["cnt"])

    assert versions == ["0001_baseline"]
    assert ledger_sum == Decimal("0.00")
    assert invoice_count >= 4
