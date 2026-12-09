# CORPUS BANK — Repository Contract (`corpus-bank/AGENTS.md`)

> Незалежний репозиторій фінтех-мікросервісу **CORPUS BANK** (`v0.2.0`, порт `:8101`, окрема БД `bank_db :5434`, 10 таблиць, 14 індексів).
> Спільна оркестрація екосистеми (`corpus-store` + `corpus-bank` + `corpus-crm`) живе в `../corpus-infra/`.

---

## 1. Сувора ізоляція мікросервісу (Database-per-Service)
- **НУЛЬ імпортів із `../corpus-store` або `../corpus-crm`** і **НУЛЬ підключень до `store_db`/`crm_db`** — `corpus-bank` є повністю автономним сервісом.
- Єдиний контракт взаємодії з магазином: REST API (`X-Merchant-Key` + `Idempotency-Key`) та підписані **HMAC-SHA256 Webhooks** (`X-Corpus-Signature: sha256=...`).

## 2. Фінансові інваріанти (Double-Entry Ledger & Concurrency)
- **Гроші:** виключно `Decimal` із округленням до `0.01`; жодних `float`.
- **Закон подвійного запису:** кожна фінансова операція (`pay`, `refund`, `topup`) створює збалансовану пару записів у `ledger_entries` з одним `tx_group_id`, для якої `SUM(signed_amount) == Decimal("0.00")`.
- **Захист від Race Condition і Deadlock:** перед зміною балансу рахунків у `accounts` завжди блокувати обидва рахунки одним запитом `SELECT ... FROM accounts WHERE id = ANY(%s) ORDER BY id FOR UPDATE`.
- **Композитна ідемпотентність:** повторний запит із тим самим `(merchant_id, idempotency_key)` повертає існуючий інвойс, а рефанди захищені `UNIQUE (invoice_id, idempotency_key)`.

## 3. Криптографія, PCI DSS, Least Privilege і UI-безпека
- Порівняння API-ключів та HMAC-підписів — виключно `hmac.compare_digest()` (`src/crypto.py`).
- **PCI DSS SAQ-A:** ніколи не зберігати й не логувати повний номер картки (PAN) чи CVV — лише `brand`, `last4`, `exp_month`, `exp_year`.
- Кожна спроба доставки вебхуку логується в `webhook_deliveries`, а гарантована доставка спирається на `bank_outbox_events`.
- Ролі найменших привілеїв визначені у `src/roles.sql` (`bank_app` DML-only, `bank_readonly` SELECT-only).
- У `src/static/bank.js` — **НУЛЬ `.innerHTML`** (тільки `textContent` / `createElement`).

## 4. Перевірка після змін
```bash
uv run ruff format --check
uv run ruff check
node --check src/static/bank.js
PYTHONPATH=src uv run pytest -v
```
