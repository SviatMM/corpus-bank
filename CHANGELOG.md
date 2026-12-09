# Changelog — CORPUS BANK

Усі помітні зміни сервісу **CORPUS BANK** фіксуються в цьому файлі за стандартом [Semantic Versioning 2.0.0](https://semver.org/) та [Keep a Changelog](https://keepachangelog.com/).

---

## [0.2.0] — 2026-12-09

### Added
- **Розширення фізичної БД `bank_db` до 10 таблиць і 14 індексів (3NF, 0 cross-DB FK):**
  - `bank_users` та `bank_sessions` — автономна модель авторизації банківського порталу з лічильником невдалих спроб і блокуванням (`locked_until`).
  - `refunds` — облік часткових та множинних рефандів із композитною ідемпотентністю `UNIQUE (invoice_id, idempotency_key)` і прив'язкою до `ledger_tx_group_id`.
  - `bank_outbox_events` — гарантована retry-доставка платіжних HMAC-вебхуків (Transactional Outbox).
  - Неруйнівна колонка `accounts.user_id -> bank_users(id) ON DELETE SET NULL`.
- **Ролі найменших привілеїв (`src/roles.sql`):** створено `bank_app` (DML-only) та `bank_readonly` (SELECT-only) за єдиним стандартом із `store_db` та `crm_db`.
- **Автономний репозиторій `corpus-bank`:** винесено з монорепо у незалежний Git-репозиторій із власним `pyproject.toml`, `uv.lock`, `Dockerfile`, `Makefile` та ізольованими юніт-тестами `tests/unit/test_bank_service.py`.

### Changed
- **Композитна ідемпотентність інвойсів:** замінено глобальний `UNIQUE (idempotency_key)` на `uq_bank_invoices_merchant_idem (merchant_id, idempotency_key)`.
- **Іменовані обмеження:** усі `CHECK`-обмеження отримали явні імена `chk_bank_*` (0 безіменних обмежень).
- **Виробничі індекси:** додано `idx_bank_accounts_user`, `idx_bank_invoices_payer_account`, `idx_bank_ledger_invoice`, `idx_bank_refunds_invoice`, `idx_bank_sessions_user`, `idx_bank_outbox_pending`.

---

## [0.1.0] — 2026-12-07

### Added
- Перший реліз незалежного віртуального PSP **CORPUS BANK** (порт `:8101`, БД `bank_db :5434`, 6 базових таблиць).
- **Double-Entry Ledger** (`accounts`, `cards`, `invoices`, `ledger_entries`, `webhook_deliveries`, `bank_events`) із `Decimal`, `ORDER BY id FOR UPDATE`, PCI DSS SAQ-A (тільки `brand`/`last4`) та HMAC-SHA256 вебхуками.
- Веб-портал банку (`src/static/bank.js`, 0 `.innerHTML`) із поповненням рахунків, замороженням карток і оплатою/рефандом інвойсів.
