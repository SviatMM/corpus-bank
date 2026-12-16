-- Фізична схема БД незалежного фінтех-сервісу CORPUS BANK (PostgreSQL 18 · 3NF)
-- 10 сутностей: bank_users, bank_sessions, accounts, merchants, cards, invoices,
-- refunds, ledger_entries (подвійна бухгалтерія), webhook_deliveries, bank_outbox_events
-- 14 індексів, 100% іменовані CHECK-обмеження (chk_bank_*), синхронізовані з bank_api.py
-- Неруйнівна та ідемпотентна: безпечно запускається як на чистій, так і на живій bank_db

CREATE TABLE IF NOT EXISTS bank_users (
    id BIGSERIAL PRIMARY KEY,
    email TEXT UNIQUE NOT NULL
        CONSTRAINT chk_bank_users_email CHECK (
            char_length(email) BETWEEN 5 AND 254
            AND position('@' IN email) > 1
        ),
    password_hash TEXT NOT NULL
        CONSTRAINT chk_bank_users_pwd CHECK (
            char_length(password_hash) BETWEEN 40 AND 512
        ),
    full_name TEXT NOT NULL
        CONSTRAINT chk_bank_users_name CHECK (
            btrim(full_name) <> '' AND char_length(full_name) <= 160
        ),
    role TEXT NOT NULL DEFAULT 'customer'
        CONSTRAINT chk_bank_users_role CHECK (
            role IN ('customer', 'operator', 'admin')
        ),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0
        CONSTRAINT chk_bank_users_failed_login CHECK (failed_login_attempts >= 0),
    locked_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS bank_sessions (
    id BIGSERIAL PRIMARY KEY,
    bank_user_id BIGINT NOT NULL REFERENCES bank_users(id) ON DELETE CASCADE,
    token_hash TEXT UNIQUE NOT NULL
        CONSTRAINT chk_bank_sessions_hash CHECK (char_length(token_hash) = 64),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS accounts (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT REFERENCES bank_users(id) ON DELETE SET NULL,
    account_number TEXT UNIQUE NOT NULL
        CONSTRAINT chk_bank_accounts_number CHECK (
            char_length(account_number) BETWEEN 10 AND 34
        ),
    owner_email TEXT NOT NULL
        CONSTRAINT chk_bank_accounts_email CHECK (
            char_length(owner_email) BETWEEN 5 AND 254
            AND position('@' IN owner_email) > 1
        ),
    owner_name TEXT NOT NULL
        CONSTRAINT chk_bank_accounts_name CHECK (
            btrim(owner_name) <> '' AND char_length(owner_name) <= 120
        ),
    account_type TEXT NOT NULL
        CONSTRAINT chk_bank_accounts_type CHECK (
            account_type IN ('customer', 'merchant', 'treasury')
        ),
    currency TEXT NOT NULL DEFAULT 'UAH'
        CONSTRAINT chk_bank_accounts_currency CHECK (currency IN ('UAH', 'USD', 'EUR')),
    balance NUMERIC(14, 2) NOT NULL DEFAULT 0.00
        CONSTRAINT chk_bank_accounts_balance CHECK (
            account_type = 'treasury' OR balance >= 0
        ),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS merchants (
    id BIGSERIAL PRIMARY KEY,
    code TEXT UNIQUE NOT NULL
        CONSTRAINT chk_bank_merchants_code CHECK (
            btrim(code) <> '' AND char_length(code) <= 40
        ),
    name TEXT NOT NULL
        CONSTRAINT chk_bank_merchants_name CHECK (
            btrim(name) <> '' AND char_length(name) <= 160
        ),
    api_key TEXT UNIQUE NOT NULL
        CONSTRAINT chk_bank_merchants_key CHECK (char_length(api_key) BETWEEN 16 AND 256),
    webhook_secret TEXT NOT NULL
        CONSTRAINT chk_bank_merchants_secret CHECK (
            char_length(webhook_secret) BETWEEN 16 AND 256
        ),
    webhook_url TEXT NOT NULL
        CONSTRAINT chk_bank_merchants_url CHECK (
            char_length(webhook_url) <= 500 AND webhook_url LIKE 'http%'
        ),
    settlement_account_id BIGINT NOT NULL REFERENCES accounts(id),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS cards (
    id BIGSERIAL PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    card_label TEXT NOT NULL
        CONSTRAINT chk_bank_cards_label CHECK (
            btrim(card_label) <> '' AND char_length(card_label) <= 100
        ),
    brand TEXT NOT NULL
        CONSTRAINT chk_bank_cards_brand CHECK (brand IN ('VISA', 'MASTERCARD')),
    last4 TEXT NOT NULL
        CONSTRAINT chk_bank_cards_last4 CHECK (last4 ~ '^[0-9]{4}$'),
    exp_month INTEGER NOT NULL
        CONSTRAINT chk_bank_cards_exp_month CHECK (exp_month BETWEEN 1 AND 12),
    exp_year INTEGER NOT NULL
        CONSTRAINT chk_bank_cards_exp_year CHECK (exp_year BETWEEN 2025 AND 2040),
    is_frozen BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, last4)
);

CREATE TABLE IF NOT EXISTS invoices (
    id UUID PRIMARY KEY,
    merchant_id BIGINT NOT NULL REFERENCES merchants(id),
    external_order_id TEXT NOT NULL
        CONSTRAINT chk_bank_invoices_ext_id CHECK (
            btrim(external_order_id) <> '' AND char_length(external_order_id) <= 80
        ),
    idempotency_key TEXT NOT NULL
        CONSTRAINT chk_bank_invoices_idem CHECK (
            char_length(idempotency_key) BETWEEN 4 AND 120
        ),
    amount NUMERIC(12, 2) NOT NULL
        CONSTRAINT chk_bank_invoices_amount CHECK (amount > 0),
    currency TEXT NOT NULL DEFAULT 'UAH'
        CONSTRAINT chk_bank_invoices_currency CHECK (currency IN ('UAH', 'USD', 'EUR')),
    description TEXT NOT NULL DEFAULT ''
        CONSTRAINT chk_bank_invoices_desc CHECK (char_length(description) <= 300),
    customer_email TEXT NOT NULL DEFAULT ''
        CONSTRAINT chk_bank_invoices_email CHECK (char_length(customer_email) <= 254),
    status TEXT NOT NULL DEFAULT 'pending'
        CONSTRAINT chk_bank_invoices_status CHECK (
            status IN ('pending', 'paid', 'declined', 'refunded', 'expired')
        ),
    payer_account_id BIGINT REFERENCES accounts(id),
    payer_card_id BIGINT REFERENCES cards(id),
    return_url TEXT NOT NULL DEFAULT 'http://127.0.0.1:8000'
        CONSTRAINT chk_bank_invoices_return_url CHECK (
            char_length(return_url) <= 500 AND return_url LIKE 'http%'
        ),
    bank_receipt_code TEXT UNIQUE
        CONSTRAINT chk_bank_invoices_receipt CHECK (
            bank_receipt_code IS NULL OR char_length(bank_receipt_code) <= 60
        ),
    decline_reason TEXT
        CONSTRAINT chk_bank_invoices_decline CHECK (
            decline_reason IS NULL OR char_length(decline_reason) <= 300
        ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    paid_at TIMESTAMPTZ,
    refunded_at TIMESTAMPTZ,
    CONSTRAINT uq_bank_invoices_merchant_idem UNIQUE (merchant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS refunds (
    id UUID PRIMARY KEY,
    invoice_id UUID NOT NULL REFERENCES invoices(id),
    idempotency_key TEXT NOT NULL
        CONSTRAINT chk_bank_refunds_idem CHECK (
            char_length(idempotency_key) BETWEEN 4 AND 120
        ),
    amount NUMERIC(12, 2) NOT NULL
        CONSTRAINT chk_bank_refunds_amount CHECK (amount > 0),
    reason TEXT NOT NULL DEFAULT ''
        CONSTRAINT chk_bank_refunds_reason CHECK (char_length(reason) <= 300),
    status TEXT NOT NULL DEFAULT 'pending'
        CONSTRAINT chk_bank_refunds_status CHECK (
            status IN ('pending', 'succeeded', 'failed')
        ),
    ledger_tx_group_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    CONSTRAINT uq_bank_refunds_invoice_idem UNIQUE (invoice_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS ledger_entries (
    id BIGSERIAL PRIMARY KEY,
    tx_group_id UUID NOT NULL,
    account_id BIGINT NOT NULL REFERENCES accounts(id),
    invoice_id UUID REFERENCES invoices(id) ON DELETE SET NULL,
    entry_type TEXT NOT NULL
        CONSTRAINT chk_bank_ledger_entry_type CHECK (entry_type IN ('debit', 'credit')),
    amount NUMERIC(12, 2) NOT NULL
        CONSTRAINT chk_bank_ledger_amount CHECK (amount > 0),
    signed_amount NUMERIC(12, 2) NOT NULL,
    balance_after NUMERIC(14, 2) NOT NULL,
    description TEXT NOT NULL
        CONSTRAINT chk_bank_ledger_desc CHECK (
            btrim(description) <> '' AND char_length(description) <= 400
        ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_bank_ledger_signed_match CHECK (
        (entry_type = 'debit' AND signed_amount = -amount)
        OR (entry_type = 'credit' AND signed_amount = amount)
    )
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id BIGSERIAL PRIMARY KEY,
    invoice_id UUID NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL
        CONSTRAINT chk_bank_webhooks_event CHECK (
            btrim(event_type) <> '' AND char_length(event_type) <= 80
        ),
    target_url TEXT NOT NULL
        CONSTRAINT chk_bank_webhooks_url CHECK (
            char_length(target_url) <= 500 AND target_url LIKE 'http%'
        ),
    signature TEXT NOT NULL
        CONSTRAINT chk_bank_webhooks_sig CHECK (char_length(signature) BETWEEN 10 AND 160),
    http_status INTEGER,
    attempts INTEGER NOT NULL DEFAULT 1
        CONSTRAINT chk_bank_webhooks_attempts CHECK (attempts > 0 AND attempts <= 10),
    response_body TEXT NOT NULL DEFAULT ''
        CONSTRAINT chk_bank_webhooks_resp CHECK (char_length(response_body) <= 1000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS bank_outbox_events (
    id UUID PRIMARY KEY,
    aggregate_type TEXT NOT NULL
        CONSTRAINT chk_bank_outbox_agg_type CHECK (
            btrim(aggregate_type) <> '' AND char_length(aggregate_type) <= 80
        ),
    aggregate_id TEXT NOT NULL
        CONSTRAINT chk_bank_outbox_agg_id CHECK (
            btrim(aggregate_id) <> '' AND char_length(aggregate_id) <= 80
        ),
    event_type TEXT NOT NULL
        CONSTRAINT chk_bank_outbox_event_type CHECK (
            btrim(event_type) <> '' AND char_length(event_type) <= 80
        ),
    target_url TEXT NOT NULL
        CONSTRAINT chk_bank_outbox_url CHECK (
            char_length(target_url) <= 500 AND target_url LIKE 'http%'
        ),
    payload_json JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CONSTRAINT chk_bank_outbox_status CHECK (
            status IN ('pending', 'published', 'failed')
        ),
    attempts INTEGER NOT NULL DEFAULT 0
        CONSTRAINT chk_bank_outbox_attempts CHECK (attempts >= 0 AND attempts <= 20),
    next_retry_at TIMESTAMPTZ,
    last_error TEXT
        CONSTRAINT chk_bank_outbox_error CHECK (
            last_error IS NULL OR char_length(last_error) <= 1000
        ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    published_at TIMESTAMPTZ
);

-- ============================================================================
-- НЕРУЙНІВНІ МІГРАЦІЇ ЖИВОЇ bank_db (6 -> 10 табл., композитний UNIQUE, chk_bank_*)
-- ============================================================================

ALTER TABLE accounts
    ADD COLUMN IF NOT EXISTS user_id BIGINT REFERENCES bank_users(id) ON DELETE SET NULL;

DO $$
DECLARE
    rec RECORD;
    chk_def RECORD;
BEGIN
    -- 1. Замінюємо глобальний UNIQUE (idempotency_key) на композитний (merchant_id, idempotency_key)
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'invoices_idempotency_key_key'
          AND conrelid = 'invoices'::regclass
    ) THEN
        ALTER TABLE invoices DROP CONSTRAINT invoices_idempotency_key_key;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'uq_bank_invoices_merchant_idem'
          AND conrelid = 'invoices'::regclass
    ) THEN
        ALTER TABLE invoices
            ADD CONSTRAINT uq_bank_invoices_merchant_idem
            UNIQUE (merchant_id, idempotency_key);
    END IF;

    -- 2. Гарантуємо наявність усіх іменованих CHECK-обмежень (chk_bank_*) на живій БД
    FOR chk_def IN
        SELECT * FROM (VALUES
            ('accounts', 'chk_bank_accounts_type', $c$account_type IN ('customer', 'merchant', 'treasury')$c$),
            ('accounts', 'chk_bank_accounts_balance', $c$account_type = 'treasury' OR balance >= 0$c$),
            ('merchants', 'chk_bank_merchants_code', $c$btrim(code) <> '' AND char_length(code) <= 40$c$),
            ('merchants', 'chk_bank_merchants_name', $c$btrim(name) <> '' AND char_length(name) <= 160$c$),
            ('merchants', 'chk_bank_merchants_url', $c$char_length(webhook_url) <= 500 AND webhook_url LIKE 'http%'$c$),
            ('cards', 'chk_bank_cards_label', $c$btrim(card_label) <> '' AND char_length(card_label) <= 100$c$),
            ('cards', 'chk_bank_cards_brand', $c$brand IN ('VISA', 'MASTERCARD')$c$),
            ('cards', 'chk_bank_cards_last4', $c$last4 ~ '^[0-9]{4}$'$c$),
            ('cards', 'chk_bank_cards_exp_month', $c$exp_month BETWEEN 1 AND 12$c$),
            ('cards', 'chk_bank_cards_exp_year', $c$exp_year BETWEEN 2025 AND 2040$c$),
            ('invoices', 'chk_bank_invoices_ext_id', $c$btrim(external_order_id) <> '' AND char_length(external_order_id) <= 80$c$),
            ('invoices', 'chk_bank_invoices_amount', $c$amount > 0$c$),
            ('invoices', 'chk_bank_invoices_currency', $c$currency IN ('UAH', 'USD', 'EUR')$c$),
            ('invoices', 'chk_bank_invoices_email', $c$char_length(customer_email) <= 254$c$),
            ('invoices', 'chk_bank_invoices_status', $c$status IN ('pending', 'paid', 'declined', 'refunded', 'expired')$c$),
            ('invoices', 'chk_bank_invoices_return_url', $c$char_length(return_url) <= 500 AND return_url LIKE 'http%'$c$),
            ('invoices', 'chk_bank_invoices_receipt', $c$bank_receipt_code IS NULL OR char_length(bank_receipt_code) <= 60$c$),
            ('invoices', 'chk_bank_invoices_decline', $c$decline_reason IS NULL OR char_length(decline_reason) <= 300$c$),
            ('ledger_entries', 'chk_bank_ledger_entry_type', $c$entry_type IN ('debit', 'credit')$c$),
            ('ledger_entries', 'chk_bank_ledger_amount', $c$amount > 0$c$),
            ('ledger_entries', 'chk_bank_ledger_signed_match', $c$(entry_type = 'debit' AND signed_amount = -amount) OR (entry_type = 'credit' AND signed_amount = amount)$c$),
            ('webhook_deliveries', 'chk_bank_webhooks_event', $c$btrim(event_type) <> '' AND char_length(event_type) <= 80$c$),
            ('webhook_deliveries', 'chk_bank_webhooks_url', $c$char_length(target_url) <= 500 AND target_url LIKE 'http%'$c$),
            ('webhook_deliveries', 'chk_bank_webhooks_sig', $c$char_length(signature) BETWEEN 10 AND 160$c$),
            ('webhook_deliveries', 'chk_bank_webhooks_attempts', $c$attempts > 0 AND attempts <= 10$c$),
            ('webhook_deliveries', 'chk_bank_webhooks_resp', $c$char_length(response_body) <= 1000$c$)
        ) AS t(tbl, cname, expr)
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_constraint
            WHERE conname = chk_def.cname
              AND conrelid = format('%I.%I', current_schema(), chk_def.tbl)::regclass
        ) THEN
            EXECUTE format(
                'ALTER TABLE %I.%I ADD CONSTRAINT %I CHECK (%s)',
                current_schema(),
                chk_def.tbl,
                chk_def.cname,
                chk_def.expr
            );
        END IF;
    END LOOP;

    -- 3. Прибираємо застарілі безіменні *_check на живій bank_db (включно з cards_last4_check)
    FOR rec IN
        SELECT c.relname AS tbl_name, con.conname AS con_name
        FROM pg_constraint con
        JOIN pg_class c ON c.oid = con.conrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = current_schema()
          AND con.contype = 'c'
          AND con.conname NOT LIKE 'chk_bank_%'
    LOOP
        EXECUTE format(
            'ALTER TABLE %I.%I DROP CONSTRAINT IF EXISTS %I',
            current_schema(),
            rec.tbl_name,
            rec.con_name
        );
    END LOOP;
END
$$;

-- ============================================================================
-- ІНДЕКСИ ПРОДАКШЕН-ЗАПИТІВ CORPUS BANK (14 індексів)
-- ============================================================================

CREATE UNIQUE INDEX IF NOT EXISTS idx_bank_users_email_lower
    ON bank_users (LOWER(email));
CREATE INDEX IF NOT EXISTS idx_bank_sessions_user
    ON bank_sessions (bank_user_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_bank_accounts_email ON accounts (LOWER(owner_email));
CREATE INDEX IF NOT EXISTS idx_bank_accounts_user
    ON accounts (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_bank_cards_account ON cards (account_id);
CREATE INDEX IF NOT EXISTS idx_bank_invoices_merchant_order
    ON invoices (merchant_id, external_order_id);
CREATE INDEX IF NOT EXISTS idx_bank_invoices_status ON invoices (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_bank_invoices_payer_account
    ON invoices (payer_account_id) WHERE payer_account_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_bank_refunds_invoice
    ON refunds (invoice_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_bank_ledger_account_created
    ON ledger_entries (account_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_bank_ledger_tx_group ON ledger_entries (tx_group_id);
CREATE INDEX IF NOT EXISTS idx_bank_ledger_invoice
    ON ledger_entries (invoice_id) WHERE invoice_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_bank_webhooks_invoice
    ON webhook_deliveries (invoice_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_bank_outbox_pending
    ON bank_outbox_events (next_retry_at NULLS FIRST, created_at ASC)
    WHERE status = 'pending';
