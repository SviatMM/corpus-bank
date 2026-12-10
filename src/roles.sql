-- PostgreSQL 18 Ролі найменших привілеїв для незалежної БД bank_db
-- Застосунок CORPUS BANK працює під bank_app (NOSUPERUSER, DML + append-only ledger).
-- Аналітика / звірка працює під bank_readonly (лише SELECT).

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bank_app') THEN
        CREATE ROLE bank_app LOGIN PASSWORD 'bank_app_dev_pass'
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bank_readonly') THEN
        CREATE ROLE bank_readonly LOGIN PASSWORD 'bank_ro_dev_pass'
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
END
$$;

GRANT CONNECT ON DATABASE bank_db TO bank_app;
GRANT USAGE ON SCHEMA public TO bank_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO bank_app;
REVOKE UPDATE, DELETE ON TABLE public.ledger_entries FROM bank_app;
GRANT SELECT, INSERT ON TABLE public.ledger_entries TO bank_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO bank_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO bank_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO bank_app;

GRANT CONNECT ON DATABASE bank_db TO bank_readonly;
GRANT USAGE ON SCHEMA public TO bank_readonly;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO bank_readonly;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT ON TABLES TO bank_readonly;
