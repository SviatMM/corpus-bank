# CORPUS BANK — Virtual PSP & Double-Entry Ledger (`corpus-bank`)

> Independent fintech microservice in the **CORPUS TERRAE** 4-repository ecosystem (`Database-per-Service` · FastAPI · PostgreSQL 18).

**Live Deployment:** [corpus-bank.vercel.app](https://corpus-bank.vercel.app)

## Overview

`corpus-bank` simulates an isolated Payment Service Provider (PSP) and ledger engine separated from the storefront (`corpus-store`) with zero shared database tables or cross-service imports.

## Key Engineering Features

- **Immutable Double-Entry Ledger:** Every payment capture and refund writes balanced `debit` and `credit` rows to `ledger_entries` using strict `Decimal` precision (`NUMERIC` columns) — never mutating balances blindly.
- **Cryptographic Webhook & API Security:** Timestamp-bound **HMAC-SHA256** request signing verified in constant time via `hmac.compare_digest` (replay & timing-attack protection) and idempotency keys preventing duplicate charges.
- **Transactional Outbox Relay:** Guarantees reliable asynchronous webhook delivery back to `corpus-store` after ledger commits.
- **Schema & Verification:** 10 PostgreSQL 18 tables, 14 indexes, Alembic migrations, **58 `pytest` tests** (24 unit + 34 integration), `mypy`, `ruff`, and an XSS-safe portal UI (`zero .innerHTML`).

## Quick Start

```bash
uv sync
uv run pytest tests/unit -q
uv run ruff check .
uv run mypy src
```

## Related Repositories

- [`corpus-store`](https://github.com/SviatMM/corpus-store) — Omnichannel E-Commerce Storefront ([Live](https://corpus-store.vercel.app))
- [`corpus-crm`](https://github.com/SviatMM/corpus-crm) — Customer Operations & CRM ([Live](https://corpus-crm-phi.vercel.app))
- [`corpus-infra`](https://github.com/SviatMM/corpus-infra) — Docker Compose Ecosystem Orchestration
