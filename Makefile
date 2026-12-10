# ==============================================================================
# CORPUS BANK · Makefile для локальної розробки, міграцій і перевірок (v0.2.0)
# Оркестрація 7-контейнерного Docker-стеку живе в ../corpus-infra/Makefile
# ==============================================================================

.DEFAULT_GOAL := help

.PHONY: help dev migrate alembic-current alembic-stamp lint format test

help: ## Показати список доступних команд corpus-bank
	@echo "CORPUS BANK (v0.2.0) — доступні команди:"
	@grep -E '^[a-zA-Z0-9_-]+:.*##' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

dev: ## Запустити локальний FastAPI-сервер CORPUS BANK (:8101) із hot-reload
	env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
		-u ALL_PROXY -u all_proxy -u SSL_CERT_FILE \
		PYTHONPATH=src uv run uvicorn bank_api:app --host 127.0.0.1 --port 8101 --reload

migrate: ## Застосувати схему bank_db (10 табл.), сідінг і ролі bank_app / bank_readonly
	PYTHONPATH=src uv run python -c "from pathlib import Path; from db import get_bank_connection, init_bank_db; init_bank_db(); sql_text = Path('src/roles.sql').read_text(encoding='utf-8'); conn = get_bank_connection(); conn.execute(sql_text); conn.commit(); conn.close(); print('OK: схему bank_db і ролі застосовано.')"

alembic-current: ## Показати поточну ревізію Alembic у bank_db
	uv run alembic current

alembic-stamp: ## Зафіксувати поточну схему bank_db на ревізії 0001_baseline
	uv run alembic stamp 0001_baseline

lint: ## Перевірити стиль і форматування коду через ruff та синтаксис JS
	uv run ruff check
	uv run ruff format --check
	@for f in src/static/bank.js src/static/icons.js; do \
		node --check "$$f" || exit 1; \
	done

format: ## Автоматично виправити імпорти та відформатувати код через ruff
	uv run ruff check --fix
	uv run ruff format

test: ## Запустити автономні юніт-тести corpus-bank через pytest
	PYTHONPATH=src uv run pytest -v
