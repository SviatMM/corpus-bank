"""Точка входу Vercel Python Runtime (ASGI) для мікросервісу CORPUS BANK."""

import sys
from pathlib import Path

# 1. Додаємо каталог src до sys.path перед імпортом FastAPI-додатку
_SRC_DIR = str(Path(__file__).resolve().parent / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

# 2. Реекспортуємо ASGI-додаток CORPUS BANK для Vercel Functions
from bank_api import app  # noqa: E402

__all__ = ["app"]
