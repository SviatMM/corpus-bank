"""Базова ревізія 10-табличної схеми bank_db (3NF, 14 індексів, chk_bank_*)."""

from collections.abc import Sequence
from pathlib import Path

from alembic import op

revision: str = "0001_baseline"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA_SQL_PATH = Path(__file__).resolve().parents[2] / "src" / "schema.sql"


def upgrade() -> None:
    """Застосувати базову ідемпотентну 10-табличну схему CORPUS BANK."""
    # 1. Зчитуємо канонічний DDL 10 таблиць, CHECK-обмежень та 14 індексів bank_db
    schema_sql = SCHEMA_SQL_PATH.read_text(encoding="utf-8")

    # 2. Виконуємо сирий DDL напряму через psycopg3-драйвер без парсингу :param
    op.get_bind().exec_driver_sql(schema_sql)


def downgrade() -> None:
    """Заблокувати руйнівний відкат baseline-ревізії фінансового леджера."""
    raise NotImplementedError(
        "Руйнівний відкат baseline-схеми bank_db заборонено "
        "для збереження фінансового леджера."
    )
