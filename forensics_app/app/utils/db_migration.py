"""
app/utils/db_migration.py - Safe Backward-Compatible SQLite Schema Migrations
=============================================================================
Ensures all required columns for strict user data isolation, investigation accuracy,
and finding classifications exist in the SQLite database without recreating tables.
"""
import logging
from sqlalchemy import text

logger = logging.getLogger(__name__)

MIGRATIONS = [
    # Table name, column name, column definition
    ("investigations", "owner_id", "INTEGER"),
    ("investigations", "objective", "TEXT"),
    ("investigations", "investigation_type", "VARCHAR(100) DEFAULT 'Insider Threat'"),
    ("investigations", "processing_status", "VARCHAR(50) DEFAULT 'Created'"),
    ("evidence", "owner_id", "INTEGER"),
    ("exported_reports", "user_id", "INTEGER"),
    ("investigation_findings", "finding_id", "VARCHAR(50)"),
    ("investigation_findings", "analysis_method", "VARCHAR(100)"),
    ("investigation_findings", "confidence_level", "VARCHAR(20) DEFAULT 'HIGH'"),
    ("investigation_findings", "limitations", "TEXT"),
    ("investigation_findings", "timestamp_ref", "VARCHAR(50)"),
]


def apply_schema_migrations(engine) -> None:
    """
    Inspects existing SQLite tables using PRAGMA table_info and safely appends
    any missing columns using ALTER TABLE ... ADD COLUMN.
    Preserves all existing records, primary keys, and foreign relationships.
    """
    with engine.connect() as conn:
        for table_name, column_name, col_def in MIGRATIONS:
            try:
                # Check if table exists
                check_table = conn.execute(
                    text("SELECT name FROM sqlite_master WHERE type='table' AND name=:tbl"),
                    {"tbl": table_name}
                ).fetchone()
                if not check_table:
                    continue

                # Check existing columns
                cols_info = conn.execute(text(f"PRAGMA table_info({table_name})")).fetchall()
                existing_cols = {col[1] for col in cols_info}

                if column_name not in existing_cols:
                    logger.info(f"[Migration] Adding column '{column_name}' to table '{table_name}'")
                    conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {col_def}"))
                    conn.commit()
            except Exception as e:
                logger.warning(f"[Migration] Error adding {column_name} to {table_name}: {e}")
