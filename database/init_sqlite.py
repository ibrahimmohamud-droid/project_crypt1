"""Create the local SQLite database without requiring Flask dependencies."""

from __future__ import annotations

import sqlite3
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "securechatpki.sqlite3"
SCHEMA_PATH = BASE_DIR / "schema.sql"


def initialize_database() -> Path:
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    schema = SCHEMA_PATH.read_text(encoding="utf-8")
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.executescript(schema)
        connection.commit()
    return DATABASE_PATH


if __name__ == "__main__":
    path = initialize_database()
    print(f"SQLite database ready: {path}")
