import os
import sqlite3
from pathlib import Path
from typing import Any, Iterable, Optional


DB_FILENAME = "vault.db"


def get_db_path() -> str:
    return str(Path(__file__).resolve().parent.parent / DB_FILENAME)


def get_connection() -> sqlite3.Connection:
    path = get_db_path()
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """
    Initialize database schema for users and password entries.
    """
    conn = get_connection()
    try:
        cur = conn.cursor()
        # 基础表创建（若不存在）
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                salt BLOB NOT NULL,
                key_hash BLOB NOT NULL,
                kdf_iterations INTEGER NOT NULL
            );
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS password_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                iv BLOB NOT NULL,
                tag BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """
        )

        # 迁移 users 表新增列（向后兼容旧版本数据库）
        cur.execute("PRAGMA table_info(users)")
        existing_cols = {row[1] for row in cur.fetchall()}
        migrations = []
        if "display_name" not in existing_cols:
            migrations.append("ALTER TABLE users ADD COLUMN display_name TEXT")
        if "avatar" not in existing_cols:
            migrations.append("ALTER TABLE users ADD COLUMN avatar TEXT")
        if "failed_attempts" not in existing_cols:
            migrations.append(
                "ALTER TABLE users ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0"
            )
        if "locked_until" not in existing_cols:
            migrations.append("ALTER TABLE users ADD COLUMN locked_until TEXT")
        if "last_login_at" not in existing_cols:
            migrations.append("ALTER TABLE users ADD COLUMN last_login_at TEXT")
        for sql in migrations:
            cur.execute(sql)

        conn.commit()
    finally:
        conn.close()


def execute(
    sql: str,
    params: Iterable[Any] | None = None,
    *,
    commit: bool = False,
) -> sqlite3.Cursor:
    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(sql, params or [])
        if commit:
            conn.commit()
        return cur
    finally:
        conn.close()


def query_all(sql: str, params: Iterable[Any] | None = None) -> list[sqlite3.Row]:
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(sql, params or [])
        rows = cur.fetchall()
        return rows
    finally:
        conn.close()


def query_one(sql: str, params: Iterable[Any] | None = None) -> Optional[sqlite3.Row]:
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(sql, params or [])
        row = cur.fetchone()
        return row
    finally:
        conn.close()

