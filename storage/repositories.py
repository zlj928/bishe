from __future__ import annotations

from datetime import datetime, timezone, timedelta
from typing import Optional, List, Dict, Any

from .db import query_one, query_all, get_connection


TZ_CN = timezone(timedelta(hours=8))


def create_user(username: str, salt: bytes, key_hash: bytes, iterations: int) -> int:
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO users (username, salt, key_hash, kdf_iterations, display_name, avatar, failed_attempts, locked_until, last_login_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, NULL, NULL)
            """,
            (username, salt, key_hash, iterations, username, None),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def get_user_by_username(username: str) -> Optional[dict]:
    row = query_one("SELECT * FROM users WHERE username = ?", (username,))
    return dict(row) if row else None


def get_user_by_id(user_id: int) -> Optional[dict]:
    row = query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    return dict(row) if row else None


def update_user_credentials(user_id: int, salt: bytes, key_hash: bytes, iterations: int) -> None:
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "UPDATE users SET salt = ?, key_hash = ?, kdf_iterations = ? WHERE id = ?",
            (salt, key_hash, iterations, user_id),
        )
        conn.commit()
    finally:
        conn.close()


def update_login_attempts(user_id: int, failed_attempts: int, locked_until: str | None) -> None:
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
            (failed_attempts, locked_until, user_id),
        )
        conn.commit()
    finally:
        conn.close()


def update_last_login(user_id: int) -> None:
    now = datetime.now(TZ_CN).isoformat(timespec="seconds")
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, user_id))
        conn.commit()
    finally:
        conn.close()


def update_user_profile(user_id: int, display_name: str, avatar: str | None) -> None:
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "UPDATE users SET display_name = ?, avatar = ? WHERE id = ?",
            (display_name, avatar, user_id),
        )
        conn.commit()
    finally:
        conn.close()


def list_users() -> List[dict]:
    rows = query_all(
        """
        SELECT id, username, display_name, avatar, last_login_at
        FROM users
        ORDER BY COALESCE(last_login_at, '') DESC, username ASC
        """
    )
    return [dict(r) for r in rows]


def list_entries(user_id: int, search: str | None = None) -> List[dict]:
    if search:
        like = f"%{search}%"
        rows = query_all(
            """
            SELECT * FROM password_entries
            WHERE user_id = ? AND name LIKE ?
            ORDER BY updated_at DESC
            """,
            (user_id, like),
        )
    else:
        rows = query_all(
            """
            SELECT * FROM password_entries
            WHERE user_id = ?
            ORDER BY updated_at DESC
            """,
            (user_id,),
        )
    return [dict(r) for r in rows]


def get_entry(entry_id: int, user_id: int) -> Optional[dict]:
    row = query_one(
        "SELECT * FROM password_entries WHERE id = ? AND user_id = ?",
        (entry_id, user_id),
    )
    return dict(row) if row else None


def create_entry(
    user_id: int,
    name: str,
    iv: bytes,
    tag: bytes,
    ciphertext: bytes,
) -> int:
    now = datetime.now(TZ_CN).isoformat(timespec="seconds")
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO password_entries (user_id, name, iv, tag, ciphertext, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, name, iv, tag, ciphertext, now, now),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def update_entry(
    entry_id: int,
    user_id: int,
    name: str,
    iv: bytes,
    tag: bytes,
    ciphertext: bytes,
) -> None:
    now = datetime.now(TZ_CN).isoformat(timespec="seconds")
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            UPDATE password_entries
            SET name = ?, iv = ?, tag = ?, ciphertext = ?, updated_at = ?
            WHERE id = ? AND user_id = ?
            """,
            (name, iv, tag, ciphertext, now, entry_id, user_id),
        )
        conn.commit()
    finally:
        conn.close()


def delete_entry(entry_id: int, user_id: int) -> None:
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "DELETE FROM password_entries WHERE id = ? AND user_id = ?",
            (entry_id, user_id),
        )
        conn.commit()
    finally:
        conn.close()

