from __future__ import annotations

import argparse
import os
import sqlite3
import time
from pathlib import Path
from typing import Iterable, Optional

from crypto_core.key_derivation import derive_key
from crypto_core.aes_gcm import decrypt_payload
from storage.db import get_db_path


def _connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def _print_section(title: str) -> None:
    print("\n" + "=" * 80)
    print(title)
    print("=" * 80)


def _scan_bytes(haystack: bytes, needles: Iterable[str]) -> None:
    for s in needles:
        if not s:
            continue
        found = s.encode("utf-8", errors="ignore") in haystack
        print(f"- probe {s!r}: {'FOUND' if found else 'not found'}")


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    cur = conn.execute(f"PRAGMA table_info({table})")
    return {row["name"] for row in cur.fetchall()}


def check_schema(conn: sqlite3.Connection) -> None:
    _print_section("1) Schema checks (no plaintext password columns)")

    users_cols = _table_columns(conn, "users")
    entries_cols = _table_columns(conn, "password_entries")
    print("- users columns:", ", ".join(sorted(users_cols)))
    print("- password_entries columns:", ", ".join(sorted(entries_cols)))

    suspicious = {"password", "master_password", "plain_password", "notes_plain"}
    bad_users = users_cols & suspicious
    bad_entries = entries_cols & suspicious
    if bad_users or bad_entries:
        print("! WARNING: suspicious plaintext columns detected:")
        if bad_users:
            print("  - users:", ", ".join(sorted(bad_users)))
        if bad_entries:
            print("  - password_entries:", ", ".join(sorted(bad_entries)))
    else:
        print("- OK: no obvious plaintext password columns detected.")


def check_users_kdf(conn: sqlite3.Connection) -> None:
    _print_section("2) PBKDF2 salt / iterations sanity checks")
    rows = conn.execute("SELECT id, username, length(salt) AS salt_len, kdf_iterations FROM users").fetchall()
    if not rows:
        print("- No users found.")
        return
    salt_set = set()
    for r in rows:
        salt_set.add((r["salt_len"], r["username"]))  # just for display
    salts = conn.execute("SELECT hex(salt) AS s FROM users").fetchall()
    unique_salts = len({r["s"] for r in salts})
    print(f"- users count: {len(rows)}")
    print(f"- unique salts: {unique_salts}/{len(rows)}")
    for r in rows[:10]:
        print(f"  - user={r['username']}, salt_len={r['salt_len']}, iterations={r['kdf_iterations']}")
    if unique_salts != len(rows):
        print("! WARNING: duplicate salts detected. Salts should be unique per user.")


def benchmark_pbkdf2(iterations: int = 300_000) -> None:
    _print_section("3) PBKDF2 benchmark (rough)")
    password = "BenchmarkPassword!123"
    salt = os.urandom(32)
    t0 = time.perf_counter()
    _ = derive_key(password, salt, iterations)
    dt = (time.perf_counter() - t0) * 1000
    print(f"- iterations={iterations}, time_ms≈{dt:.1f}")
    print("- Note: recommended ~100-500ms depending on device; tune iterations accordingly.")


def scan_db_file(db_path: str, probes: list[str]) -> None:
    _print_section("4) Raw DB file plaintext scan (best-effort)")
    db_bytes = Path(db_path).read_bytes()
    if not probes:
        print("- No probes provided. Use --probe to scan for known plaintext fragments.")
        print("  Example: python security_audit.py --probe gmail --probe 123456")
        return
    _scan_bytes(db_bytes, probes)
    print(
        "- Tip: entry 'name' is stored in plaintext for listing/search; it's normal if probes match names."
    )


def tamper_detection_test(conn: sqlite3.Connection, db_path: str, username: Optional[str], master_password: Optional[str]) -> None:
    _print_section("5) AES-GCM tamper detection test (decrypt should fail on modified tag)")
    if not username or not master_password:
        print("- Skipped. Provide --username and --master-password to run this test.")
        return

    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not user:
        print(f"! ERROR: user {username!r} not found.")
        return

    key = derive_key(master_password, user["salt"], int(user["kdf_iterations"]))
    entry = conn.execute(
        "SELECT id, name, iv, tag, ciphertext FROM password_entries WHERE user_id = ? ORDER BY id LIMIT 1",
        (user["id"],),
    ).fetchone()
    if not entry:
        print("- No entries found for this user; add one entry then re-run.")
        return

    iv = entry["iv"]
    ciphertext = entry["ciphertext"]
    tag = entry["tag"]
    bad_tag = bytearray(tag)
    bad_tag[0] ^= 0x01  # flip one bit

    try:
        _ = decrypt_payload(key, iv, ciphertext, bytes(bad_tag))
        print("! WARNING: decrypt succeeded even with modified tag (unexpected).")
    except Exception:
        print("- OK: decrypt failed after tag tamper (integrity check works).")


def main() -> None:
    parser = argparse.ArgumentParser(description="Security audit helper for the local password manager.")
    parser.add_argument("--db", default=get_db_path(), help="Path to SQLite DB (default: project vault.db)")
    parser.add_argument("--probe", action="append", default=[], help="Plaintext probe string to search in raw DB bytes")
    parser.add_argument("--username", help="Username for tamper test (requires --master-password)")
    parser.add_argument("--master-password", dest="master_password", help="Master password for tamper test")
    parser.add_argument("--iterations", type=int, default=300_000, help="PBKDF2 iterations for benchmark")
    args = parser.parse_args()

    db_path = args.db
    if not Path(db_path).exists():
        raise SystemExit(f"DB not found: {db_path}")

    conn = _connect(db_path)
    try:
        check_schema(conn)
        check_users_kdf(conn)
        benchmark_pbkdf2(args.iterations)
        scan_db_file(db_path, args.probe)
        tamper_detection_test(conn, db_path, args.username, args.master_password)
    finally:
        conn.close()

    _print_section("Done")
    print("If anything looks suspicious, share the output and I can help interpret it.")


if __name__ == "__main__":
    main()

