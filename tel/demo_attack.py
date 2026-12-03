"""Project demo: shows how v2 HMAC chaining defeats an attacker who lacks the key,
whereas v1 plain SHA-256 chaining is defeated by recomputing the hash chain."""

import hashlib
import os
import sqlite3
import tempfile

from tel.canonical import canonicalize
from tel.storage import append_entry, connect_db, generate_key, load_key
from tel.verifier import format_human, verify_chain


def v1_hash(timestamp, event_type, description, prev_hash):
    """Compute the legacy v1 plain SHA-256 hash."""
    return hashlib.sha256((timestamp + event_type + description + prev_hash).encode()).hexdigest()


def run_demo():
    """Run both (a) v2 attack failure and (b) v1 attack success in a temp directory."""
    with tempfile.TemporaryDirectory() as tmpdir:
        key_path = os.path.join(tmpdir, "demo.key")
        generate_key(key_path)
        key = load_key(key_path)

        # --- Part (a): v2 HMAC-SHA256 database ---
        v2_db = os.path.join(tmpdir, "demo_v2.db")
        conn = connect_db(v2_db)
        entries = [
            ("2024-05-01T10:00:00", "LOGIN", "Accepted password for 'admin' from 10.0.0.5"),
            ("2024-05-01T10:01:00", "SUDO", "admin executed /usr/bin/systemctl restart nginx"),
            ("2024-05-01T10:02:00", "LOGOUT", "Session closed for 'admin'"),
        ]
        for ts, et, desc in entries:
            append_entry(conn, key, ts, ts, None, et, desc, "manual")

        print("=== (a) v2: Attacker edits seq=2 and recomputes plain SHA-256 chain (no HMAC key) ===")
        conn.execute("UPDATE entries SET description = 'admin executed /bin/ls' WHERE seq = 2")
        rows = conn.execute(
            "SELECT seq, ts, ts_raw, year_assumed, event_type, description, source FROM entries ORDER BY seq ASC"
        ).fetchall()
        prev = b"\x00" * 32
        for seq, ts, ts_raw, yr, et, desc, src in rows:
            data = canonicalize(seq, ts, ts_raw, yr, et, desc, src)
            forged_sha256 = hashlib.sha256(seq.to_bytes(8, "big") + prev + data).digest()
            conn.execute("UPDATE entries SET tag = ? WHERE seq = ?", (forged_sha256.hex(), seq))
            prev = forged_sha256
        conn.commit()
        conn.close()

        result = verify_chain(v2_db, key)
        print(format_human(result))
        assert not result["intact"], "Expected v2 verification to fail!"

        # --- Part (b): v1 plain SHA-256 database ---
        print("\n=== (b) v1: Same attacker edits row 2 and recomputes plain SHA-256 chain ===")
        v1_db = os.path.join(tmpdir, "demo_v1.db")
        v1_conn = sqlite3.connect(v1_db)
        v1_conn.execute("""
            CREATE TABLE logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                description TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )
        """)
        prev_h = "0" * 64
        for ts, et, desc in entries:
            h = v1_hash(ts, et, desc, prev_h)
            v1_conn.execute(
                "INSERT INTO logs (timestamp, event_type, description, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?)",
                (ts, et, desc, prev_h, h),
            )
            prev_h = h
        v1_conn.commit()

        # Attacker modifies row 2 and re-chains rows 2..3 using public SHA-256
        v1_conn.execute("UPDATE logs SET description = 'admin executed /bin/ls' WHERE id = 2")
        v1_rows = v1_conn.execute("SELECT id, timestamp, event_type, description FROM logs ORDER BY id ASC").fetchall()
        prev_h = "0" * 64
        for row_id, ts, et, desc in v1_rows:
            h = v1_hash(ts, et, desc, prev_h)
            v1_conn.execute("UPDATE logs SET prev_hash = ?, entry_hash = ? WHERE id = ?", (prev_h, h, row_id))
            prev_h = h
        v1_conn.commit()

        # Simulate v1 verification
        tampered = False
        check_rows = v1_conn.execute(
            "SELECT id, timestamp, event_type, description, prev_hash, entry_hash FROM logs ORDER BY id ASC"
        ).fetchall()
        for i, (row_id, ts, et, desc, ph, eh) in enumerate(check_rows):
            expected_prev = "0" * 64 if i == 0 else check_rows[i - 1][5]
            if v1_hash(ts, et, desc, ph) != eh or ph != expected_prev:
                tampered = True
        v1_conn.close()
        print(f"v1 verification result after attack: {'FAILED' if tampered else 'PASSED (attack succeeded undetected!)'}")
        assert not tampered, "Expected v1 verification to be fooled!"
