"""SQLite storage, key management, and single-path HMAC-SHA256 chain writer."""

import hashlib
import hmac
import os
import secrets
import sqlite3
from datetime import datetime

from tel.canonical import canonicalize

DEFAULT_DB = "logs_v2.db"
KEY_BYTES = 32


def connect_db(db_path=DEFAULT_DB):
    """Open SQLite database and ensure the v2 entries table exists."""
    conn = sqlite3.connect(db_path)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS entries (
            seq          INTEGER PRIMARY KEY,
            ts           TEXT,
            ts_raw       TEXT NOT NULL,
            year_assumed INTEGER,
            event_type   TEXT NOT NULL,
            description  TEXT NOT NULL,
            source       TEXT NOT NULL,
            tag          TEXT NOT NULL
        )
    """)
    conn.commit()
    return conn


def generate_key(out_path):
    """Generate a 32-byte random HMAC key and write it hex-encoded with 0o600 permissions."""
    if os.path.exists(out_path):
        raise FileExistsError(f"Refusing to overwrite existing key file: {out_path}")
    parent = os.path.dirname(os.path.abspath(out_path))
    if parent and not os.path.exists(parent):
        os.makedirs(parent, exist_ok=True)
    key = secrets.token_bytes(KEY_BYTES)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(out_path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(key.hex() + "\n")
    try:
        os.chmod(out_path, 0o600)
    except OSError:
        pass


def load_key(key_file=None):
    """Load and validate the 32-byte hex-encoded HMAC key from key_file or TEL_KEY_FILE."""
    path = key_file or os.environ.get("TEL_KEY_FILE")
    if not path:
        raise ValueError("No key file specified. Pass --key-file or set TEL_KEY_FILE.")
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Key file not found: {path}")
    try:
        with open(path, "r", encoding="ascii") as f:
            raw = f.read().strip()
    except OSError as exc:
        raise OSError(f"Cannot read key file '{path}': {exc}") from exc
    try:
        key = bytes.fromhex(raw)
    except ValueError as exc:
        raise ValueError(f"Key file '{path}' is not valid hex.") from exc
    if len(key) != KEY_BYTES:
        raise ValueError(
            f"Key file '{path}' must be {KEY_BYTES} bytes ({KEY_BYTES * 2} hex chars), got {len(key)} bytes."
        )
    return key


def append_entry(conn, key, ts, ts_raw, year_assumed, event_type, description, source):
    """Append a single entry to the HMAC chain inside an immediate transaction."""
    if conn.in_transaction:
        conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute("SELECT seq, tag FROM entries ORDER BY seq DESC LIMIT 1").fetchone()
        if row is None:
            last_seq = 0
            prev_tag = b"\x00" * 32
        else:
            last_seq = row[0]
            prev_tag = bytes.fromhex(row[1])

        seq = last_seq + 1
        data = canonicalize(seq, ts, ts_raw, year_assumed, event_type, description, source)
        tag = hmac.new(key, seq.to_bytes(8, "big") + prev_tag + data, hashlib.sha256).hexdigest()

        conn.execute(
            """
            INSERT INTO entries (seq, ts, ts_raw, year_assumed, event_type, description, source, tag)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (seq, ts, ts_raw, year_assumed, event_type, description, source, tag),
        )
        conn.commit()
        return seq, tag
    except Exception:
        conn.rollback()
        raise


def get_head(conn):
    """Return (seq, tag) of the latest entry, or None if the database is empty."""
    return conn.execute("SELECT seq, tag FROM entries ORDER BY seq DESC LIMIT 1").fetchone()


def export_head(conn, out_path=None):
    """Print the latest chain head and optionally append it to an off-host anchor file."""
    head = get_head(conn)
    if head is None:
        print("[!] Database is empty; no head to export.")
        return None
    out = f"seq={head[0]} tag={head[1]}"
    print(out)
    if out_path:
        parent = os.path.dirname(os.path.abspath(out_path))
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
        with open(out_path, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now().isoformat()} {out}\n")
        print(f"[+] Appended anchor to {out_path}")
    return out


def event_add(conn, key):
    """Prompt the user for event details and append a manual entry."""
    now_iso = datetime.now().isoformat()
    event_type = input("Enter Event Type: ").strip().upper()
    description = input("Description of Event: ").strip()
    if not event_type or not description:
        print("[!] Event type and description cannot be empty.")
        return
    seq, tag = append_entry(conn, key, now_iso, now_iso, None, event_type, description, "manual")
    print(f"\n[+] Entry #{seq} added successfully! Tag: {tag[:24]}...")


def display_logs(conn):
    """Display all entries in the v2 database."""
    rows = conn.execute(
        "SELECT seq, ts, event_type, source, description, tag FROM entries ORDER BY seq ASC"
    ).fetchall()
    if not rows:
        print("\n[!] No entries found. Database is empty.")
        return
    print(f"\n{'Seq':<6} {'Timestamp':<26} {'Source':<14} {'Event':<16} {'Description':<30} {'Tag (first 16)'}")
    print("=" * 112)
    for seq, ts, event_type, source, description, tag in rows:
        ts_disp = ts if ts is not None else "(unparsed)"
        print(f"{seq:<6} {ts_disp:<26} {source:<14} {event_type:<16} {description[:28]:<30} {tag[:16]}...")
