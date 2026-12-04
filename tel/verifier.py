"""Verification engine for the v2 tamper-evident log chain."""

import hashlib
import hmac
import os
import re
import sqlite3

from tel.canonical import canonicalize

_HEAD_RE = re.compile(r"^seq=(\d+)\s+tag=([0-9a-fA-F]{64})$")
_ANCHOR_LINE_RE = re.compile(r"(seq=\d+\s+tag=[0-9a-fA-F]{64})$")


def parse_expected_head(head_str):
    """Parse 'seq=N tag=HEX' into (int, str) or raise ValueError."""
    match = _HEAD_RE.match(head_str.strip())
    if not match:
        raise ValueError("Expected head must have format 'seq=N tag=HEX' (64 hex chars).")
    return int(match.group(1)), match.group(2).lower()


def load_anchor_head(anchor_path):
    """Read the last non-empty line from an anchor file and return 'seq=N tag=HEX'."""
    if not os.path.isfile(anchor_path):
        raise FileNotFoundError(f"Anchor file not found: {anchor_path}")
    with open(anchor_path, "r", encoding="utf-8") as f:
        lines = [line.strip() for line in f if line.strip()]
    if not lines:
        raise ValueError(f"Anchor file is empty: {anchor_path}")
    match = _ANCHOR_LINE_RE.search(lines[-1])
    if not match:
        raise ValueError(f"Malformed anchor line in '{anchor_path}': {lines[-1]}")
    return match.group(1)


def verify_conn(conn, key, expected_head=None):
    """Verify the entire HMAC chain on an open SQLite connection and return a result dict."""
    exp_head_parsed = parse_expected_head(expected_head) if expected_head is not None else None

    rows = conn.execute(
        "SELECT seq, ts, ts_raw, year_assumed, event_type, description, source, tag "
        "FROM entries ORDER BY seq ASC"
    ).fetchall()

    prev_tag = b"\x00" * 32
    expected_seq = 1
    first_failure = None
    broken = False
    verified_count = 0
    after_break_count = 0
    last_seq = 0
    last_tag = "0" * 64
    anchored_tag = None

    for seq, ts, ts_raw, year_assumed, event_type, description, source, tag_hex in rows:
        if seq > expected_seq:
            if first_failure is None:
                first_failure = {
                    "seq": expected_seq,
                    "type": "MISSING_ENTRIES",
                    "detail": f"Missing {seq - expected_seq} entry(ies) before seq={seq}",
                }
            broken = True
        elif seq < expected_seq:
            if first_failure is None:
                first_failure = {
                    "seq": seq,
                    "type": "DUPLICATE_SEQ",
                    "detail": f"Duplicate or out-of-order seq={seq}",
                }
            broken = True

        expected_seq = seq + 1

        data = canonicalize(seq, ts, ts_raw, year_assumed, event_type, description, source)
        expected_tag = hmac.new(
            key, seq.to_bytes(8, "big") + prev_tag + data, hashlib.sha256
        ).digest()

        tag_match = False
        try:
            stored_tag = bytes.fromhex(tag_hex)
            if len(stored_tag) == 32:
                tag_match = hmac.compare_digest(expected_tag, stored_tag)
        except ValueError:
            tag_match = False

        if not tag_match:
            if first_failure is None:
                first_failure = {
                    "seq": seq,
                    "type": "MODIFIED_ENTRY",
                    "detail": f"HMAC tag mismatch at seq={seq}",
                }
            broken = True

        if broken:
            if first_failure is not None and first_failure["seq"] != seq:
                after_break_count += 1
        else:
            verified_count += 1

        # Always advance using the recomputed tag, never the stored tag
        prev_tag = expected_tag
        last_seq = seq
        last_tag = tag_hex
        if exp_head_parsed is not None and seq == exp_head_parsed[0]:
            anchored_tag = tag_hex

    not_checked = []
    if len(rows) == 0 and exp_head_parsed is None:
        not_checked.append("database is empty: a wiped table cannot be distinguished from a new one without an expected head")
        not_checked.append("no expected head supplied: truncation of the newest entries cannot be detected")
        return {
            "status": "EMPTY",
            "intact": False,
            "verified_count": 0,
            "total_entries": 0,
            "after_break_count": 0,
            "first_failure": None,
            "head": None,
            "not_checked": not_checked,
        }

    if exp_head_parsed is not None:
        exp_seq, exp_tag = exp_head_parsed
        if last_seq < exp_seq:
            missing = exp_seq - last_seq
            if first_failure is None:
                first_failure = {
                    "seq": last_seq + 1,
                    "type": "TRUNCATED",
                    "detail": f"TRUNCATED ({missing} entries missing): expected seq={exp_seq}, got seq={last_seq}",
                }
            broken = True
        elif anchored_tag is None:
            if first_failure is None:
                first_failure = {
                    "seq": exp_seq,
                    "type": "HEAD_MISMATCH",
                    "detail": f"HEAD_MISMATCH: anchored seq={exp_seq} is missing",
                }
            broken = True
        elif not hmac.compare_digest(anchored_tag.lower(), exp_tag):
            if first_failure is None:
                first_failure = {
                    "seq": exp_seq,
                    "type": "HEAD_MISMATCH",
                    "detail": f"HEAD_MISMATCH: expected seq={exp_seq} tag={exp_tag[:16]}..., got tag={anchored_tag[:16]}...",
                }
            broken = True
        elif last_seq > exp_seq:
            newer = last_seq - exp_seq
            not_checked.append(
                f"anchor at seq={exp_seq} satisfied; {newer} newer entries are not covered by this anchor. Export a fresh head."
            )
    else:
        not_checked.append("no expected head supplied: truncation of the newest entries cannot be detected")

    return {
        "status": "TAMPERED" if broken else "OK",
        "intact": not broken,
        "verified_count": verified_count,
        "total_entries": len(rows),
        "after_break_count": after_break_count,
        "first_failure": first_failure,
        "head": {"seq": last_seq, "tag": last_tag} if rows else None,
        "not_checked": not_checked,
    }


def verify_chain(db_path, key, expected_head=None):
    """Open db_path read-only and verify its HMAC log chain."""
    if not os.path.isfile(db_path):
        raise FileNotFoundError(f"Database file not found: {db_path}")
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        return verify_conn(conn, key, expected_head=expected_head)
    finally:
        conn.close()


def format_human(result):
    """Format verification result dict into human-readable output."""
    lines = []
    if result["status"] == "EMPTY":
        lines.append("[!] EMPTY DATABASE: 0 of 0 entries verified.")
    elif result["intact"]:
        lines.append(f"[*] CHAIN INTACT: {result['verified_count']} of {result['total_entries']} entries verified.")
    else:
        ff = result["first_failure"]
        lines.append(
            f"[!] TAMPERING DETECTED at seq={ff['seq']} ({ff['type']}): {ff['detail']}"
        )
        lines.append(
            f"    Verified before break: {result['verified_count']} / {result['total_entries']} entries"
            + (f" ({result['after_break_count']} entries after break)" if result["after_break_count"] else "")
        )
    for note in result.get("not_checked", []):
        lines.append(f"    Note (not checked): {note}")
    return "\n".join(lines)
