# Tamper-Evident Logging System (v2)

A Python standard-library logging system that chains normalized log entries into SQLite (`logs_v2.db`) using **HMAC-SHA256**, **canonical JSON serialization**, and **monotonic sequence numbers**. Any modification, deletion, insertion, or reordering of stored entries is detected by the verifier.

## Project Structure

```text
Tamper-Evident-Logging-System/
├── tamper_evident.py       # Single main entrypoint (interactive menu + CLI subcommands)
├── tel/                    # Core package
│   ├── __init__.py
│   ├── canonical.py        # NFC Unicode normalization & canonical JSON serialization
│   ├── normalizer.py       # Log parsers, UNPARSED fallback, & import pipeline
│   ├── storage.py          # Key management, SQLite schema, & single write path (append_entry)
│   ├── verifier.py         # HMAC chain & head-anchor verification engine
│   └── demo_attack.py      # v1 vs v2 attack demonstration
├── tests/
│   └── test_integrity.py   # 10-test unittest suite
├── Logs/                   # Sample log files
└── logs.db                 # Legacy v1 SQLite database (kept untouched)
```

## Threat Model

- **Attacker capability:** Can read and write the SQLite database (`logs_v2.db`) and raw log files (e.g. a compromised host or malicious insider), but does **not** possess the secret HMAC key.
- **What v2 detects:**
  - Edits to any field (`ts`, `ts_raw`, `year_assumed`, `event_type`, `description`, `source`, `seq`, `tag`).
  - Deletions of first or middle entries (detected via `seq` gaps and broken `prev_tag` links).
  - Insertions and reordering/swapping of entries.
  - Truncation of the newest entries **when** `--expected-head` is supplied.
- **What v2 does NOT detect:**
  - An attacker who also steals the HMAC key can forge valid tags and rewrite the chain.
  - Truncation of the newest entries cannot be detected without an externally stored chain head (`--expected-head`).

## Design (6 Core Principles)

1. **Canonicalization:** `tel/canonical.py` normalizes strings with Unicode NFC and serializes every record as sorted, compact UTF-8 JSON, eliminating field-boundary collisions.
2. **Sequence numbers:** The application assigns `seq = last_seq + 1` (starting at `1`) inside a `BEGIN IMMEDIATE` transaction so concurrent writers cannot create gaps or duplicates.
3. **HMAC chaining:** Every entry's tag is `HMAC-SHA256(key, seq.to_bytes(8, "big") + prev_tag + canonical_bytes)` through a single write path (`append_entry`).
4. **Key off-host:** A 32-byte random key is generated via `keygen` with `0600` permissions, stored outside the repository, and loaded via `--key-file` or `TEL_KEY_FILE`.
5. **Head anchoring:** `export-head` prints `seq=N tag=HEX` for the latest entry so it can be saved off-host (another machine, private repo, or email).
6. **Verifier:** `tamper_evident.py verify` walks the chain using recomputed tags (never trusting stored tags), checks `seq` continuity and `--expected-head`, and exits `0` (intact), `1` (tampered), or `2` (error).

## Usage

Everything runs through `tamper_evident.py`:

```bash
# 1. Generate a 32-byte HMAC key outside the repository
python tamper_evident.py keygen --out /path/outside/repo/tel.key

# 2. Import a log file non-interactively
python tamper_evident.py import --file Logs/Mac_2k.log --format macos --year 2024 --db logs_v2.db --key-file /path/outside/repo/tel.key

# 3. Launch the interactive menu
python tamper_evident.py --db logs_v2.db --key-file /path/outside/repo/tel.key

# 4. Export the current chain head (save off-host)
python tamper_evident.py export-head --db logs_v2.db

# 5. Verify the database
python tamper_evident.py verify --db logs_v2.db --key-file /path/outside/repo/tel.key
python tamper_evident.py verify --db logs_v2.db --key-file /path/outside/repo/tel.key --expected-head "seq=2000 tag=<hex>" --json

# 6. Run the v1 vs v2 attack demo and test suite
python tamper_evident.py demo
python -m unittest discover -s tests -v
```

## Supported Log Formats

| Format (`--format`) | Source | Year Required | Status |
|---|---|---|---|
| `ssh` | OpenSSH auth logs | Yes | Tested (`Logs/OpenSSH_2k.log`) |
| `linux` | Linux syslog | Yes | Tested (`Logs/Linux_2k.log`) |
| `macos` | macOS system log | Yes | Tested (`Logs/Mac_2k.log`) |
| `windows` | Windows CBS/component log | No | Tested (`Logs/Windows_2k.log`) |
| `apache_error` | Apache HTTP error log | No | Tested (`Logs/Apache_2k.log`) |
| `apache_access` | Apache HTTP access log | No | Implemented, **untested on a real sample** |
| `auto` | Auto-detect fallback | Depends | Supported (may misclassify macOS as Linux) |

Unrecognized non-empty lines are never dropped; they are stored with `event_type="UNPARSED"`, `ts=None`, `ts_raw=""`, and the full raw line in `description`.

## Limitations / Future Work

- **Timezones ignored:** Parsed timestamps omit timezone offsets (the original string is preserved in `ts_raw`).
- **One year per file:** Syslog-style formats (`ssh`, `linux`, `macos`) assume a single `--year` per file, which breaks across a New Year rollover.
- **Forward-secure key rotation:** Rotating the HMAC key (e.g., hash-ratcheting keys per epoch) is not yet implemented so past entries remain protected if a future key is compromised.
- **Periodic automatic anchoring:** Exporting and sending the chain head to a remote anchor server is currently manual (`export-head`).
