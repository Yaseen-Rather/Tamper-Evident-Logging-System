"""Single CLI and menu-driven entrypoint for the Tamper-Evident Logging System (v2)."""

import argparse
import json
import os
import sys

from tel.demo_attack import run_demo
from tel.normalizer import VALID_FORMATS, import_logs, prompt_import_args
from tel.storage import (
    DEFAULT_DB,
    append_entry,
    connect_db,
    display_logs,
    event_add,
    export_head,
    generate_key,
    load_key,
)
from tel.verifier import format_human, load_anchor_head, parse_expected_head, verify_chain


def _setup_key_interactive(key_file):
    """Load an existing key or interactively prompt to load/generate one (never inside repo by default)."""
    if key_file or os.environ.get("TEL_KEY_FILE"):
        return load_key(key_file)

    while True:
        print("\n[Key Setup] No HMAC key loaded.")
        print("  1. Load an existing key file")
        print("  2. Generate a new key file (save outside repo, e.g. ..\\tel.key)")
        print("  3. Exit")
        choice = input("  Choose option: ").strip()

        if choice == "1":
            path = input("Enter key file path: ").strip()
            try:
                return load_key(path)
            except Exception as exc:
                print(f"[!] {exc}")
        elif choice == "2":
            path = input("Enter output path for new key (outside repo, e.g. ..\\tel.key): ").strip()
            if not path:
                print("[!] Path cannot be empty.")
                continue
            try:
                generate_key(path)
                print(f"[+] Key generated at {path} (permissions 0600)")
                return load_key(path)
            except Exception as exc:
                print(f"[!] {exc}")
        elif choice == "3":
            sys.exit(0)
        else:
            print("[!] Invalid option.")


def _simulate_tamper_menu(conn):
    """Interactive helper to simulate tampering or deletion for live demonstrations."""
    rows = conn.execute("SELECT seq, event_type, description FROM entries ORDER BY seq ASC").fetchall()
    if not rows:
        print("\n[!] Database is empty. Add or import entries first.")
        return

    print("\n  Simulate Attack:")
    print("  1. Modify an entry's description")
    print("  2. Delete a middle entry")
    print("  3. Delete the last N entries (truncation)")
    sub = input("  Choose attack: ").strip()

    if sub == "1":
        try:
            seq = int(input(f"Enter seq to modify (1..{rows[-1][0]}): ").strip())
        except ValueError:
            print("[!] Invalid seq.")
            return
        cur = conn.execute("UPDATE entries SET description = '[TAMPERED BY ATTACKER]' WHERE seq = ?", (seq,))
        conn.commit()
        if cur.rowcount:
            print(f"[!] Modified seq={seq} without updating HMAC tag. Run Verify (option 3) to detect it.")
        else:
            print(f"[!] seq={seq} not found.")
    elif sub == "2":
        if len(rows) < 2:
            print("[!] Need at least 2 entries.")
            return
        mid = rows[len(rows) // 2][0]
        conn.execute("DELETE FROM entries WHERE seq = ?", (mid,))
        conn.commit()
        print(f"[!] Deleted seq={mid}. Run Verify (option 3) to detect the gap.")
    elif sub == "3":
        try:
            n = int(input("How many newest entries to delete? ").strip())
        except ValueError:
            print("[!] Invalid number.")
            return
        if n <= 0:
            print("[!] Enter a positive number.")
            return
        conn.execute(
            "DELETE FROM entries WHERE seq IN (SELECT seq FROM entries ORDER BY seq DESC LIMIT ?)",
            (n,),
        )
        conn.commit()
        print(f"[!] Deleted last {n} entry(ies). Run Verify (option 3) WITH your exported head to detect truncation.")
    else:
        print("[!] Invalid option.")


def interactive_menu(db_path, key_file):
    """Run the menu-driven CLI for the tamper-evident logging system."""
    try:
        key = _setup_key_interactive(key_file)
    except Exception as exc:
        print(f"[!] Key error: {exc}", file=sys.stderr)
        sys.exit(2)

    conn = connect_db(db_path)
    try:
        while True:
            print("\n" + "=" * 50)
            print("   TAMPER-EVIDENT LOGGING SYSTEM (v2)")
            print(f"   Database: {db_path}")
            print("=" * 50)
            print("  1. Add log entry")
            print("  2. Show all entries")
            print("  3. Verify chain integrity")
            print("  4. Import logs from file")
            print("  5. Export chain head (off-host anchor)")
            print("  6. Simulate tampering / deletion (for demo)")
            print("  7. Run v1 vs v2 attack demo")
            print("  8. Exit")
            print("-" * 50)

            choice = input("  Choose option: ").strip()
            if choice == "1":
                event_add(conn, key)
            elif choice == "2":
                display_logs(conn)
            elif choice == "3":
                expected = input("Expected head (press Enter to skip, or paste seq=N tag=HEX): ").strip() or None
                try:
                    result = verify_chain(db_path, key, expected_head=expected)
                    print(format_human(result))
                except Exception as exc:
                    print(f"[!] Verification error: {exc}")
            elif choice == "4":
                try:
                    filepath, fmt, year = prompt_import_args()
                    import_logs(filepath, conn, key, append_entry, source_hint=fmt, year=year)
                except Exception as exc:
                    print(f"[!] Import aborted: {exc}")
            elif choice == "5":
                export_head(conn)
            elif choice == "6":
                _simulate_tamper_menu(conn)
            elif choice == "7":
                run_demo()
            elif choice == "8":
                print("\nGoodbye!")
                break
            else:
                print("\n[!] Invalid option.")
    finally:
        conn.close()


def _cmd_keygen(args):
    """Handle the 'keygen' subcommand."""
    try:
        generate_key(args.out)
        print(f"[+] Key generated at {args.out} (permissions 0600)")
    except Exception as exc:
        print(f"[!] Keygen failed: {exc}", file=sys.stderr)
        sys.exit(2)


def _cmd_import(args):
    """Handle the 'import' subcommand."""
    try:
        key = load_key(args.key_file)
        conn = connect_db(args.db)
    except Exception as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        sys.exit(2)

    try:
        import_logs(args.file, conn, key, append_entry, source_hint=args.fmt, year=args.year)
    except Exception as exc:
        print(f"[!] Import failed: {exc}", file=sys.stderr)
        sys.exit(1)
    finally:
        conn.close()


def _cmd_verify(args):
    """Handle the 'verify' subcommand."""
    try:
        if args.expected_head is not None and args.anchor_file is not None:
            raise ValueError("Pass either --expected-head or --anchor-file, not both.")
        expected_head = args.expected_head
        if args.anchor_file is not None:
            expected_head = load_anchor_head(args.anchor_file)
        if args.require_head and expected_head is None:
            raise ValueError("--require-head set but no --expected-head supplied")
        key = load_key(args.key_file)
        if expected_head is not None:
            parse_expected_head(expected_head)
        result = verify_chain(args.db, key, expected_head=expected_head)
    except Exception as exc:
        if args.as_json:
            print(json.dumps({"status": "ERROR", "error": str(exc)}))
        else:
            print(f"[!] Error: {exc}", file=sys.stderr)
        sys.exit(2)

    if args.as_json:
        print(json.dumps(result, indent=2))
    else:
        print(format_human(result))

    sys.exit(0 if result["intact"] else 1)


def _cmd_export_head(args):
    """Handle the 'export-head' subcommand."""
    if not os.path.isfile(args.db):
        print(f"[!] Database not found: {args.db}", file=sys.stderr)
        sys.exit(2)
    conn = connect_db(args.db)
    try:
        res = export_head(conn, out_path=args.out)
        if res is None:
            sys.exit(2)
    finally:
        conn.close()


def main():
    """Parse CLI subcommands or launch the interactive menu."""
    parser = argparse.ArgumentParser(description="Tamper-Evident Logging System v2")
    parser.add_argument("--db", default=DEFAULT_DB, help=f"SQLite database path (default: {DEFAULT_DB})")
    parser.add_argument("--key-file", default=None, help="Path to HMAC key file (or set TEL_KEY_FILE)")

    subparsers = parser.add_subparsers(dest="command")

    p_keygen = subparsers.add_parser("keygen", help="Generate a new 32-byte HMAC key file")
    p_keygen.add_argument("--out", required=True, help="Output path for the new key file (outside repo)")

    p_import = subparsers.add_parser("import", help="Normalize and import a log file into the chain")
    p_import.add_argument("--file", required=True, help="Path to the log file")
    p_import.add_argument("--format", dest="fmt", default="auto", choices=VALID_FORMATS,
                          help="Log format (default: auto)")
    p_import.add_argument("--year", type=int, default=None,
                          help="4-digit year for formats without year in timestamp")
    p_import.add_argument("--db", default=DEFAULT_DB, help=f"SQLite database path (default: {DEFAULT_DB})")
    p_import.add_argument("--key-file", default=None, help="Path to HMAC key file (or set TEL_KEY_FILE)")

    p_verify = subparsers.add_parser("verify", help="Verify a v2 tamper-evident log database")
    p_verify.add_argument("--db", default=DEFAULT_DB, help=f"SQLite database path (default: {DEFAULT_DB})")
    p_verify.add_argument("--key-file", default=None, help="Path to HMAC key file (or set TEL_KEY_FILE)")
    p_verify.add_argument("--expected-head", default=None, help='Expected chain head, e.g. "seq=N tag=HEX"')
    p_verify.add_argument("--anchor-file", default=None, help="Path to off-host anchor file (uses last line)")
    p_verify.add_argument("--require-head", action="store_true", help="Exit 2 if no expected head or anchor file is given")
    p_verify.add_argument("--json", action="store_true", dest="as_json", help="Output machine-readable JSON")

    p_head = subparsers.add_parser("export-head", help="Print the latest chain head (seq=N tag=HEX)")
    p_head.add_argument("--db", default=DEFAULT_DB, help=f"SQLite database path (default: {DEFAULT_DB})")
    p_head.add_argument("--out", default=None, help="Append '<ISO> seq=N tag=HEX' to off-host anchor file")

    subparsers.add_parser("demo", help="Run the v1 vs v2 attack demonstration")

    args = parser.parse_args()

    if args.command == "keygen":
        _cmd_keygen(args)
    elif args.command == "import":
        _cmd_import(args)
    elif args.command == "verify":
        _cmd_verify(args)
    elif args.command == "export-head":
        _cmd_export_head(args)
    elif args.command == "demo":
        run_demo()
    else:
        interactive_menu(args.db, args.key_file)


if __name__ == "__main__":
    main()
