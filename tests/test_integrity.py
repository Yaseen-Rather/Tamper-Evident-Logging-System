"""Integration and regression tests for the v2 tamper-evident logging system."""

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from tel.canonical import canonicalize
from tel.normalizer import import_logs, parse_log
from tel.storage import append_entry, connect_db, generate_key, load_key


def run_verify(db_path, key_file, expected_head=None, as_json=True):
    """Run tamper_evident.py verify as a subprocess and return CompletedProcess."""
    cmd = [sys.executable, os.path.join(REPO_ROOT, "tamper_evident.py"), "verify", "--db", db_path, "--key-file", key_file]
    if expected_head is not None:
        cmd.extend(["--expected-head", expected_head])
    if as_json:
        cmd.append("--json")
    return subprocess.run(cmd, capture_output=True, text=True)


class TestTamperEvidentV2(unittest.TestCase):
    """Test suite covering v2 canonicalization, HMAC chaining, normalization, and verification."""

    def setUp(self):
        """Create a temporary directory with a fresh key file and helper DB path."""
        self.tmpdir = tempfile.TemporaryDirectory()
        self.key_path = os.path.join(self.tmpdir.name, "test.key")
        generate_key(self.key_path)
        self.key = load_key(self.key_path)
        self.db_path = os.path.join(self.tmpdir.name, "test_v2.db")

    def tearDown(self):
        """Clean up temporary files."""
        self.tmpdir.cleanup()

    def _seed_entries(self, count=10):
        """Populate a fresh DB with `count` sample entries and return (conn, last_head)."""
        conn = connect_db(self.db_path)
        last_seq, last_tag = None, None
        for i in range(1, count + 1):
            last_seq, last_tag = append_entry(
                conn,
                self.key,
                f"2024-01-01T00:00:{i:02d}",
                f"Jan  1 00:00:{i:02d}",
                2024,
                "LOGIN",
                f"User alice login #{i}",
                "ssh",
            )
        return conn, f"seq={last_seq} tag={last_tag}"

    def test_01_round_trip_all_sample_logs(self):
        """Import each file in Logs/ with the right format/year and verify exit 0 and line counts."""
        samples = [
            ("Apache_2k.log", "apache_error", None),
            ("Linux_2k.log", "linux", 2024),
            ("Mac_2k.log", "macos", 2024),
            ("OpenSSH_2k.log", "ssh", 2024),
            ("Windows_2k.log", "windows", None),
        ]
        for filename, fmt, year in samples:
            filepath = os.path.join(REPO_ROOT, "Logs", filename)
            with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                expected_count = sum(1 for line in f if line.replace("\r", "").strip())

            db_file = os.path.join(self.tmpdir.name, f"{filename}.db")
            conn = connect_db(db_file)
            try:
                stats = import_logs(
                    filepath, conn, self.key, append_entry,
                    source_hint=fmt, year=year, verbose=False,
                )
                row_count = conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
            finally:
                conn.close()

            print(f"[round-trip] {filename}: entries={row_count}, unparsed={stats['unparsed']}")
            self.assertEqual(row_count, expected_count)
            proc = run_verify(db_file, self.key_path)
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)

    def test_02_collision_regression_field_boundary(self):
        """Moving characters across event_type/description boundary yields distinct bytes and tags."""
        c1 = canonicalize(1, "2024-01-01T00:00:00", "t", None, "AB", "CD", "manual")
        c2 = canonicalize(1, "2024-01-01T00:00:00", "t", None, "A", "BCD", "manual")
        self.assertNotEqual(c1, c2)

        db1 = os.path.join(self.tmpdir.name, "c1.db")
        db2 = os.path.join(self.tmpdir.name, "c2.db")
        conn1, conn2 = connect_db(db1), connect_db(db2)
        try:
            _, tag1 = append_entry(conn1, self.key, "2024-01-01T00:00:00", "t", None, "AB", "CD", "manual")
            _, tag2 = append_entry(conn2, self.key, "2024-01-01T00:00:00", "t", None, "A", "BCD", "manual")
        finally:
            conn1.close()
            conn2.close()
        self.assertNotEqual(tag1, tag2)

    def test_03_edit_middle_description_detected(self):
        """Editing one description in the middle fails with exit 1 at that exact seq (MODIFIED_ENTRY)."""
        conn, _ = self._seed_entries(6)
        conn.execute("UPDATE entries SET description = 'tampered!' WHERE seq = 3")
        conn.commit()
        conn.close()

        proc = run_verify(self.db_path, self.key_path)
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["first_failure"]["seq"], 3)
        self.assertEqual(data["first_failure"]["type"], "MODIFIED_ENTRY")

    def test_04_delete_middle_row_detected(self):
        """Deleting a middle row fails with exit 1 and reports a gap at the deleted seq."""
        conn, _ = self._seed_entries(6)
        conn.execute("DELETE FROM entries WHERE seq = 4")
        conn.commit()
        conn.close()

        proc = run_verify(self.db_path, self.key_path)
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["first_failure"]["seq"], 4)
        self.assertEqual(data["first_failure"]["type"], "MISSING_ENTRIES")

    def test_05_swap_two_rows_detected(self):
        """Swapping two rows' descriptions is detected with exit 1."""
        conn, _ = self._seed_entries(6)
        d2 = conn.execute("SELECT description FROM entries WHERE seq = 2").fetchone()[0]
        d5 = conn.execute("SELECT description FROM entries WHERE seq = 5").fetchone()[0]
        conn.execute("UPDATE entries SET description = ? WHERE seq = 2", (d5,))
        conn.execute("UPDATE entries SET description = ? WHERE seq = 5", (d2,))
        conn.commit()
        conn.close()

        proc = run_verify(self.db_path, self.key_path)
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["first_failure"]["seq"], 2)
        self.assertEqual(data["first_failure"]["type"], "MODIFIED_ENTRY")

    def test_06_delete_last_5_rows_requires_expected_head_limitation(self):
        """Truncation of newest 5 rows passes without --expected-head (documented limitation) and fails with it."""
        conn, saved_head = self._seed_entries(10)
        conn.execute("DELETE FROM entries WHERE seq > 5")
        conn.commit()
        conn.close()

        proc_no_head = run_verify(self.db_path, self.key_path)
        self.assertEqual(proc_no_head.returncode, 0)

        proc_with_head = run_verify(self.db_path, self.key_path, expected_head=saved_head)
        self.assertEqual(proc_with_head.returncode, 1)
        data = json.loads(proc_with_head.stdout)
        self.assertEqual(data["first_failure"]["type"], "TRUNCATED")

    def test_07_wrong_key_fails_on_first_entry(self):
        """Verifying with a wrong key fails on seq=1 (exit 1); malformed key exits 2."""
        conn, _ = self._seed_entries(3)
        conn.close()

        wrong_key_path = os.path.join(self.tmpdir.name, "wrong.key")
        generate_key(wrong_key_path)
        proc = run_verify(self.db_path, wrong_key_path)
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["first_failure"]["seq"], 1)

        bad_key_path = os.path.join(self.tmpdir.name, "bad.key")
        with open(bad_key_path, "w", encoding="ascii") as f:
            f.write("not-valid-hex\n")
        proc_bad = run_verify(self.db_path, bad_key_path, as_json=False)
        self.assertEqual(proc_bad.returncode, 2)

    def test_08_missing_key_file_exits_2_without_traceback(self):
        """Missing key file exits with code 2 and prints no Python traceback."""
        conn, _ = self._seed_entries(1)
        conn.close()

        missing_key = os.path.join(self.tmpdir.name, "does_not_exist.key")
        proc = run_verify(self.db_path, missing_key, as_json=False)
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertNotIn("Traceback", proc.stdout)

    def test_09_unicode_nfc_canonicalization(self):
        """Decomposed 'e' + combining acute and precomposed 'é' canonicalize identically."""
        decomposed = "caf" + "e\u0301"
        precomposed = "caf" + "\u00e9"
        self.assertNotEqual(decomposed, precomposed)
        c1 = canonicalize(1, "2024-01-01T00:00:00", "t", None, "NOTE", decomposed, "manual")
        c2 = canonicalize(1, "2024-01-01T00:00:00", "t", None, "NOTE", precomposed, "manual")
        self.assertEqual(c1, c2)

    def test_10_macos_regression_labels_macos_event_type(self):
        """A Mac_2k.log line parsed with source_hint='macos' gets source='macos' and MACOS_* event_type."""
        mac_log = os.path.join(REPO_ROOT, "Logs", "Mac_2k.log")
        with open(mac_log, "r", encoding="utf-8", errors="replace") as f:
            first_line = f.readline()
        parsed = parse_log(first_line, source_hint="macos")
        self.assertEqual(parsed["source"], "macos")
        self.assertTrue(parsed["event_type"].startswith("MACOS_"), msg=f"Got {parsed['event_type']}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
