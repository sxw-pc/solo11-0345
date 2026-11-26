"""Exercise the stand-alone CLI and acceptance-style evidence corruption."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from .support import TABLES, MODULE


class EvidenceTest(unittest.TestCase):
    def cli(self, db, *arguments):
        result = subprocess.run([sys.executable, "-B", "-m", MODULE, "--db", str(db),
                                 *arguments], capture_output=True, text=True, check=False)
        return result.returncode, json.loads(result.stdout)

    def test_demo_export_replay_and_readonly(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            original = base / "original.sqlite"
            self.assertEqual(self.cli(original, "demo")[0], 0)
            digest = hashlib.sha256(original.read_bytes()).hexdigest()
            code, verified = self.cli(original, "audit")
            self.assertEqual(code, 0)
            self.assertTrue(verified["verified"])
            self.assertGreater(verified["replayed_requests"], 10)
            code, state = self.cli(original, "snapshot")
            self.assertEqual(code, 0)
            self.assertTrue(all(state[t] for t in TABLES))
            code, original_requests = self.cli(original, "export")
            self.assertEqual(code, 0)
            self.assertEqual(digest, hashlib.sha256(original.read_bytes()).hexdigest())
            manifest = base / "requests.json"
            manifest.write_text(json.dumps(original_requests), encoding="utf-8")
            rebuilt = base / "rebuilt.sqlite"
            self.assertEqual(self.cli(rebuilt, "replay", str(manifest))[0], 0)
            self.assertEqual(self.cli(rebuilt, "snapshot"), (0, state))

    def test_audit_rejects_each_projection_and_both_kinds_of_evidence_tampering(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            original = base / "original.sqlite"
            self.assertEqual(self.cli(original, "demo")[0], 0)
            changes = [f'DELETE FROM "{table}"' for table in TABLES]
            changes += ["DELETE FROM command_journal WHERE seq=1",
                        "UPDATE command_journal SET result='{}' WHERE seq=2",
                        "DELETE FROM command_journal WHERE seq=(SELECT MAX(seq) FROM command_journal)"]
            for index, change in enumerate(changes):
                with self.subTest(change=change):
                    copy = base / f"mutated-{index}.sqlite"
                    copy.write_bytes(original.read_bytes())
                    with closing(sqlite3.connect(copy)) as db:
                        db.execute(change)
                        db.commit()
                    code, report = self.cli(copy, "audit")
                    self.assertEqual(code, 1)
                    self.assertFalse(report["verified"])
                    self.assertTrue(report["differences"])

    def test_read_commands_never_create_a_missing_database(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "missing.sqlite"
            for command in ("snapshot", "audit", "export"):
                self.assertEqual(self.cli(db, command)[0], 1)
                self.assertFalse(db.exists())
