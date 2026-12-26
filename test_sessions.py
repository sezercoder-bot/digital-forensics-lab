from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import unittest
from timeline import sessions, timeline


class Sessions(unittest.TestCase):
    def test_gap(self):
        rows = timeline(Path("case-01"))
        groups = sessions(rows, 130)
        self.assertEqual([g["count"] for g in groups], [2, 2])
        self.assertEqual(groups[0]["last"], ["files.csv", 2])
        self.assertEqual(groups[1]["prior_gap_s"], 231)
        self.assertNotIn("item", groups[0])

    def test_boundaries(self):
        rows = timeline(Path("case-01"))
        self.assertEqual(len(sessions(rows, 0)), 4)
        self.assertEqual(len(sessions(rows, 231)), 1)
        self.assertEqual(len(sessions(rows, 230)), 2)
        self.assertEqual(sessions(rows, 130)[0]["prior_gap_s"], 0)
        with self.assertRaises(ValueError):
            sessions(rows, -1)

    def test_empty_and_duplicate_timestamps(self):
        self.assertEqual(sessions([], 10), [])
        t = datetime(2026, 2, 2, 12, 0, tzinfo=timezone.utc)
        rows = [
            (t, "a.csv", 2, "opened", "x"),
            (t, "a.csv", 3, "opened", "y"),
        ]
        groups = sessions(rows, 0)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["count"], 2)
        self.assertEqual(groups[0]["actions"]["opened"], 2)

    def test_cli_sessions_output(self):
        script = str(Path(__file__).with_name("timeline.py"))
        proc = subprocess.run(
            [sys.executable, script, "case-01", "--sessions", "0"],
            capture_output=True, text=True, check=True,
        )
        groups = json.loads(proc.stdout)
        self.assertEqual(len(groups), 4)
        self.assertTrue(all("item" not in group for group in groups))
