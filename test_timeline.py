import hashlib
from pathlib import Path
import shutil
import tempfile
import unittest

from timeline import timeline


class TimelineTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = shutil.copytree("case-01", Path(temp.name) / "case")

    def test_sample_timestamps(self):
        rows = timeline(self.folder)
        self.assertEqual([row[3] for row in rows], ["opened", "created", "renamed", "closed"])
        self.assertEqual((rows[1][0] - rows[0][0]).total_seconds(), 130)

    def test_tamper_is_detected(self):
        (self.folder / "files.csv").write_bytes(b"modified")
        with self.assertRaisesRegex(ValueError, "Digest mismatch"):
            timeline(self.folder)

    def test_quoted_line_break_is_preserved(self):
        content = b'time,action,item\n2026-02-02T12:01:10Z,created,"one\ntwo"\n'
        (self.folder / "files.csv").write_bytes(content)
        (self.folder / "SHA256SUMS").write_text(hashlib.sha256(content).hexdigest() + "  files.csv\n")
        self.assertEqual(timeline(self.folder)[0][-1], "one\ntwo")

    def test_repeated_file_is_rejected(self):
        manifest = self.folder / "SHA256SUMS"
        manifest.write_text(manifest.read_text() * 2)
        with self.assertRaisesRegex(ValueError, "Invalid manifest"):
            timeline(self.folder)

    def test_elapsed_and_hidden_items(self):
        from timeline import report
        data = report(timeline(self.folder), hide_items=True)
        self.assertEqual(data["duration_s"], 483)
        self.assertEqual([e["gap_s"] for e in data["events"]], [0, 130, 231, 122])
        self.assertTrue(all("item" not in e for e in data["events"]))
        self.assertEqual(data["events"][2]["elapsed_s"], 361)

    def test_symlink_manifest(self):
        manifest = self.folder / "SHA256SUMS"
        manifest.rename(self.folder / "original")
        try:
            manifest.symlink_to("original")
        except OSError:
            self.skipTest("Symlinks unavailable")
        with self.assertRaisesRegex(ValueError, "regular manifest"):
            timeline(self.folder)
