import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from timeline import report, timeline


def write_manifest(folder, files):
    lines = []
    for name, content in files.items():
        (folder / name).write_bytes(content)
        lines.append(f"{hashlib.sha256(content).hexdigest()}  {name}")
    (folder / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="ascii")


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

    def test_manifest_malformed_lines_and_digests(self):
        valid_hash = hashlib.sha256((self.folder / "files.csv").read_bytes()).hexdigest()
        bad_manifests = [
            "missing-separator\n",
            "\n",
            f"{valid_hash[:-1]}  files.csv\n",
            f"{valid_hash}0  files.csv\n",
            f"{'g' * 64}  files.csv\n",
            f"{valid_hash}  ../files.csv\n",
            f"{valid_hash}  sub/files.csv\n",
            f"{valid_hash}  sub\\files.csv\n",
            f"{valid_hash}  C:files.csv\n",
            f"{valid_hash}  files.txt\n",
            f"{valid_hash}  bad\tname.csv\n",
        ]
        for text in bad_manifests:
            with self.subTest(manifest=text):
                (self.folder / "SHA256SUMS").write_text(text, encoding="ascii")
                with self.assertRaisesRegex(ValueError, "Invalid manifest entry"):
                    timeline(self.folder)

    def test_empty_manifest_and_non_ascii_manifest(self):
        (self.folder / "SHA256SUMS").write_text("", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "No entries"):
            timeline(self.folder)
        (self.folder / "SHA256SUMS").write_bytes(b"a" * 64 + "  caf\u00e9.csv\n".encode("utf-8"))
        with self.assertRaises(UnicodeDecodeError):
            timeline(self.folder)

    def test_uppercase_digest_is_accepted(self):
        content = b"time,action,item\n2026-02-02T12:00:00Z,opened,item-1\n"
        (self.folder / "upper.csv").write_bytes(content)
        digest = hashlib.sha256(content).hexdigest().upper()
        (self.folder / "SHA256SUMS").write_text(f"{digest}  upper.csv\n", encoding="ascii")
        self.assertEqual(len(timeline(self.folder)), 1)

    def test_missing_and_directory_listed_file(self):
        valid_hash = "0" * 64
        (self.folder / "SHA256SUMS").write_text(f"{valid_hash}  missing.csv\n", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "regular files"):
            timeline(self.folder)
        (self.folder / "dir.csv").mkdir()
        (self.folder / "SHA256SUMS").write_text(f"{valid_hash}  dir.csv\n", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "regular files"):
            timeline(self.folder)

    def test_csv_corrupt_inputs(self):
        bad_csvs = [
            (b"action,time,item\n", "Unexpected columns"),
            (b"time,action,item\n", "No entries"),
            (b"time,action,item\n2026-02-02T12:00:00Z,opened\n", "Incomplete event"),
            (b"time,action,item\n2026-02-02T12:00:00Z,opened,a,extra\n", "Incomplete event"),
            (b"time,action,item\n2026-02-02T12:00:00,opened,a\n", "Incomplete event"),
            (b"time,action,item\n2026-02-02T12:00:00Z,,a\n", "Incomplete event"),
            (b"time,action,item\n2026-02-02T12:00:00Z,opened,\n", "Incomplete event"),
            (b"time,action,item\nnot-a-date,opened,a\n", "Invalid isoformat string"),
            (b"time,action,item\n2026-02-02,opened,a\n", "Incomplete event"),
        ]
        for payload, pattern in bad_csvs:
            with self.subTest(payload=payload):
                write_manifest(self.folder, {"bad.csv": payload})
                with self.assertRaisesRegex(ValueError, pattern):
                    timeline(self.folder)

    def test_csv_bom_crlf_and_quoted_comma(self):
        payload = (
            b"\xef\xbb\xbftime,action,item\r\n"
            b'2026-02-02T12:00:00+00:00,created,"a,b"\r\n'
            b"2026-02-02T07:00:01-05:00,closed,done\r\n"
        )
        write_manifest(self.folder, {"bom.csv": payload})
        rows = timeline(self.folder)
        self.assertEqual([r[3] for r in rows], ["created", "closed"])
        self.assertEqual(rows[0][4], "a,b")
        self.assertEqual((rows[1][0] - rows[0][0]).total_seconds(), 1)

    def test_timestamp_utc_overflow_raises_value_error(self):
        for ts in ("0001-01-01T00:00:00+05:00", "9999-12-31T23:00:00-05:00"):
            with self.subTest(ts=ts):
                payload = f"time,action,item\n{ts},opened,edge\n".encode("utf-8")
                write_manifest(self.folder, {"edge.csv": payload})
                with self.assertRaisesRegex(ValueError, "Timestamp out of range"):
                    timeline(self.folder)

    def test_report_empty_entries_rejected(self):
        with self.assertRaisesRegex(ValueError, "No entries"):
            report([])

    def test_cli_json_and_errors(self):
        script = str(Path(__file__).with_name("timeline.py"))
        ok = subprocess.run(
            [sys.executable, script, str(self.folder), "--json", "--hide-items"],
            capture_output=True, text=True, check=True,
        )
        parsed = json.loads(ok.stdout)
        self.assertEqual(parsed["event_count"], 4)
        self.assertTrue(all("item" not in event for event in parsed["events"]))

        for args in [
            [str(self.folder), "--hide-items"],
            [str(self.folder / "missing-dir")],
            [str(self.folder), "--sessions", "-1"],
        ]:
            with self.subTest(args=args):
                proc = subprocess.run(
                    [sys.executable, script, *args],
                    capture_output=True, text=True,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertTrue(proc.stderr.strip())
