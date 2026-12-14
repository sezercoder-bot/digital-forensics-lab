from pathlib import Path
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
        with self.assertRaises(ValueError):
            sessions(rows, -1)
