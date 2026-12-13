"""Validate a fictional case manifest and order its exported activity records."""
import argparse
import csv
import hashlib
import io
from datetime import datetime, timezone
from pathlib import Path


def timeline(folder):
    entries = []
    seen = set()
    for line in (folder / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, name = line.split("  ", 1)
        if name in seen or Path(name).name != name or not name.endswith(".csv"):
            raise ValueError("Invalid manifest entry")
        seen.add(name)
        path = folder / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("Use regular files")
        content = path.read_bytes()
        if hashlib.sha256(content).hexdigest() != digest:
            raise ValueError(f"Digest mismatch for {name}")
        records = csv.DictReader(io.StringIO(content.decode("utf-8-sig"), newline=""), strict=True)
        if records.fieldnames != ["time", "action", "item"]:
            raise ValueError("Unexpected columns")
        for event in records:
            if event["time"] is None:
                raise ValueError("Missing timestamp")
            timestamp = datetime.fromisoformat(event["time"])
            if not timestamp.tzinfo or not event["action"] or not event["item"] or None in event:
                raise ValueError("Incomplete event")
            entries.append((timestamp.astimezone(timezone.utc), name, records.line_num,
                            event["action"], event["item"]))
    if not entries:
        raise ValueError("No entries")
    return sorted(entries)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, default=Path(__file__).with_name("case-01"), nargs="?")
    args = parser.parse_args()
    try:
        for time, source, line, action, item in timeline(args.folder):
            print(time.isoformat(), f"{source}:{line}", repr(action), repr(item))
    except (OSError, ValueError, csv.Error) as error:
        parser.error(str(error))
