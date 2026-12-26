"""Validate a fictional case manifest and order its exported activity records."""
import argparse
import csv
import hashlib
import io
from collections import Counter
import json
from datetime import datetime, timezone
from pathlib import Path


def timeline(folder):
    entries = []
    seen = set()
    manifest = folder / "SHA256SUMS"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("Expected a regular manifest")
    for line in manifest.read_text(encoding="ascii").splitlines():
        if "  " not in line:
            raise ValueError("Invalid manifest entry")
        digest, name = line.split("  ", 1)
        if (len(digest) != 64 or not all(ch in "0123456789abcdefABCDEF" for ch in digest)
                or name in seen or Path(name).name != name or not name.endswith(".csv")
                or not name.isprintable() or ":" in name or "\\" in name):
            raise ValueError("Invalid manifest entry")
        seen.add(name)
        path = folder / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("Use regular files")
        content = path.read_bytes()
        if hashlib.sha256(content).hexdigest() != digest.lower():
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
            try:
                utc_stamp = timestamp.astimezone(timezone.utc)
            except OverflowError as error:
                raise ValueError("Timestamp out of range") from error
            entries.append((utc_stamp, name, records.line_num,
                            event["action"], event["item"]))
    if not entries:
        raise ValueError("No entries")
    return sorted(entries)


def report(entries, hide_items=False):
    """Preserve the verified ordering and compute per-event and cumulative delays."""
    if not entries:
        raise ValueError("No entries")
    start = previous = entries[0][0]
    events = []
    for stamp, source, line, action, item in entries:
        event = {"utc": stamp.isoformat(), "source": source, "line": line, "action": action,
                 "elapsed_s": (stamp - start).total_seconds(),
                 "gap_s": (stamp - previous).total_seconds()}
        if not hide_items:
            event["item"] = item
        events.append(event)
        previous = stamp
    return {"event_count": len(events), "duration_s": (previous - start).total_seconds(),
            "events": events}


def sessions(entries, seconds):
    """Partition the verified UTC timeline at gaps strictly above the limit."""
    if seconds < 0:
        raise ValueError("Use a nonnegative gap")
    groups = []
    previous = None
    for stamp, source, line, action, _ in entries:
        gap = (stamp - previous).total_seconds() if previous else 0
        if previous is None or gap > seconds:
            groups.append(dict(start=stamp.isoformat(), prior_gap_s=gap, actions=Counter(),
                               first=[source, line], count=0))
        group = groups[-1]
        group["actions"][action] += 1
        group["last"] = [source, line]
        group["end"] = stamp.isoformat()
        group["count"] += 1
        previous = stamp
    return groups


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, default=Path(__file__).with_name("case-01"), nargs="?")
    parser.add_argument("--json", action="store_true", help="Emit a structured UTC timeline")
    parser.add_argument("--hide-items", action="store_true", help="Omit item values from JSON")
    parser.add_argument("--sessions", type=int, metavar="GAP_SECONDS",
                        help="Group events and omit items from JSON")
    args = parser.parse_args()
    if args.hide_items and not args.json and args.sessions is None:
        parser.error("--hide-items requires --json")
    try:
        records = timeline(args.folder)
        if args.sessions is not None:
            print(json.dumps(sessions(records, args.sessions), indent=2))
        elif args.json:
            print(json.dumps(report(records, args.hide_items), indent=2))
        else:
            for time, source, line, action, item in records:
                print(time.isoformat(), f"{source}:{line}", repr(action), repr(item))
    except (OSError, ValueError, csv.Error) as error:
        parser.error(str(error))
