"""Create consistent SQLite backups of SentinelX incident and account databases."""
import argparse
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def default_paths():
    events = Path(os.getenv("SENTINELX_EVENT_DB", str(BASE_DIR / "sentinelx_events.sqlite3")))
    analyst_override = os.getenv("SENTINELX_ANALYST_DB")
    if analyst_override:
        analyst = Path(analyst_override)
    else:
        home = Path(os.getenv("LOCALAPPDATA") or Path.home() / ".local" / "share")
        analyst = home / "SentinelX" / "analyst.sqlite3"
    return events, analyst


def backup_database(source, destination):
    with closing(sqlite3.connect(source, timeout=10)) as src, closing(
        sqlite3.connect(destination)
    ) as dst:
        src.backup(dst)


def run(events_path, analyst_path, output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    copied = []
    for label, source in (("sentinelx_events", events_path), ("analyst", analyst_path)):
        if not source.is_file():
            print(f"Skipped {label}: {source} not found")
            continue
        target = output_dir / f"{label}-{stamp}.sqlite3"
        backup_database(source, target)
        print(f"Backed up {label}: {target}")
        copied.append(target)
    return copied


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events-db", type=Path, default=None)
    parser.add_argument("--analyst-db", type=Path, default=None)
    parser.add_argument("--output-dir", type=Path, default=BASE_DIR / "backups")
    args = parser.parse_args()
    events_default, analyst_default = default_paths()
    run(
        args.events_db or events_default,
        args.analyst_db or analyst_default,
        args.output_dir,
    )


if __name__ == "__main__":
    main()
