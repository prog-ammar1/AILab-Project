import argparse
import time
from pathlib import Path

from core.event_bus import EventBus, default_database_path
from core.event_schema import EventKind, NormalizedEvent


def _event_line(event: NormalizedEvent) -> str:
    timestamp = event.timestamp.strftime("%H:%M:%S UTC")
    if event.kind == EventKind.FILE:
        filename = (
            event.device_label
            if event.action.startswith("removable_drive_") and event.device_label
            else Path(event.path or event.old_path or "").name
        )
        size = f" ({event.size} bytes)" if event.size is not None else ""
        duplicate_summary = ""
        if event.duplicate_paths:
            sources = ", ".join(Path(path).name for path in event.duplicate_paths)
            duplicate_summary = f"; matches {sources}"
        return (
            f"{timestamp} FILE {event.action}: {filename}{size}"
            f"{duplicate_summary}"
        )

    match_summary = ""
    if event.content_matches:
        files = ", ".join(
            Path(match.file_path).name for match in event.content_matches
        )
        match_summary = f"; matched {files}"
    size = f"; {event.size} bytes" if event.size is not None else ""
    return (
        f"{timestamp} NETWORK {event.action}: {event.dest_host or 'unknown'}"
        f"{size}{match_summary}"
    )


def _episode_line(episode: dict) -> str:
    timestamp = episode["timestamp"]
    correlation = episode["correlation"]
    duplicate_paths = correlation.get("duplicate_paths", [])
    matched_files = correlation.get("content_matches", [])
    if duplicate_paths:
        files = ", ".join(Path(path).name for path in duplicate_paths)
        evidence = f"; copy matches: {files}"
    elif matched_files:
        files = ", ".join(
            Path(match["file_path"]).name for match in matched_files
        )
        evidence = f"; content matched: {files}"
    else:
        evidence = "; time-window correlation only"
    return (
        f"{timestamp} {episode['risk_tier'].upper()} "
        f"{episode['action']} -> {episode['dest_host']}{evidence}\n"
        f"  {episode['justification']}"
    )


def print_snapshot(bus: EventBus) -> None:
    print("Recent activity")
    events = bus.recent_events(limit=20)
    if not events:
        print("  No events recorded.")
    for event in events:
        print("  " + _event_line(event))

    print("\nRecent episodes")
    episodes = bus.list_episodes(limit=20)
    if not episodes:
        print("  No correlated episodes yet.")
    for episode in reversed(episodes):
        print("  " + _episode_line(episode))


def follow(bus: EventBus, refresh_seconds: float) -> None:
    print_snapshot(bus)
    seen_events = {event.event_id for event in bus.recent_events(limit=200)}
    seen_episodes = {
        episode["episode_id"] for episode in bus.list_episodes(limit=200)
    }
    print("\nLive updates (Ctrl+C to stop)")
    while True:
        for event in bus.recent_events(limit=200):
            if event.event_id not in seen_events:
                print(_event_line(event), flush=True)
                seen_events.add(event.event_id)
        for episode in reversed(bus.list_episodes(limit=200)):
            if episode["episode_id"] not in seen_episodes:
                print(_episode_line(episode), flush=True)
                seen_episodes.add(episode["episode_id"])
        time.sleep(refresh_seconds)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Show local file, upload-match, and triage activity."
    )
    parser.add_argument("--database", type=Path, default=default_database_path())
    parser.add_argument("--watch", action="store_true", help="follow new events live")
    parser.add_argument("--refresh-seconds", type=float, default=1.0)
    args = parser.parse_args()
    if args.refresh_seconds <= 0:
        parser.error("--refresh-seconds must be positive")

    bus = EventBus(args.database)
    try:
        if args.watch:
            follow(bus, args.refresh_seconds)
        else:
            print_snapshot(bus)
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        bus.close()


if __name__ == "__main__":
    main()
