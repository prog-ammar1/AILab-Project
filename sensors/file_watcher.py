import argparse
import getpass
from pathlib import Path

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from core.event_bus import EventBus, default_database_path
from core.event_schema import EventKind, NormalizedEvent


class FileEventHandler(FileSystemEventHandler):
    def __init__(self, bus: EventBus, user: str):
        self.bus = bus
        self.user = user

    def on_created(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._record("created", event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._record("modified", event.src_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._record("deleted", event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._record("moved", event.dest_path, old_path=event.src_path)

    def _record(self, action: str, path: str, *, old_path: str | None = None) -> None:
        candidate = Path(path)
        try:
            size = candidate.stat().st_size if candidate.is_file() else None
        except OSError:
            size = None
        self.bus.append_event(
            NormalizedEvent(
                kind=EventKind.FILE,
                action=action,
                user=self.user,
                path=str(candidate),
                old_path=old_path,
                size=size,
            )
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Watch a directory for file changes.")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--database", type=Path, default=default_database_path())
    args = parser.parse_args()
    root = args.directory.expanduser().resolve()
    if not root.is_dir():
        parser.error(f"not a directory: {root}")

    bus = EventBus(args.database)
    observer = Observer()
    observer.schedule(FileEventHandler(bus, getpass.getuser()), str(root), recursive=True)
    observer.start()
    print(f"Watching {root}. Press Ctrl+C to stop.")
    try:
        observer.join()
    except KeyboardInterrupt:
        observer.stop()
        observer.join()
    finally:
        bus.close()


if __name__ == "__main__":
    main()
