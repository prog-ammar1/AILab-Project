import argparse
import getpass
import logging
import os
from pathlib import Path
from typing import Protocol

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from core.content_matcher import MAX_INDEX_FILE_BYTES, LocalContentMatcher
from core.event_bus import EventBus, default_database_path
from core.event_schema import EventKind, NormalizedEvent
from core.orchestrator import Orchestrator

logger = logging.getLogger(__name__)


class ContentMatcher(Protocol):
    def index_file(self, file_path: str | Path) -> int: ...

    def remove_file(self, file_path: str | Path) -> None: ...

    def find_duplicate_paths(
        self, file_path: str | Path, *, exclude_paths: set[str] | None = None
    ) -> tuple[list[str], str | None]: ...


class FileEventHandler(FileSystemEventHandler):
    def __init__(
        self,
        bus: EventBus,
        user: str,
        content_matcher: ContentMatcher | None = None,
        *,
        removable: bool = False,
        device_label: str | None = None,
    ):
        self.bus = bus
        self.user = user
        self.content_matcher = content_matcher
        self.removable = removable
        self.device_label = device_label
        self.orchestrator = Orchestrator(bus, use_model=False)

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
        normalized_path = str(candidate.resolve())
        old_normalized_path = str(Path(old_path).resolve()) if old_path else None
        duplicate_paths: list[str] = []
        duplicate_method = None
        new_paths: list[str] = []

        if self.content_matcher is not None:
            if old_path:
                self.bus.rename_copy_source_references(
                    old_normalized_path or old_path,
                    normalized_path,
                )
                duplicate_paths.extend(
                    self.bus.move_copy_relationships(
                        old_normalized_path or old_path,
                        normalized_path,
                    )
                )
                self.content_matcher.remove_file(old_path)
            if action == "deleted":
                duplicate_paths.extend(self.bus.copy_sources(normalized_path))
                self.bus.remove_copy_relationships(normalized_path)
                if not self.removable:
                    self.content_matcher.remove_file(candidate)
            else:
                if not old_path:
                    duplicate_paths.extend(
                        self.bus.copy_sources(normalized_path)
                    )
                if candidate.is_file():
                    found_paths, duplicate_method = (
                        self.content_matcher.find_duplicate_paths(
                            candidate,
                            exclude_paths={normalized_path},
                        )
                    )
                    new_paths = self.bus.add_copy_relationships(
                        normalized_path, found_paths
                    )
                    duplicate_paths.extend(found_paths)
                    if self.removable:
                        if duplicate_paths:
                            self.bus.remove_copy_relationships(normalized_path)
                            self.bus.add_copy_relationships(
                                normalized_path, duplicate_paths
                            )
                    else:
                        self.content_matcher.index_file(candidate)

        duplicate_paths = sorted(set(duplicate_paths))
        if action == "deleted" and duplicate_paths:
            action = "copy_deleted"
        elif old_path and duplicate_paths:
            action = "copy_renamed"
        elif duplicate_paths and new_paths:
            action = "copy_detected"
        elif duplicate_paths:
            action = "copy_modified"

        try:
            size = candidate.stat().st_size if candidate.is_file() else None
        except OSError:
            size = None
        event = NormalizedEvent(
            kind=EventKind.FILE,
            action=action,
            user=self.user,
            path=str(candidate),
            old_path=old_path,
            size=size,
            duplicate_paths=duplicate_paths,
            duplicate_method=duplicate_method,
            storage_type="removable" if self.removable else "watched_folder",
            device_label=self.device_label,
        )
        self.bus.append_event(event)
        if action in {"copy_detected", "copy_renamed"}:
            self.orchestrator.process_file_copy_event(event)

    def scan_existing_file(self, file_path: str | Path) -> int:
        if self.content_matcher is None:
            raise RuntimeError("content matching is not configured")
        path = Path(file_path)
        if not path.is_file() or path.is_symlink():
            return 0
        try:
            size = path.stat().st_size
        except OSError as error:
            logger.warning("Could not read scanned file size %s: %s", path.name, error)
            return 0
        normalized_path = str(path.resolve())
        duplicate_paths, method = self.content_matcher.find_duplicate_paths(path)
        new_paths = (
            self.bus.add_copy_relationships(normalized_path, duplicate_paths)
            if duplicate_paths
            else []
        )
        indexed_fingerprints = (
            self.content_matcher.index_file(path) if not self.removable else 0
        )
        if not duplicate_paths or not new_paths:
            return indexed_fingerprints
        event = NormalizedEvent(
            kind=EventKind.FILE,
            action="copy_detected",
            user=self.user,
            path=str(path),
            size=size,
            duplicate_paths=duplicate_paths,
            duplicate_method=method,
            storage_type="removable",
            device_label=self.device_label,
        )
        self.bus.append_event(event)
        self.orchestrator.process_file_copy_event(event)
        return indexed_fingerprints

    def scan_removable_directory(self, directory: str | Path) -> None:
        if not self.removable:
            raise ValueError("scan_removable_directory requires a removable handler")

        def log_walk_error(error: OSError) -> None:
            logger.warning("Could not scan removable drive directory: %s", error)

        for current, _, filenames in os.walk(directory, onerror=log_walk_error):
            for filename in filenames:
                path = Path(current) / filename
                if path.is_file() and not path.is_symlink():
                    self.scan_existing_file(path)

    def scan_protected_directory(self, directory: str | Path) -> tuple[int, int]:
        if self.removable:
            raise ValueError("scan_protected_directory requires a local handler")
        if self.content_matcher is None:
            raise RuntimeError("content matching is not configured")
        root = Path(directory).resolve()
        for indexed_path in self.bus.content_index_paths():
            path = Path(indexed_path)
            if path.is_relative_to(root) and not path.exists():
                self.content_matcher.remove_file(path)

        indexed_files = 0
        indexed_fingerprints = 0

        def log_walk_error(error: OSError) -> None:
            logger.warning("Could not scan watched directory: %s", error)

        for current, _, filenames in os.walk(root, onerror=log_walk_error):
            for filename in filenames:
                path = Path(current) / filename
                if not path.is_file() or path.is_symlink():
                    continue
                try:
                    supported_size = path.stat().st_size <= MAX_INDEX_FILE_BYTES
                except OSError:
                    continue
                if supported_size:
                    indexed_files += 1
                    indexed_fingerprints += self.scan_existing_file(path)
        return indexed_files, indexed_fingerprints


def main() -> None:
    parser = argparse.ArgumentParser(description="Watch a directory for file changes.")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--database", type=Path, default=default_database_path())
    args = parser.parse_args()
    root = args.directory.expanduser().resolve()
    if not root.is_dir():
        parser.error(f"not a directory: {root}")

    bus = EventBus(args.database)
    content_matcher = LocalContentMatcher(bus)
    handler = FileEventHandler(bus, getpass.getuser(), content_matcher)
    indexed_files, indexed_fingerprints = handler.scan_protected_directory(root)
    print(
        f"Indexed {indexed_files} supported files "
        f"({indexed_fingerprints} local text fingerprints)."
    )
    observer = Observer()
    observer.schedule(
        handler,
        str(root),
        recursive=True,
    )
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
