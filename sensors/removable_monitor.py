import ctypes
import logging
import os
import threading
from pathlib import Path
from typing import Callable

from watchdog.observers.api import BaseObserver, ObservedWatch

from core.content_matcher import LocalContentMatcher
from core.event_bus import EventBus
from core.event_schema import EventKind, NormalizedEvent
from sensors.file_watcher import FileEventHandler

logger = logging.getLogger(__name__)
DRIVE_REMOVABLE = 2


def _is_windows() -> bool:
    return os.name == "nt"


def _logical_drive_roots(mask: int) -> list[str]:
    return [
        f"{chr(ord('A') + index)}:\\"
        for index in range(26)
        if mask & (1 << index)
    ]


def _removable_roots(
    roots: list[str], drive_type: Callable[[str], int]
) -> list[Path]:
    return [Path(root) for root in roots if drive_type(root) == DRIVE_REMOVABLE]


def discover_removable_drives() -> list[Path]:
    if not _is_windows():
        return []

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_logical_drives = kernel32.GetLogicalDrives
    get_logical_drives.restype = ctypes.c_uint32
    get_drive_type = kernel32.GetDriveTypeW
    get_drive_type.argtypes = [ctypes.c_wchar_p]
    get_drive_type.restype = ctypes.c_uint
    drive_mask = get_logical_drives()
    if not drive_mask:
        error_code = ctypes.get_last_error()
        raise OSError(error_code, ctypes.FormatError(error_code))
    roots = _logical_drive_roots(drive_mask)
    return _removable_roots(roots, get_drive_type)


class RemovableDriveMonitor:
    def __init__(
        self,
        observer: BaseObserver,
        bus: EventBus,
        user: str,
        matcher: LocalContentMatcher,
        *,
        poll_seconds: float = 2.0,
        discover: Callable[[], list[Path]] = discover_removable_drives,
    ):
        if poll_seconds <= 0:
            raise ValueError("poll_seconds must be positive")
        self.observer = observer
        self.bus = bus
        self.user = user
        self.matcher = matcher
        self.poll_seconds = poll_seconds
        self.discover = discover
        self._watches: dict[str, tuple[Path, ObservedWatch, FileEventHandler]] = {}
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def enabled(self) -> bool:
        return _is_windows()

    def start(self) -> bool:
        if not self.enabled:
            return False
        self.poll_once()
        self._thread = threading.Thread(
            target=self._run,
            name="removable-drive-monitor",
            daemon=True,
        )
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join()
        for _, watch, _ in self._watches.values():
            self.observer.unschedule(watch)
        self._watches.clear()

    def poll_once(self) -> None:
        drives: dict[str, Path] = {}
        for drive in self.discover():
            root = drive.resolve()
            drives[str(root).casefold()] = root

        for key in set(self._watches) - set(drives):
            root, watch, _ = self._watches.pop(key)
            self.observer.unschedule(watch)
            self._record_device_event("removable_drive_disconnected", root)

        for key, root in drives.items():
            if key in self._watches:
                continue
            if not root.is_dir():
                continue
            label = f"USB drive ({root.drive})"
            handler = FileEventHandler(
                self.bus,
                self.user,
                self.matcher,
                removable=True,
                device_label=label,
            )
            try:
                watch = self.observer.schedule(
                    handler,
                    str(root),
                    recursive=True,
                )
            except OSError as error:
                logger.warning("Could not monitor removable drive %s: %s", root, error)
                continue
            self._watches[key] = (root, watch, handler)
            self._record_device_event(
                "removable_drive_connected",
                root,
                device_label=label,
            )
            handler.scan_removable_directory(root)

    def _record_device_event(
        self,
        action: str,
        root: Path,
        *,
        device_label: str | None = None,
    ) -> None:
        label = device_label or f"USB drive ({root.drive})"
        self.bus.append_event(
            NormalizedEvent(
                kind=EventKind.FILE,
                action=action,
                user=self.user,
                path=str(root),
                storage_type="removable",
                device_label=label,
            )
        )

    def _run(self) -> None:
        while not self._stop_event.wait(self.poll_seconds):
            try:
                self.poll_once()
            except OSError:
                logger.exception("Could not refresh removable-drive monitoring")
