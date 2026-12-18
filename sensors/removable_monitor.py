import ctypes
import logging
import os
import re
import sys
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


def _is_linux() -> bool:
    return sys.platform.startswith("linux")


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


def _unescape_mount_field(value: str) -> str:
    return re.sub(
        r"\\([0-7]{3})",
        lambda match: chr(int(match.group(1), 8)),
        value,
    )


def _is_linux_removable_device(device_name: str, sysfs_root: Path) -> bool:
    device_path = sysfs_root / device_name
    if not device_path.exists():
        return False
    resolved = device_path.resolve()
    for candidate in (resolved, *resolved.parents):
        removable_path = candidate / "removable"
        try:
            if removable_path.read_text(encoding="ascii").strip() == "1":
                return True
        except OSError:
            pass
        if any(
            part.startswith("usb") and part[3:].isdigit()
            for part in candidate.parts
        ):
            return True
    return False


def _linux_removable_mounts(
    mountinfo_path: Path = Path("/proc/self/mountinfo"),
    sysfs_root: Path = Path("/sys/class/block"),
) -> list[Path]:
    try:
        mountinfo = mountinfo_path.read_text(encoding="utf-8")
    except OSError as error:
        logger.warning("Could not read Linux mount information: %s", error)
        return []

    mounts: dict[str, Path] = {}
    for line in mountinfo.splitlines():
        fields = line.split()
        try:
            separator = fields.index("-")
            mount_point = Path(_unescape_mount_field(fields[4]))
            source = _unescape_mount_field(fields[separator + 2])
        except (IndexError, ValueError):
            continue
        if not source.startswith("/dev/"):
            continue
        device_name = Path(source).resolve().name
        if not device_name or not _is_linux_removable_device(device_name, sysfs_root):
            continue
        root = mount_point.resolve()
        mounts[str(root)] = root
    return list(mounts.values())


def discover_removable_drives() -> list[Path]:
    if _is_linux():
        return _linux_removable_mounts()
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
        return _is_windows() or _is_linux()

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
            label = _device_label(root)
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
        label = device_label or _device_label(root)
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


def _device_label(root: Path) -> str:
    return f"USB drive ({root.drive or root.name or root})"
