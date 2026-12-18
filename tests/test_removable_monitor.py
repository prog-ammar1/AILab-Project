from pathlib import Path
from unittest.mock import Mock

from watchdog.events import FileCreatedEvent, FileDeletedEvent, FileMovedEvent

from core.content_matcher import LocalContentMatcher
from core.event_bus import EventBus
from sensors.removable_monitor import (
    DRIVE_REMOVABLE,
    RemovableDriveMonitor,
    _linux_removable_mounts,
    _logical_drive_roots,
    _removable_roots,
)
from sensors.file_watcher import FileEventHandler


def test_removable_drive_detection_selects_only_removable_volumes():
    roots = _logical_drive_roots((1 << 2) | (1 << 4) | (1 << 25))
    assert roots == ["C:\\", "E:\\", "Z:\\"]
    drives = _removable_roots(
        roots,
        lambda root: DRIVE_REMOVABLE if root == "E:\\" else 3,
    )
    assert [str(drive) for drive in drives] == ["E:\\"]


def test_linux_discovery_finds_mounted_usb_device_including_fixed_usb_disks(tmp_path):
    sysfs = tmp_path / "sys" / "devices" / "usb1" / "block"
    (sysfs / "sdb1").mkdir(parents=True)

    mountinfo = tmp_path / "mountinfo"
    mountinfo.write_text(
        "36 25 8:17 / /media/test/USB\\040Drive rw,nosuid - vfat /dev/sdb1 rw\n"
        "37 25 259:1 / / rw,relatime - ext4 /dev/nvme0n1p1 rw\n",
        encoding="utf-8",
    )

    assert _linux_removable_mounts(mountinfo, sysfs) == [
        Path("/media/test/USB Drive").resolve()
    ]


def test_linux_discovery_accepts_sysfs_removable_flag(tmp_path):
    sysfs = tmp_path / "sys" / "class" / "block"
    disk = sysfs / "sdc"
    disk.mkdir(parents=True)
    (disk / "removable").write_text("1\n", encoding="ascii")
    mountinfo = tmp_path / "mountinfo"
    mountinfo.write_text(
        "38 25 8:32 / /media/test/card rw,nosuid - vfat /dev/sdc rw\n",
        encoding="utf-8",
    )

    assert _linux_removable_mounts(mountinfo, sysfs) == [
        Path("/media/test/card").resolve()
    ]


def test_usb_copy_rename_and_delete_keep_auditable_source_relationship(tmp_path):
    source_dir = tmp_path / "protected"
    usb_dir = tmp_path / "usb"
    source_dir.mkdir()
    usb_dir.mkdir()
    source = source_dir / "confidential_package.bin"
    original_bytes = b"synthetic confidential test bytes\x00\x01"
    source.write_bytes(original_bytes)

    bus = EventBus(tmp_path / "audit.db")
    matcher = LocalContentMatcher(bus)
    matcher.index_file(source)
    handler = FileEventHandler(
        bus,
        "test-user",
        matcher,
        removable=True,
        device_label="USB drive (E:)",
    )

    first_copy = usb_dir / "renamed-copy.bin"
    first_copy.write_bytes(original_bytes)
    handler.on_created(FileCreatedEvent(str(first_copy)))

    first_event = bus.recent_events(limit=1)[0]
    assert first_event.action == "copy_detected"
    assert first_event.duplicate_method == "sha256"
    assert first_event.duplicate_paths == [str(source.resolve())]
    assert bus.list_episodes(limit=1)[0]["action"] == "flag_for_review"

    bus.close()
    bus = EventBus(tmp_path / "audit.db")
    matcher = LocalContentMatcher(bus)
    handler = FileEventHandler(
        bus,
        "test-user",
        matcher,
        removable=True,
        device_label="USB drive (E:)",
    )

    renamed_copy = usb_dir / "a-completely-different-name.bin"
    first_copy.rename(renamed_copy)
    handler.on_moved(FileMovedEvent(str(first_copy), str(renamed_copy)))
    renamed_event = bus.recent_events(limit=1)[0]
    assert renamed_event.action == "copy_renamed"
    assert renamed_event.duplicate_paths == [str(source.resolve())]
    assert bus.copy_sources(str(renamed_copy.resolve())) == [str(source.resolve())]

    renamed_copy.unlink()
    handler.on_deleted(FileDeletedEvent(str(renamed_copy)))
    deleted_event = bus.recent_events(limit=1)[0]
    assert deleted_event.action == "copy_deleted"
    assert deleted_event.duplicate_paths == [str(source.resolve())]
    assert bus.copy_sources(str(renamed_copy.resolve())) == []
    assert len(bus.all_events()) == 3
    bus.close()


def test_removable_drive_scan_finds_existing_copies_and_records_disconnect(tmp_path):
    source_dir = tmp_path / "protected"
    usb_dir = tmp_path / "mounted-usb"
    source_dir.mkdir()
    usb_dir.mkdir()
    source = source_dir / "confidential_notes.dat"
    source.write_bytes(b"synthetic source file")
    (usb_dir / "renamed-before-mount.dat").write_bytes(source.read_bytes())

    bus = EventBus(":memory:")
    matcher = LocalContentMatcher(bus)
    matcher.index_file(source)
    observer = Mock()
    watch = object()
    observer.schedule.return_value = watch
    connected = [usb_dir]
    monitor = RemovableDriveMonitor(
        observer,
        bus,
        "test-user",
        matcher,
        discover=lambda: connected,
    )

    monitor.poll_once()
    actions = [event.action for event in bus.all_events()]
    assert actions == ["removable_drive_connected", "copy_detected"]
    assert bus.list_episodes(limit=1)[0]["destination_tier"] == "removable_media"

    connected.clear()
    monitor.poll_once()
    assert bus.recent_events(limit=1)[0].action == "removable_drive_disconnected"
    observer.unschedule.assert_called_once_with(watch)
    monitor.stop()
    bus.close()


def test_startup_scan_detects_existing_renamed_copy_in_watched_folder(tmp_path):
    protected = tmp_path / "protected"
    protected.mkdir()
    original = protected / "confidential_source.bin"
    renamed_copy = protected / "unrelated_name.bin"
    original.write_bytes(b"synthetic file bytes for startup copy detection")
    renamed_copy.write_bytes(original.read_bytes())

    bus = EventBus(":memory:")
    matcher = LocalContentMatcher(bus)
    handler = FileEventHandler(bus, "test-user", matcher)

    indexed_files, _ = handler.scan_protected_directory(protected)

    duplicate_events = [
        event for event in bus.all_events() if event.action == "copy_detected"
    ]
    assert indexed_files == 2
    assert len(duplicate_events) == 1
    assert duplicate_events[0].path in {
        str(original.resolve()),
        str(renamed_copy.resolve()),
    }
    assert len(duplicate_events[0].duplicate_paths) == 1
    bus.close()
