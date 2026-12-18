import argparse
import getpass
import logging
import os
from pathlib import Path

from watchdog.observers import Observer

from core.agent_reporter import AgentReporter
from core.content_matcher import LocalContentMatcher
from core.event_bus import EventBus, default_database_path
from sensors.file_watcher import FileEventHandler
from sensors.removable_monitor import RemovableDriveMonitor

PROJECT_ROOT = Path(__file__).resolve().parents[1]
logger = logging.getLogger(__name__)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Monitor a local endpoint and report file events to the hub."
    )
    parser.add_argument("--watch-directory", type=Path, default=PROJECT_ROOT / "data")
    parser.add_argument("--database", type=Path, default=default_database_path())
    parser.add_argument("--server-url", required=True)
    parser.add_argument(
        "--token",
        default=os.environ.get("INSIDER_AGENT_TOKEN", ""),
        help="shared agent API token (defaults to INSIDER_AGENT_TOKEN)",
    )
    parser.add_argument("--ca-cert", type=Path)
    parser.add_argument("--usb-poll-seconds", type=float, default=2.0)
    parser.add_argument("--no-usb-monitor", action="store_true")
    args = parser.parse_args()

    root = args.watch_directory.expanduser().resolve()
    if not root.is_dir():
        parser.error(f"not a directory: {root}")
    if not args.token:
        parser.error("set --token or INSIDER_AGENT_TOKEN")
    if args.usb_poll_seconds <= 0:
        parser.error("--usb-poll-seconds must be positive")

    bus = EventBus(args.database.expanduser().resolve())
    reporter: AgentReporter | None = None
    observer = Observer()
    removable_monitor: RemovableDriveMonitor | None = None
    try:
        matcher = LocalContentMatcher(bus)
        reporter = AgentReporter(
            bus,
            server_url=args.server_url,
            token=args.token,
            watch_directory=root,
            ca_cert=args.ca_cert.expanduser().resolve() if args.ca_cert else None,
        )
        file_handler = FileEventHandler(bus, getpass.getuser(), matcher)
        removable_monitor = RemovableDriveMonitor(
            observer,
            bus,
            getpass.getuser(),
            matcher,
            poll_seconds=args.usb_poll_seconds,
        )
        reporter.start()
        observer.schedule(file_handler, str(root), recursive=True)
        observer.start()
        indexed_files, indexed_fingerprints = file_handler.scan_protected_directory(root)
        reporter.submit_inventory()
        usb_enabled = (
            removable_monitor.start()
            if not args.no_usb_monitor
            else False
        )
        print(f"Watching endpoint folder: {root}")
        print(
            f"Indexed {indexed_files} files "
            f"({indexed_fingerprints} text fingerprints)."
        )
        print(f"Reporting to: {args.server_url}")
        print(
            "USB monitoring is active."
            if usb_enabled
            else "USB monitoring is disabled or unavailable."
        )
        print("Press Ctrl+C to stop the endpoint agent.")
        observer.join()
    except KeyboardInterrupt:
        print("\nStopping endpoint agent.")
    except Exception:
        logger.exception("Endpoint agent failed")
        raise
    finally:
        if removable_monitor is not None:
            removable_monitor.stop()
        if observer.is_alive():
            observer.stop()
            observer.join()
        if reporter is not None:
            reporter.stop()
        bus.close()


if __name__ == "__main__":
    main()
