import argparse
import getpass
import logging
import os
from pathlib import Path
import threading

from watchdog.observers import Observer

from core.agent_reporter import AgentReporter
from core.event_bus import EventBus, default_database_path
from core.remote_matcher import HubFingerprintMatcher
from sensors.file_watcher import FileEventHandler
from sensors.removable_monitor import RemovableDriveMonitor

PROJECT_ROOT = Path(__file__).resolve().parents[1]
logger = logging.getLogger(__name__)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Monitor a local endpoint and report file events to the hub."
    )
    parser.add_argument("--database", type=Path, default=default_database_path())
    parser.add_argument("--server-url", required=True)
    parser.add_argument(
        "--token",
        default=os.environ.get("INSIDER_AGENT_TOKEN", ""),
        help="shared agent API token (defaults to INSIDER_AGENT_TOKEN)",
    )
    parser.add_argument("--ca-cert", type=Path)
    parser.add_argument("--usb-poll-seconds", type=float, default=2.0)
    parser.add_argument("--fingerprint-refresh-seconds", type=float, default=60.0)
    parser.add_argument("--no-usb-monitor", action="store_true")
    args = parser.parse_args()

    if not args.token:
        parser.error("set --token or INSIDER_AGENT_TOKEN")
    if args.usb_poll_seconds <= 0:
        parser.error("--usb-poll-seconds must be positive")
    if args.fingerprint_refresh_seconds <= 0:
        parser.error("--fingerprint-refresh-seconds must be positive")

    bus = EventBus(args.database.expanduser().resolve())
    reporter: AgentReporter | None = None
    observer = Observer()
    removable_monitor: RemovableDriveMonitor | None = None
    catalog_stop = threading.Event()
    catalog_thread: threading.Thread | None = None
    try:
        matcher = HubFingerprintMatcher(
            server_url=args.server_url,
            token=args.token,
            ca_cert=args.ca_cert.expanduser().resolve() if args.ca_cert else None,
        )
        matcher.refresh()
        reporter = AgentReporter(
            bus,
            server_url=args.server_url,
            token=args.token,
            ca_cert=args.ca_cert.expanduser().resolve() if args.ca_cert else None,
        )
        file_handler = FileEventHandler(
            bus,
            getpass.getuser(),
            matcher,
        )
        removable_monitor = RemovableDriveMonitor(
            observer,
            bus,
            getpass.getuser(),
            matcher,
            poll_seconds=args.usb_poll_seconds,
        )
        reporter.start()
        observer.start()
        usb_enabled = (
            removable_monitor.start()
            if not args.no_usb_monitor
            else False
        )
        def refresh_catalog() -> None:
            while not catalog_stop.wait(args.fingerprint_refresh_seconds):
                try:
                    matcher.refresh()
                    logger.info("Refreshed protected-file fingerprints from hub")
                except Exception:
                    logger.exception("Could not refresh protected-file fingerprints")

        catalog_thread = threading.Thread(
            target=refresh_catalog,
            name="hub-fingerprint-refresh",
            daemon=True,
        )
        catalog_thread.start()
        print("Monitoring removable drives against the hub's protected-file catalog.")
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
        catalog_stop.set()
        if catalog_thread is not None:
            catalog_thread.join(timeout=3)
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
