import argparse
import getpass
import os
import shutil
import socket
import subprocess
import sys
import sysconfig
import time
from pathlib import Path

from watchdog.observers import Observer

from core.content_matcher import LocalContentMatcher
from core.event_bus import EventBus, default_database_path
from dashboard.web import serve
from sensors.file_watcher import FileEventHandler
from sensors.removable_monitor import RemovableDriveMonitor

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _mitmdump_executable() -> str:
    executable = shutil.which("mitmdump")
    if executable:
        return executable
    scripts = Path(sysconfig.get_path("scripts"))
    for candidate in (scripts / "mitmdump.exe", scripts / "mitmdump"):
        if candidate.is_file():
            return str(candidate)
    raise FileNotFoundError(
        "mitmdump was not found. Install mitmproxy with "
        "'python -m pip install mitmproxy'."
    )


def _wait_for_proxy(process: subprocess.Popen, port: int) -> None:
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                "mitmdump exited during startup; check its terminal output "
                "for the cause (the port may already be in use)."
            )
        with socket.socket() as connection:
            connection.settimeout(0.2)
            if connection.connect_ex(("127.0.0.1", port)) == 0:
                time.sleep(0.25)
                if process.poll() is not None:
                    raise RuntimeError(
                        "mitmdump exited after startup; check its terminal output."
                    )
                return
        time.sleep(0.2)
    raise TimeoutError(f"mitmdump did not listen on 127.0.0.1:{port} within 8 seconds")


def _stop_process(process: subprocess.Popen | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the local file monitor, proxy sensor, triage worker, and web dashboard."
    )
    parser.add_argument("--watch-directory", type=Path, default=PROJECT_ROOT / "data")
    parser.add_argument("--database", type=Path, default=default_database_path())
    parser.add_argument("--model", default="qwen2.5:1.5b")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--ui-port", type=int, default=8765)
    parser.add_argument("--no-model", action="store_true")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--no-usb-monitor", action="store_true")
    parser.add_argument("--usb-poll-seconds", type=float, default=2.0)
    parser.add_argument("--refresh-seconds", type=float, default=2.5)
    args = parser.parse_args()
    root = args.watch_directory.expanduser().resolve()
    if not root.is_dir():
        parser.error(f"not a directory: {root}")
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if not 1 <= args.ui_port <= 65535:
        parser.error("--ui-port must be between 1 and 65535")
    if args.refresh_seconds <= 0:
        parser.error("--refresh-seconds must be positive")
    if args.usb_poll_seconds <= 0:
        parser.error("--usb-poll-seconds must be positive")

    database_path = args.database.expanduser().resolve()
    database_path.parent.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment["INSIDER_DB_PATH"] = str(database_path)

    bus = EventBus(database_path)
    matcher = LocalContentMatcher(bus)
    observer = Observer()
    file_handler = FileEventHandler(bus, getpass.getuser(), matcher)
    removable_monitor = RemovableDriveMonitor(
        observer,
        bus,
        getpass.getuser(),
        matcher,
        poll_seconds=args.usb_poll_seconds,
    )
    proxy_process = None
    worker_process = None
    try:
        observer.schedule(
            file_handler,
            str(root),
            recursive=True,
        )
        observer.start()
        indexed_files, indexed_fingerprints = file_handler.scan_protected_directory(root)
        usb_monitor_enabled = (
            removable_monitor.start() if not args.no_usb_monitor else False
        )

        addon_path = PROJECT_ROOT / "sensors" / "network_watcher.py"
        proxy_process = subprocess.Popen(
            [
                _mitmdump_executable(),
                "--quiet",
                "--listen-host",
                "127.0.0.1",
                "--listen-port",
                str(args.port),
                "-s",
                str(addon_path),
            ],
            cwd=PROJECT_ROOT,
            env=environment,
        )
        _wait_for_proxy(proxy_process, args.port)

        worker_command = [
            sys.executable,
            "-m",
            "core.worker",
            "--database",
            str(database_path),
            "--model",
            args.model,
        ]
        if args.no_model:
            worker_command.append("--no-model")
        worker_process = subprocess.Popen(
            worker_command,
            cwd=PROJECT_ROOT,
            env=environment,
        )
        time.sleep(0.5)
        if worker_process.poll() is not None:
            raise RuntimeError(
                "The triage worker exited during startup; check its terminal output."
            )
        print(f"Watching: {root}")
        print(
            f"Indexed {indexed_files} supported files "
            f"({indexed_fingerprints} fingerprints)."
        )
        print(f"Proxy: 127.0.0.1:{args.port}")
        print("System proxy settings were not changed.")
        if usb_monitor_enabled:
            print("USB removable-drive monitoring is active.")
        elif args.no_usb_monitor:
            print("USB removable-drive monitoring is disabled by option.")
        else:
            print("USB removable-drive monitoring is available on Windows only.")
        serve(
            bus,
            watch_directory=root,
            proxy_port=args.port,
            model=args.model,
            model_enabled=not args.no_model,
            ui_port=args.ui_port,
            open_browser=not args.no_browser,
            refresh_seconds=args.refresh_seconds,
            usb_monitor_enabled=usb_monitor_enabled,
        )
    except KeyboardInterrupt:
        print("\nStopping local monitor.")
    finally:
        removable_monitor.stop()
        if observer.is_alive():
            observer.stop()
            observer.join()
        _stop_process(worker_process)
        _stop_process(proxy_process)
        bus.close()


if __name__ == "__main__":
    main()
