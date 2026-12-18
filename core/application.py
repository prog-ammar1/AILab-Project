import argparse
import getpass
import ipaddress
import os
import shutil
import socket
import subprocess
import sys
import sysconfig
import threading
import time
from pathlib import Path

from watchdog.observers import Observer

from core.content_matcher import LocalContentMatcher
from core.event_bus import EventBus, default_database_path
from dashboard.web import serve
from sensors.file_watcher import FileEventHandler
from sensors.agent_server import create_agent_server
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


def _wait_for_proxy(
    process: subprocess.Popen, port: int, listen_host: str
) -> None:
    deadline = time.monotonic() + 8
    connection_host = (
        "::1"
        if listen_host == "::"
        else "127.0.0.1"
        if listen_host == "0.0.0.0"
        else listen_host
    )
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                "mitmdump exited during startup; check its terminal output "
                "for the cause (the port may already be in use)."
            )
        try:
            with socket.create_connection(
                (connection_host, port), timeout=0.2
            ):
                time.sleep(0.25)
                if process.poll() is not None:
                    raise RuntimeError(
                        "mitmdump exited after startup; check its terminal output."
                    )
                return
        except OSError:
            pass
        time.sleep(0.2)
    raise TimeoutError(
        f"mitmdump did not listen on {listen_host}:{port} within 8 seconds"
    )


def _stop_process(process: subprocess.Popen | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def _is_loopback_address(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the local file monitor, proxy sensor, triage worker, and web dashboard."
    )
    parser.add_argument("--watch-directory", type=Path, default=PROJECT_ROOT / "data")
    parser.add_argument("--database", type=Path, default=default_database_path())
    parser.add_argument("--model", default="qwen2.5:1.5b")
    parser.add_argument("--proxy-host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--ui-port", type=int, default=8765)
    parser.add_argument(
        "--agent-host",
        help="enable the endpoint API and bind it to this address",
    )
    parser.add_argument("--agent-port", type=int, default=8766)
    parser.add_argument(
        "--agent-token",
        default=os.environ.get("INSIDER_AGENT_TOKEN", ""),
        help="shared agent API token (defaults to INSIDER_AGENT_TOKEN)",
    )
    parser.add_argument("--agent-tls-cert", type=Path)
    parser.add_argument("--agent-tls-key", type=Path)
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
    if not 1 <= args.agent_port <= 65535:
        parser.error("--agent-port must be between 1 and 65535")
    if args.agent_port in {args.port, args.ui_port}:
        parser.error("--agent-port must differ from --port and --ui-port")
    if args.refresh_seconds <= 0:
        parser.error("--refresh-seconds must be positive")
    if args.usb_poll_seconds <= 0:
        parser.error("--usb-poll-seconds must be positive")
    if args.agent_host and not args.agent_token:
        parser.error("set --agent-token or INSIDER_AGENT_TOKEN to enable the agent API")
    if (args.agent_tls_cert is None) != (args.agent_tls_key is None):
        parser.error("--agent-tls-cert and --agent-tls-key must be used together")
    if args.agent_host and not _is_loopback_address(args.agent_host):
        if args.agent_tls_cert is None:
            parser.error("TLS certificate and key are required for a non-loopback agent API")
    if not args.agent_host and (args.agent_tls_cert or args.agent_tls_key):
        parser.error("--agent-host is required to enable the agent API")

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
    agent_server = None
    agent_thread: threading.Thread | None = None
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
        if args.agent_host:
            agent_server = create_agent_server(
                bus,
                host=args.agent_host,
                port=args.agent_port,
                token=args.agent_token,
                tls_cert=(
                    args.agent_tls_cert.expanduser().resolve()
                    if args.agent_tls_cert
                    else None
                ),
                tls_key=(
                    args.agent_tls_key.expanduser().resolve()
                    if args.agent_tls_key
                    else None
                ),
            )
            agent_thread = threading.Thread(
                target=agent_server.serve_forever,
                kwargs={"poll_interval": 0.25},
                name="endpoint-agent-api",
                daemon=True,
            )
            agent_thread.start()

        addon_path = PROJECT_ROOT / "sensors" / "network_watcher.py"
        proxy_process = subprocess.Popen(
            [
                _mitmdump_executable(),
                "--quiet",
                "--listen-host",
                args.proxy_host,
                "--listen-port",
                str(args.port),
                "-s",
                str(addon_path),
            ],
            cwd=PROJECT_ROOT,
            env=environment,
        )
        _wait_for_proxy(proxy_process, args.port, args.proxy_host)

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
        print(f"Proxy: {args.proxy_host}:{args.port}")
        print("System proxy settings were not changed.")
        if agent_server:
            scheme = "https" if args.agent_tls_cert else "http"
            print(f"Endpoint API: {scheme}://{args.agent_host}:{args.agent_port}")
        if usb_monitor_enabled:
            print("USB removable-drive monitoring is active.")
        elif args.no_usb_monitor:
            print("USB removable-drive monitoring is disabled by option.")
        else:
            print("USB removable-drive monitoring is unavailable on this platform.")
        serve(
            bus,
            watch_directory=root,
            proxy_host=args.proxy_host,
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
        if agent_server is not None and agent_thread is not None:
            agent_server.shutdown()
        if agent_thread is not None:
            agent_thread.join(timeout=3)
        if agent_server is not None:
            agent_server.server_close()
        if observer.is_alive():
            observer.stop()
            observer.join()
        _stop_process(worker_process)
        _stop_process(proxy_process)
        bus.close()


if __name__ == "__main__":
    main()
