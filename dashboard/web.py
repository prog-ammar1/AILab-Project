import argparse
import ipaddress
import json
import threading
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PureWindowsPath
from urllib.parse import parse_qs, urlsplit

from core.event_bus import EventBus, default_database_path
from core.event_schema import EventKind, NormalizedEvent

HTML_PATH = Path(__file__).with_name("index.html")


def _display_name(path: str) -> str:
    return PureWindowsPath(path).name if "\\" in path else Path(path).name


def _event_record(
    event: NormalizedEvent, endpoint_names: dict[str, str]
) -> dict:
    is_file = event.kind == EventKind.FILE
    device_event = event.action in {
        "removable_drive_connected",
        "removable_drive_disconnected",
    }
    filename = (
        event.device_label
        if device_event and event.device_label
        else _display_name(event.path or event.old_path or "")
        if is_file
        else ""
    )
    endpoint_ip = event.endpoint_ip
    return {
        "id": event.event_id,
        "timestamp": event.timestamp.isoformat(),
        "kind": "file" if is_file else "network",
        "action": event.action,
        "target": filename or event.dest_host or "Unknown destination",
        "size": event.size,
        "matched_files": [
            _display_name(path) for path in event.duplicate_paths
        ] or [
            _display_name(match.file_path) for match in event.content_matches
        ],
        "storage_type": event.storage_type,
        "device_label": event.device_label,
        "endpoint_ip": endpoint_ip,
        "endpoint_name": endpoint_names.get(endpoint_ip or "", ""),
    }


def _episode_record(episode: dict, endpoint_names: dict[str, str]) -> dict:
    correlation = episode.get("correlation", {})
    endpoint_ip = episode.get("endpoint_ip")
    return {
        "id": episode["episode_id"],
        "timestamp": episode["timestamp"],
        "host": episode["dest_host"],
        "risk_tier": episode["risk_tier"],
        "action": episode["action"],
        "justification": episode["justification"],
        "triage_source": episode.get("triage_source", "unknown"),
        "correlation_type": correlation.get("type", "unknown"),
        "endpoint_ip": endpoint_ip,
        "endpoint_name": endpoint_names.get(endpoint_ip or "", ""),
        "matched_files": [
            _display_name(path) for path in correlation.get("duplicate_paths", [])
        ]
        or [
            _display_name(match["file_path"])
            for match in correlation.get("content_matches", [])
        ],
    }


def dashboard_payload(
    bus: EventBus,
    *,
    watch_directory: Path,
    proxy_port: int,
    model: str,
    model_enabled: bool,
    refresh_seconds: float,
    usb_monitor_enabled: bool,
    proxy_host: str = "127.0.0.1",
    event_limit: int = 50,
) -> dict:
    if not 1 <= event_limit <= 5000:
        raise ValueError("event_limit must be between 1 and 5000")
    events = bus.recent_events(limit=event_limit)
    endpoints = bus.list_endpoints()
    endpoint_names = {
        endpoint["endpoint_ip"]: endpoint["display_name"]
        for endpoint in endpoints
    }
    indexed_file_records = [
        {
            "endpoint_ip": None,
            "endpoint_name": "This server",
            "root_path": str(watch_directory),
            "file_path": record["file_path"],
            "file_name": _display_name(record["file_path"]),
            "size": record["size"],
        }
        for record in bus.content_index_records(watch_directory)
    ]
    indexed_file_records.extend(
        {
            **record,
            "endpoint_name": record["display_name"] or record["endpoint_ip"],
            "file_name": _display_name(record["file_path"]),
        }
        for record in bus.agent_file_records()
    )

    metrics = bus.dashboard_metrics()
    return {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "config": {
            "watch_directory": str(watch_directory),
            "proxy_address": f"{proxy_host}:{proxy_port}",
            "model": model if model_enabled else "Rule-based mode",
            "model_enabled": model_enabled,
            "refresh_seconds": refresh_seconds,
            "usb_monitor_enabled": usb_monitor_enabled,
        },
        "stats": {
            "indexed_files": len(indexed_file_records),
            "recorded_requests": metrics["events"].get(EventKind.NETWORK.value, 0),
            "alerts": metrics["alert_count"],
            "episodes": metrics["episode_count"],
            "risk_levels": metrics["episodes"],
            "recent_matches": sum(
                event.action
                in {"content_match", "copy_detected", "copy_renamed"}
                for event in events
            ),
        },
        "events": [
            _event_record(event, endpoint_names) for event in reversed(events)
        ],
        "events_total": sum(metrics["events"].values()),
        "events_loaded": len(events),
        "episodes": [
            _episode_record(episode, endpoint_names)
            for episode in bus.list_episodes(limit=30)
        ],
        "endpoints": endpoints,
        "indexed_files": indexed_file_records[:2000],
        "indexed_file_total": len(indexed_file_records),
    }


def create_server(
    bus: EventBus,
    *,
    watch_directory: Path,
    proxy_port: int,
    model: str,
    model_enabled: bool,
    ui_port: int,
    refresh_seconds: float = 2.5,
    usb_monitor_enabled: bool = False,
    proxy_host: str = "127.0.0.1",
) -> ThreadingHTTPServer:
    index_html = HTML_PATH.read_bytes()

    class DashboardHandler(BaseHTTPRequestHandler):
        def _is_local_request(self) -> bool:
            host_header = self.headers.get("Host", "")
            try:
                parsed_host = urlsplit("//" + host_header)
                return (
                    parsed_host.hostname in {"127.0.0.1", "localhost"}
                    and parsed_host.port == self.server.server_port
                )
            except ValueError:
                return False

        def do_GET(self) -> None:
            if not self._is_local_request():
                self.send_error(403, "Dashboard accepts local hostnames only")
                return

            path = urlsplit(self.path).path
            if path == "/":
                self._send(200, index_html, "text/html; charset=utf-8")
                return
            if path == "/api/dashboard":
                query = parse_qs(urlsplit(self.path).query)
                try:
                    event_limit = int(query.get("event_limit", ["50"])[0])
                except ValueError:
                    self.send_error(400, "event_limit must be an integer")
                    return
                if not 1 <= event_limit <= 5000:
                    self.send_error(400, "event_limit must be between 1 and 5000")
                    return
                payload = dashboard_payload(
                    bus,
                    watch_directory=watch_directory,
                    proxy_port=proxy_port,
                    proxy_host=proxy_host,
                    model=model,
                    model_enabled=model_enabled,
                    refresh_seconds=refresh_seconds,
                    usb_monitor_enabled=usb_monitor_enabled,
                    event_limit=event_limit,
                )
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
                return
            if path == "/favicon.ico":
                self._send(204, b"", "image/x-icon")
                return
            self.send_error(404)

        def do_POST(self) -> None:
            if not self._is_local_request():
                self.send_error(403, "Dashboard accepts local hostnames only")
                return
            if urlsplit(self.path).path != "/api/endpoints":
                self.send_error(404)
                return
            try:
                length = int(self.headers.get("Content-Length", ""))
                if not 1 <= length <= 4096:
                    raise ValueError("request body size is invalid")
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict):
                    raise ValueError("request body must be an object")
                endpoint_ip = str(ipaddress.ip_address(payload.get("ip", "")))
                display_name = payload.get("name")
                if not isinstance(display_name, str) or len(display_name) > 80:
                    raise ValueError("endpoint name must be at most 80 characters")
                display_name = display_name.strip()
            except (TypeError, ValueError, json.JSONDecodeError) as error:
                self._send(
                    400,
                    json.dumps({"error": str(error)}).encode("utf-8"),
                    "application/json; charset=utf-8",
                )
                return
            try:
                bus.set_endpoint_name(endpoint_ip, display_name)
            except KeyError:
                self._send(404, b'{"error":"unknown endpoint"}', "application/json")
                return
            self._send(200, b'{"saved":true}', "application/json")

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; "
                "style-src 'unsafe-inline'; connect-src 'self'; "
                "img-src data:; base-uri 'none'; frame-ancestors 'none'",
            )
            self.end_headers()
            if body:
                self.wfile.write(body)

        def log_message(self, _format: str, *args: object) -> None:
            _ = _format, args

    class LocalDashboardServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    return LocalDashboardServer(
        ("127.0.0.1", ui_port),
        DashboardHandler,
    )


def serve(
    bus: EventBus,
    *,
    watch_directory: Path,
    proxy_port: int,
    model: str,
    model_enabled: bool,
    ui_port: int,
    open_browser: bool = True,
    refresh_seconds: float = 2.5,
    usb_monitor_enabled: bool = False,
    proxy_host: str = "127.0.0.1",
) -> None:
    server = create_server(
        bus,
        watch_directory=watch_directory,
        proxy_port=proxy_port,
        model=model,
        model_enabled=model_enabled,
        ui_port=ui_port,
        refresh_seconds=refresh_seconds,
        usb_monitor_enabled=usb_monitor_enabled,
        proxy_host=proxy_host,
    )
    address = f"http://127.0.0.1:{ui_port}"
    print(f"Dashboard: {address}")
    print("Local-only interface; press Ctrl+C to stop all project services.")
    browser_timer = None
    if open_browser:
        browser_timer = threading.Timer(
            0.7, webbrowser.open, args=(address,), kwargs={"new": 2}
        )
        browser_timer.daemon = True
        browser_timer.start()
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        if browser_timer is not None:
            browser_timer.cancel()
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Serve the local-only insider-risk dashboard."
    )
    parser.add_argument("--database", type=Path, default=default_database_path())
    parser.add_argument("--watch-directory", type=Path, default=Path("data"))
    parser.add_argument("--proxy-port", type=int, default=8080)
    parser.add_argument("--ui-port", type=int, default=8765)
    parser.add_argument("--model", default="qwen2.5:1.5b")
    parser.add_argument("--refresh-seconds", type=float, default=2.5)
    parser.add_argument("--no-model", action="store_true")
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.ui_port <= 65535:
        parser.error("--ui-port must be between 1 and 65535")
    if args.refresh_seconds <= 0:
        parser.error("--refresh-seconds must be positive")

    bus = EventBus(args.database)
    try:
        serve(
            bus,
            watch_directory=args.watch_directory.resolve(),
            proxy_port=args.proxy_port,
            model=args.model,
            model_enabled=not args.no_model,
            ui_port=args.ui_port,
            open_browser=not args.no_browser,
            refresh_seconds=args.refresh_seconds,
        )
    except KeyboardInterrupt:
        print("\nStopping dashboard.")
    finally:
        bus.close()


if __name__ == "__main__":
    main()
