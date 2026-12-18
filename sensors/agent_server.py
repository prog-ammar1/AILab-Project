import hmac
import ipaddress
import json
import logging
import re
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from core.content_matcher import MAX_INDEX_FILE_BYTES
from core.event_bus import EventBus
from core.event_schema import EventKind, NormalizedEvent
from core.orchestrator import Orchestrator

logger = logging.getLogger(__name__)
MAX_AGENT_BODY_BYTES = 20 * 1024 * 1024
PROJECT_ROOT = Path(__file__).resolve().parents[1]


class AgentInventoryFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(min_length=1, max_length=4096)
    size: int = Field(ge=0, le=MAX_INDEX_FILE_BYTES)
    digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    fingerprints: list[str] = Field(default_factory=list, max_length=10000)

    @field_validator("fingerprints")
    @classmethod
    def fingerprints_must_be_sha256(cls, values: list[str]) -> list[str]:
        if any(re.fullmatch(r"[a-f0-9]{64}", value) is None for value in values):
            raise ValueError("fingerprints must be lowercase SHA-256 values")
        return values


class AgentInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    root_path: str = Field(min_length=1, max_length=4096)
    files: list[AgentInventoryFile] = Field(max_length=10000)


def _client_ip(address: str) -> str:
    parsed = ipaddress.ip_address(address)
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped:
        return str(parsed.ipv4_mapped)
    return str(parsed)


def create_agent_server(
    bus: EventBus,
    *,
    host: str,
    port: int,
    token: str,
    tls_cert: Path | None = None,
    tls_key: Path | None = None,
) -> ThreadingHTTPServer:
    if not token:
        raise ValueError("agent API token must not be empty")
    if (tls_cert is None) != (tls_key is None):
        raise ValueError("both TLS certificate and key are required")

    orchestrator = Orchestrator(
        bus,
        config_directory=PROJECT_ROOT / "config",
        use_model=False,
    )

    class AgentHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if not hmac.compare_digest(
                self.headers.get("Authorization", ""),
                f"Bearer {token}",
            ):
                self._send_json(401, {"error": "unauthorized"})
                return
            if urlsplit(self.path).path != "/v1/fingerprints":
                self._send_json(404, {"error": "not found"})
                return
            bus.touch_endpoint(_client_ip(self.client_address[0]))
            self._send_json(
                200,
                {"files": bus.protected_fingerprint_records()},
            )

        def do_POST(self) -> None:
            if not hmac.compare_digest(
                self.headers.get("Authorization", ""),
                f"Bearer {token}",
            ):
                self._send_json(401, {"error": "unauthorized"})
                return

            try:
                body_size = int(self.headers.get("Content-Length", ""))
            except ValueError:
                self._send_json(411, {"error": "content length required"})
                return
            if body_size < 1:
                self._send_json(400, {"error": "request body is empty"})
                return
            if body_size > MAX_AGENT_BODY_BYTES:
                self._send_json(413, {"error": "request body is too large"})
                return
            try:
                payload = json.loads(self.rfile.read(body_size))
                endpoint_ip = _client_ip(self.client_address[0])
                path = urlsplit(self.path).path
                if path == "/v1/events":
                    self._receive_event(payload, endpoint_ip)
                elif path == "/v1/inventory":
                    self._receive_inventory(payload, endpoint_ip)
                else:
                    self._send_json(404, {"error": "not found"})
            except (json.JSONDecodeError, UnicodeDecodeError, ValidationError) as error:
                self._send_json(400, {"error": "invalid request", "detail": str(error)})
            except (KeyError, TypeError, ValueError) as error:
                self._send_json(400, {"error": "invalid request", "detail": str(error)})
            except Exception:
                logger.exception("Agent API request failed")
                self._send_json(500, {"error": "server error"})

        def _receive_event(self, payload: Any, endpoint_ip: str) -> None:
            event = NormalizedEvent.model_validate(payload)
            if event.kind != EventKind.FILE:
                self._send_json(400, {"error": "agents may report file events only"})
                return
            accepted_actions = {
                "copy_detected",
                "copy_renamed",
                "copy_modified",
                "copy_deleted",
                "removable_drive_connected",
                "removable_drive_disconnected",
            }
            if event.action not in accepted_actions:
                self._send_json(400, {"error": "unsupported endpoint event"})
                return
            if event.action.startswith("copy_") and (
                not event.duplicate_paths or event.storage_type != "removable"
            ):
                self._send_json(400, {"error": "copy alert must identify removable media"})
                return
            bus.touch_endpoint(endpoint_ip)
            event, inserted = bus.append_remote_event(event, endpoint_ip)
            if inserted and event.action in {"copy_detected", "copy_renamed"}:
                orchestrator.process_file_copy_event(event)
            self._send_json(200, {"accepted": inserted, "endpoint_ip": endpoint_ip})

        def _receive_inventory(self, payload: Any, endpoint_ip: str) -> None:
            inventory = AgentInventory.model_validate(payload)
            files = [item.model_dump() for item in inventory.files]
            bus.touch_endpoint(endpoint_ip)
            bus.replace_agent_inventory(
                endpoint_ip,
                inventory.root_path,
                files,
            )
            self._send_json(
                200,
                {"accepted_files": len(files), "endpoint_ip": endpoint_ip},
            )

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format: str, *args: object) -> None:
            _ = _format, args

    class AgentHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    server = AgentHTTPServer((host, port), AgentHandler)
    if tls_cert is not None and tls_key is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(tls_cert), str(tls_key))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server
