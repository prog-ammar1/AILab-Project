import json
import logging
import queue
import ssl
import threading
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from core.event_bus import EventBus
from core.event_schema import EventKind, NormalizedEvent

logger = logging.getLogger(__name__)


class AgentReporter:
    def __init__(
        self,
        bus: EventBus,
        *,
        server_url: str,
        token: str,
        watch_directory: Path,
        ca_cert: Path | None = None,
    ):
        parsed = urlsplit(server_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("server URL must be an absolute HTTP or HTTPS URL")
        if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            raise ValueError("server URL must not include a path, query, or fragment")
        if not token:
            raise ValueError("agent token must not be empty")
        if parsed.scheme != "https" and parsed.hostname not in {
            "localhost",
            "127.0.0.1",
            "::1",
        }:
            raise ValueError("HTTPS is required when reporting to a remote server")
        self.bus = bus
        self.server_url = server_url.rstrip("/")
        self.token = token
        self.watch_directory = watch_directory.resolve()
        self.ca_cert = ca_cert
        self._queue: queue.Queue[tuple[str, Any] | None] = queue.Queue()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self.bus.add_event_listener(self.record_event)
        self._thread = threading.Thread(
            target=self._run,
            name="endpoint-agent-reporter",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._queue.put(None)
        if self._thread is not None:
            self._thread.join(timeout=6)

    def record_event(self, event: NormalizedEvent) -> None:
        self._queue.put(("event", event.model_dump(mode="json")))
        if event.kind != EventKind.FILE or not event.path:
            return
        try:
            in_watch_folder = Path(event.path).resolve().is_relative_to(
                self.watch_directory
            )
        except (OSError, ValueError):
            in_watch_folder = False
        if in_watch_folder:
            self.submit_inventory()

    def submit_inventory(self) -> None:
        self._queue.put(("inventory", None))

    def _inventory_payload(self) -> dict[str, Any]:
        return {
            "root_path": str(self.watch_directory),
            "files": self.bus.content_index_records(self.watch_directory),
        }

    def _post(self, path: str, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request = Request(
            self.server_url + path,
            data=body,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        context = (
            ssl.create_default_context(cafile=str(self.ca_cert))
            if self.ca_cert
            else None
        )
        try:
            with urlopen(request, timeout=5, context=context) as response:
                if response.status != 200:
                    raise URLError(f"agent server returned HTTP {response.status}")
        except HTTPError as error:
            detail = error.read(2048).decode("utf-8", errors="replace")
            if error.code >= 500:
                raise URLError(f"agent server returned HTTP {error.code}") from error
            logger.error("Agent report rejected (%s): %s", error.code, detail)

    def _run(self) -> None:
        while not self._stop_event.is_set():
            item = self._queue.get()
            if item is None:
                return
            kind, payload = item
            while not self._stop_event.is_set():
                try:
                    if kind == "event":
                        self._post("/v1/events", payload)
                    else:
                        self._post("/v1/inventory", self._inventory_payload())
                    break
                except (URLError, TimeoutError, OSError) as error:
                    logger.warning("Could not report to central server: %s", error)
                    self._stop_event.wait(5)
