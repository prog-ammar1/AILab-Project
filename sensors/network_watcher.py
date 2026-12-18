"""Opt-in mitmproxy addon; stores request metadata only, never request bodies."""

import getpass
import os
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.event_bus import EventBus, default_database_path
from core.content_matcher import (
    LocalContentMatcher,
    extract_request_digests,
    extract_request_texts,
)
from core.event_schema import EventKind, NormalizedEvent

UPLOAD_THRESHOLD_BYTES = int(os.environ.get("INSIDER_UPLOAD_THRESHOLD_BYTES", "1048576"))
if UPLOAD_THRESHOLD_BYTES < 1:
    raise ValueError("INSIDER_UPLOAD_THRESHOLD_BYTES must be positive")


def is_upload_candidate(
    method: str,
    content_type: str,
    content_length: str | None,
    *,
    threshold_bytes: int = UPLOAD_THRESHOLD_BYTES,
) -> bool:
    if not content_length:
        return "multipart/form-data" in content_type.lower()
    try:
        size = int(content_length)
    except ValueError:
        return "multipart/form-data" in content_type.lower()
    return size >= threshold_bytes or (
        method.upper() == "POST"
        and "multipart/form-data" in content_type.lower()
    )


class NetworkWatcher:
    def __init__(
        self,
        bus: EventBus | None = None,
        content_matcher: LocalContentMatcher | None = None,
    ):
        self.bus = bus
        self.content_matcher = content_matcher

    def request(self, flow) -> None:
        request = flow.request
        method = request.method.upper()
        content_type = request.headers.get("content-type", "")
        content_length = request.headers.get("content-length")
        body = request.get_content(strict=False) or b""
        try:
            size = len(body) if body else (
                int(content_length) if content_length else None
            )
        except ValueError:
            size = len(body) if body else None
        candidate = is_upload_candidate(
            method,
            content_type,
            str(size) if size is not None else content_length,
        )

        query = urlsplit(request.url).query
        if not candidate and not body and not query:
            return

        request_texts: list[str] = []
        request_digests: set[str] = set()
        if method in {"POST", "PUT", "PATCH"} and body:
            request_texts.extend(extract_request_texts(content_type, body))
            request_digests = extract_request_digests(content_type, body)
        if query:
            request_texts.extend(
                value
                for _, value in parse_qsl(query, keep_blank_values=False)
            )

        matches = []
        if request_texts or request_digests:
            if self.bus is None:
                self.bus = EventBus(default_database_path())
            if self.content_matcher is None:
                self.content_matcher = LocalContentMatcher(self.bus)
            matches = self.content_matcher.find_matches(
                request_texts,
                digests=request_digests,
            )
        if not candidate and not matches:
            return
        if self.bus is None:
            self.bus = EventBus(default_database_path())
        peername = getattr(
            getattr(flow, "client_conn", None),
            "peername",
            None,
        )
        endpoint_ip = (
            peername[0]
            if isinstance(peername, tuple)
            and peername
            and isinstance(peername[0], str)
            else None
        )
        network_event = NormalizedEvent(
            kind=EventKind.NETWORK,
            action="content_match" if matches else "upload_candidate",
            user=getpass.getuser(),
            endpoint_ip=endpoint_ip,
            dest_host=request.pretty_host,
            content_type=content_type or None,
            size=size,
            content_matches=matches,
        )
        if endpoint_ip:
            self.bus.touch_endpoint(endpoint_ip)
        self.bus.append_event(network_event)

    def done(self) -> None:
        if self.bus is not None:
            self.bus.close()
            self.bus = None


addons = [NetworkWatcher()]
