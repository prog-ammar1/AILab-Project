"""Opt-in mitmproxy addon; stores request metadata only, never request bodies."""

import getpass
import os

from core.event_bus import EventBus, default_database_path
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
    def __init__(self):
        self.bus: EventBus | None = None

    def request(self, flow) -> None:
        request = flow.request
        content_type = request.headers.get("content-type", "")
        content_length = request.headers.get("content-length")
        if not is_upload_candidate(request.method, content_type, content_length):
            return
        try:
            size = int(content_length) if content_length else None
        except ValueError:
            size = None
        if self.bus is None:
            self.bus = EventBus(default_database_path())
        self.bus.append_event(
            NormalizedEvent(
                kind=EventKind.NETWORK,
                action="upload_candidate",
                user=getpass.getuser(),
                dest_host=request.pretty_host,
                content_type=content_type or None,
                size=size,
            )
        )

    def done(self) -> None:
        if self.bus is not None:
            self.bus.close()
            self.bus = None


addons = [NetworkWatcher()]
