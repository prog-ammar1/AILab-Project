from datetime import timedelta

from core.event_schema import EventKind, NormalizedEvent


def correlate_upload(
    upload: NormalizedEvent,
    recent_events: list[NormalizedEvent],
    *,
    window_minutes: int = 10,
) -> list[NormalizedEvent]:
    if upload.kind != EventKind.NETWORK:
        raise ValueError("correlation requires a network event")

    start = upload.timestamp - timedelta(minutes=window_minutes)
    return [
        event
        for event in recent_events
        if event.kind == EventKind.FILE
        and event.user == upload.user
        and start <= event.timestamp <= upload.timestamp
    ]
