from datetime import datetime

from core.event_schema import EventKind, NormalizedEvent


def baseline_deviation(
    user: str,
    host: str,
    timestamp: datetime,
    history: list[NormalizedEvent],
) -> float | None:
    user_history = [event for event in history if event.user == user]
    if not user_history:
        return None

    prior_network = [
        event for event in user_history
        if event.kind == EventKind.NETWORK and event.dest_host
    ]
    score = 0.0
    if prior_network and not any(
        event.dest_host and event.dest_host.lower() == host.lower()
        for event in prior_network
    ):
        score = 0.7
    if timestamp.hour < 8 or timestamp.hour >= 18:
        score = max(score, 0.5)
    return score
