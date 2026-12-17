from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from agents.tools import domain_risk_lookup, sensitivity_lookup
from agents.triage_agent import TriageAgent, rule_based_triage
from core.baseline import baseline_deviation
from core.correlator import correlate_upload
from core.event_bus import EventBus, default_database_path
from core.event_schema import EventKind, NormalizedEvent
from decision.escalation_rules import escalation_action


class Orchestrator:
    def __init__(
        self,
        bus: EventBus | None = None,
        *,
        model: str = "qwen2.5:1.5b",
        config_directory: str | Path = "config",
        use_model: bool = True,
    ):
        self.bus = bus or EventBus(default_database_path())
        self.config_directory = Path(config_directory)
        self.triage_agent = TriageAgent(model=model) if use_model else None

    def ingest(self, event: NormalizedEvent) -> dict | None:
        history = self.bus.all_events(user=event.user)
        self.bus.append_event(event)
        if event.kind != EventKind.NETWORK:
            return None
        return self.process_network_event(event, history=history)

    def process_network_event(
        self,
        event: NormalizedEvent,
        *,
        history: list[NormalizedEvent] | None = None,
    ) -> dict | None:
        if event.kind != EventKind.NETWORK:
            raise ValueError("network processing requires a network event")
        if history is None:
            history = [
                prior for prior in self.bus.all_events(user=event.user)
                if prior.event_id != event.event_id and prior.timestamp < event.timestamp
            ]
        recent_files = correlate_upload(
            event,
            self.bus.events_since(
                event.timestamp - timedelta(minutes=10),
                kind=EventKind.FILE.value,
                user=event.user,
            ),
        )
        if not (recent_files or event.content_matches) or not event.dest_host:
            return None

        matched_paths = [match.file_path for match in event.content_matches]
        correlated_paths = [
            file_event.path or file_event.old_path
            for file_event in recent_files
        ]
        sensitivity = max(
            (
                sensitivity_lookup(
                    file_path,
                    self.config_directory / "sensitivity_rules.yaml",
                )
                for file_path in matched_paths + correlated_paths
            ),
            key={"low": 0, "medium": 1, "high": 2}.__getitem__,
        )
        destination_tier = domain_risk_lookup(
            event.dest_host, self.config_directory / "domains.yaml"
        )
        deviation = baseline_deviation(
            event.user, event.dest_host, event.timestamp, history
        )
        context = {
            "sensitivity_tier": sensitivity,
            "destination_tier": destination_tier,
            "baseline_deviation": deviation,
            "file_actions": sorted(
                {file_event.action for file_event in recent_files}
                | ({"content_match"} if event.content_matches else set())
            ),
            "content_match": bool(event.content_matches),
            "matched_file_count": len(event.content_matches),
        }

        model_result = None
        raw_model_output = None
        model_error = "model disabled"
        if self.triage_agent is not None:
            model_result, raw_model_output, model_error = self.triage_agent.classify(context)
        triage = model_result or rule_based_triage(context)
        action = escalation_action(
            triage.risk_tier,
            destination_tier,
            sensitivity,
            content_match=bool(event.content_matches),
        )
        episode = {
            "episode_id": str(uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "user": event.user,
            "dest_host": event.dest_host,
            "risk_tier": triage.risk_tier,
            "action": action,
            "sensitivity_tier": sensitivity,
            "destination_tier": destination_tier,
            "baseline_deviation": deviation,
            "triage_source": "ollama" if model_result else "rule_fallback",
            "justification": triage.justification,
            "model_error": model_error,
            "raw_model_output": raw_model_output,
            "correlation": {
                "type": (
                    "content_fingerprint"
                    if event.content_matches
                    else "temporal"
                ),
                "confidence": "medium" if event.content_matches else "low",
                "window_minutes": 10,
                "file_event_ids": [file_event.event_id for file_event in recent_files],
                "content_matches": [
                    match.model_dump() for match in event.content_matches
                ],
                "file_events": [
                    {
                        "timestamp": file_event.timestamp.isoformat(),
                        "action": file_event.action,
                        "path": file_event.path,
                        "old_path": file_event.old_path,
                    }
                    for file_event in recent_files
                ],
            },
        }
        self.bus.append_episode(episode)
        return episode
