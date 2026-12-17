from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from agents.tools import domain_risk_lookup, sensitivity_lookup
from agents.triage_agent import TriageAgent
from core.correlator import correlate_upload
from core.event_bus import EventBus
from core.event_schema import EventKind, NormalizedEvent
from core.orchestrator import Orchestrator
from decision.escalation_rules import escalation_action
from eval.run_eval import run_evaluation
from sensors.file_watcher import FileEventHandler
from sensors.network_watcher import is_upload_candidate


ROOT = Path(__file__).resolve().parents[1]


def event(kind: EventKind, action: str, **kwargs) -> NormalizedEvent:
    kwargs.setdefault("timestamp", datetime.now(timezone.utc))
    return NormalizedEvent(kind=kind, action=action, user="test-user", **kwargs)


def test_domain_matching_requires_domain_boundary():
    config = ROOT / "config" / "domains.yaml"
    assert domain_risk_lookup("sub.chatgpt.com", config) == "ai_tools"
    assert domain_risk_lookup("notchatgpt.com", config) == "unknown"


def test_network_upload_candidates_use_metadata_thresholds():
    assert is_upload_candidate(
        "POST", "multipart/form-data; boundary=x", "200", threshold_bytes=1024
    )
    assert is_upload_candidate(
        "PUT", "application/octet-stream", "2048", threshold_bytes=1024
    )
    assert not is_upload_candidate(
        "POST", "application/json", "200", threshold_bytes=1024
    )


def test_sensitivity_prefers_highest_matching_tier():
    config = ROOT / "config" / "sensitivity_rules.yaml"
    assert sensitivity_lookup(r"C:\work\contracts\internal_nda.docx", config) == "high"


def test_correlator_uses_same_user_and_window_only():
    upload_time = datetime.now(timezone.utc)
    upload = event(
        EventKind.NETWORK, "upload_candidate",
        timestamp=upload_time, dest_host="example.com",
    )
    recent = event(
        EventKind.FILE, "modified",
        timestamp=upload_time - timedelta(minutes=2), path=r"C:\test\file.txt",
    )
    old = event(
        EventKind.FILE, "modified",
        timestamp=upload_time - timedelta(minutes=20), path=r"C:\test\old.txt",
    )
    assert correlate_upload(upload, [recent, old]) == [recent]


def test_event_and_episode_audit_rows_reject_mutation():
    bus = EventBus(":memory:")
    record = event(EventKind.FILE, "modified", path="test.txt")
    bus.append_event(record)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        bus._connection.execute("DELETE FROM events")
    bus.close()


def test_file_watcher_can_write_from_watchdog_dispatch_thread(tmp_path):
    bus = EventBus(":memory:")
    handler = FileEventHandler(bus, "test-user")
    moved_event = SimpleNamespace(
        is_directory=False,
        src_path=str(tmp_path / "before.txt"),
        dest_path=str(tmp_path / "after.txt"),
    )

    with ThreadPoolExecutor(max_workers=1) as executor:
        executor.submit(handler.on_moved, moved_event).result()

    records = bus.all_events()
    assert len(records) == 1
    assert records[0].action == "moved"
    assert records[0].old_path == moved_event.src_path
    assert records[0].path == moved_event.dest_path
    bus.close()


def test_model_disabled_pipeline_records_rule_fallback():
    bus = EventBus(":memory:")
    pipeline = Orchestrator(bus, config_directory=ROOT / "config", use_model=False)
    touched = event(EventKind.FILE, "modified", path=r"C:\contracts\confidential.txt")
    upload = event(
        EventKind.NETWORK, "upload_candidate", dest_host="chatgpt.com",
        content_type="multipart/form-data",
    )
    pipeline.ingest(touched)
    episode = pipeline.ingest(upload)
    assert episode is not None
    assert episode["triage_source"] == "rule_fallback"
    assert episode["action"] == "flag_for_review"
    assert episode["correlation"]["confidence"] == "low"
    bus.close()


def test_worker_can_process_queued_event_once():
    bus = EventBus(":memory:")
    pipeline = Orchestrator(bus, config_directory=ROOT / "config", use_model=False)
    touched = event(EventKind.FILE, "modified", path=r"C:\contracts\confidential.txt")
    upload = event(
        EventKind.NETWORK, "upload_candidate", dest_host="chatgpt.com",
        content_type="multipart/form-data",
    )
    bus.append_event(touched)
    bus.append_event(upload)
    assert bus.pending_network_events() == []
    queued = bus.pending_network_events(grace_seconds=0)
    assert [item.event_id for item in queued] == [upload.event_id]
    episode = pipeline.process_network_event(queued[0])
    assert episode is not None
    bus.mark_event_processed(upload.event_id, "episode_created")
    assert bus.pending_network_events() == []
    bus.close()


def test_escalation_is_deterministic_and_does_not_ignore_context():
    assert escalation_action("low", "ai_tools", "high") == "flag_for_review"
    assert escalation_action("low", "sanctioned_saas", "low") == "log_only"


def test_synthetic_evaluation_reports_all_scenarios():
    result = run_evaluation()
    assert result["scenario_count"] == 4
    assert result["action_matches"] == 4


def test_model_request_contains_only_derived_context():
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return (
                b'{"message":{"content":"{\\"risk_tier\\":\\"low\\",'
                b'\\"justification\\":\\"Metadata indicates routine activity.\\"}"}}'
            )

    request_context = {
        "sensitivity_tier": "low",
        "destination_tier": "sanctioned_saas",
        "baseline_deviation": 0.0,
        "file_actions": ["modified"],
        "path": r"C:\private\confidential.txt",
        "request_body": "must not be sent",
    }
    captured = {}

    def fake_urlopen(request, timeout):
        captured.update(__import__("json").loads(request.data))
        return Response()

    with patch("agents.triage_agent.urlopen", fake_urlopen):
        result, _, error = TriageAgent().classify(request_context)
    assert result is not None
    assert error is None
    prompt = captured["messages"][1]["content"]
    assert "private" not in prompt
    assert "must not be sent" not in prompt
