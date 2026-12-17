import json
from datetime import datetime, timezone
from pathlib import Path
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from core.event_bus import EventBus
from core.event_schema import ContentMatch, EventKind, NormalizedEvent
from dashboard.web import create_server


ROOT = Path(__file__).resolve().parents[1]


def test_local_dashboard_serves_sanitized_activity_and_episode_data(tmp_path):
    watched_file = tmp_path / "confidential_synthetic.txt"
    excerpt = "synthetic amber mountain signal across a quiet green field"
    watched_file.write_text(excerpt, encoding="utf-8")
    bus = EventBus(":memory:")
    bus.replace_content_fingerprints(str(watched_file.resolve()), {"a" * 64})
    event = NormalizedEvent(
        kind=EventKind.NETWORK,
        action="content_match",
        user="test-user",
        dest_host="chatgpt.com",
        content_matches=[
            ContentMatch(file_path=str(watched_file.resolve()), matching_shingles=1)
        ],
    )
    bus.append_event(event)
    bus.append_event(
        NormalizedEvent(
            kind=EventKind.FILE,
            action="copy_detected",
            user="test-user",
            path=str(tmp_path / "usb" / "renamed-copy.bin"),
            duplicate_paths=[str(watched_file.resolve())],
            duplicate_method="sha256",
            storage_type="removable",
            device_label="USB drive (E:)",
        )
    )
    bus.append_episode(
        {
            "episode_id": "test-episode",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "user": "test-user",
            "dest_host": "chatgpt.com",
            "risk_tier": "high",
            "action": "flag_for_review",
            "sensitivity_tier": "high",
            "destination_tier": "ai_tools",
            "baseline_deviation": 0.0,
            "triage_source": "rule_fallback",
            "justification": "A local content fingerprint matched.",
            "correlation": {
                "type": "content_fingerprint",
                "content_matches": [
                    {
                        "file_path": str(watched_file.resolve()),
                        "matching_shingles": 1,
                    }
                ],
            },
        }
    )

    server = create_server(
        bus,
        watch_directory=tmp_path.resolve(),
        proxy_port=8080,
        model="qwen2.5:1.5b",
        model_enabled=True,
        ui_port=0,
        usb_monitor_enabled=True,
    )
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        address = f"http://127.0.0.1:{server.server_address[1]}"
        with urlopen(address + "/") as response:
            page = response.read().decode("utf-8")
            assert response.status == 200
            assert "LOCALSHIELD" in page
        with urlopen(address + "/api/dashboard") as response:
            payload = json.loads(response.read())
        malicious_host = Request(
            address + "/api/dashboard",
            headers={"Host": f"attacker.example:{server.server_address[1]}"},
        )
        try:
            urlopen(malicious_host)
        except HTTPError as error:
            assert error.code == 403
        else:
            raise AssertionError("Dashboard accepted a non-local Host header")
        assert payload["stats"]["indexed_files"] == 1
        assert payload["stats"]["recent_matches"] == 2
        assert payload["config"]["usb_monitor_enabled"] is True
        copy_event = next(
            item for item in payload["events"] if item["action"] == "copy_detected"
        )
        assert copy_event["target"] == "renamed-copy.bin"
        assert copy_event["matched_files"] == [watched_file.name]
        assert str(watched_file.resolve()) not in json.dumps(copy_event)
        assert payload["episodes"][0]["action"] == "flag_for_review"
        assert payload["episodes"][0]["matched_files"] == [watched_file.name]
        assert str(watched_file.resolve()) not in json.dumps(payload)
        assert excerpt not in json.dumps(payload)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        bus.close()
