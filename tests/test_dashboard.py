import json
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from core.content_matcher import fingerprint_texts
from core.event_bus import EventBus
from core.event_schema import ContentMatch, EventKind, NormalizedEvent
from dashboard.web import HTML_PATH, create_server


ROOT = Path(__file__).resolve().parents[1]


def test_dashboard_pages_are_independent_views():
    class PageViewParser(HTMLParser):
        def __init__(self):
            super().__init__()
            self.stack = []
            self.page_parents = {}

        def handle_starttag(self, tag, attrs):
            attributes = dict(attrs)
            classes = attributes.get("class", "").split()
            page_id = (
                attributes.get("data-page")
                if tag == "div" and "page-view" in classes
                else None
            )
            if page_id:
                self.page_parents[page_id] = next(
                    (parent for _, parent in reversed(self.stack) if parent),
                    None,
                )
            if tag not in {
                "area", "base", "br", "col", "embed", "hr", "img",
                "input", "link", "meta", "param", "source", "track", "wbr",
            }:
                self.stack.append((tag, page_id))

        def handle_endtag(self, tag):
            for index in range(len(self.stack) - 1, -1, -1):
                if self.stack[index][0] == tag:
                    del self.stack[index:]
                    break

    parser = PageViewParser()
    parser.feed(HTML_PATH.read_text(encoding="utf-8"))

    assert set(parser.page_parents) == {
        "overview",
        "activity",
        "episodes",
        "risk-distribution",
        "monitor-status",
        "files-indexed",
        "endpoints",
    }
    assert all(parent is None for parent in parser.page_parents.values())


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


def test_dashboard_maps_endpoint_ip_and_lists_remote_file_sizes(tmp_path):
    bus = EventBus(":memory:")
    endpoint_ip = "192.0.2.45"
    bus.touch_endpoint(endpoint_ip)
    bus.replace_agent_inventory(
        endpoint_ip,
        "/home/test/protected",
        [
            {
                "file_path": "/home/test/protected/synthetic.txt",
                "size": 1536,
                "digest": "a" * 64,
                "fingerprints": list(
                    fingerprint_texts(
                        ["amber mountain carries the quiet signal across seven green fields"]
                    )
                ),
            }
        ],
    )
    bus.append_event(
        NormalizedEvent(
            kind=EventKind.FILE,
            action="copy_detected",
            user="test-user",
            endpoint_ip=endpoint_ip,
            path="/media/usb/renamed.txt",
            duplicate_paths=["/home/test/protected/synthetic.txt"],
            duplicate_method="sha256",
        )
    )
    server = create_server(
        bus,
        watch_directory=tmp_path.resolve(),
        proxy_port=8080,
        model="qwen2.5:1.5b",
        model_enabled=False,
        ui_port=0,
    )
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    address = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        untrusted_mapping = Request(
            address + "/api/endpoints",
            data=json.dumps({"ip": endpoint_ip, "name": "untrusted"}).encode(),
            headers={
                "Content-Type": "application/json",
                "Host": f"attacker.example:{server.server_address[1]}",
            },
            method="POST",
        )
        try:
            urlopen(untrusted_mapping)
        except HTTPError as error:
            assert error.code == 403
        else:
            raise AssertionError("dashboard accepted endpoint changes from a foreign Host")

        mapping = Request(
            address + "/api/endpoints",
            data=json.dumps({"ip": endpoint_ip, "name": "Design laptop"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(mapping) as response:
            assert response.status == 200
        with urlopen(address + "/api/dashboard") as response:
            payload = json.loads(response.read())

        assert payload["endpoints"][0]["display_name"] == "Design laptop"
        assert payload["events"][0]["endpoint_name"] == "Design laptop"
        assert payload["events"][0]["endpoint_ip"] == endpoint_ip
        assert payload["indexed_files"][0]["file_name"] == "synthetic.txt"
        assert payload["indexed_files"][0]["size"] == 1536
        assert payload["indexed_files"][0]["root_path"] == "/home/test/protected"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        bus.close()


def test_dashboard_activity_api_loads_requested_log_batch(tmp_path):
    bus = EventBus(":memory:")
    timestamp = datetime.now(timezone.utc)
    for index in range(120):
        bus.append_event(
            NormalizedEvent(
                kind=EventKind.FILE,
                action="created",
                user="test-user",
                timestamp=timestamp.replace(microsecond=index * 1000),
                path=f"/synthetic/log-{index:03}.txt",
            )
        )
    server = create_server(
        bus,
        watch_directory=tmp_path.resolve(),
        proxy_port=8080,
        model="qwen2.5:1.5b",
        model_enabled=False,
        ui_port=0,
    )
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    address = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with urlopen(address + "/api/dashboard?event_limit=50") as response:
            first_batch = json.loads(response.read())
        with urlopen(address + "/api/dashboard?event_limit=100") as response:
            expanded_batch = json.loads(response.read())

        assert first_batch["events_loaded"] == 50
        assert first_batch["events_total"] == 120
        assert first_batch["events"][0]["target"] == "log-119.txt"
        assert first_batch["events"][-1]["target"] == "log-070.txt"
        assert expanded_batch["events_loaded"] == 100
        assert expanded_batch["events"][-1]["target"] == "log-020.txt"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        bus.close()
