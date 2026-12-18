import hashlib
import json
import time
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from core.agent_reporter import AgentReporter
from core.content_matcher import LocalContentMatcher, fingerprint_texts
from core.event_bus import EventBus
from core.event_schema import EventKind, NormalizedEvent
from sensors.agent_server import create_agent_server


def _post(address, path, payload, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(
        address + path,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    return urlopen(request)


def test_agent_api_accepts_events_and_syncs_fingerprints_and_inventory(tmp_path):
    bus = EventBus(":memory:")
    server = create_agent_server(
        bus,
        host="127.0.0.1",
        port=0,
        token="synthetic-test-token",
    )
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    address = f"http://127.0.0.1:{server.server_address[1]}"
    source_path = str(tmp_path / "protected" / "secret.bin")
    phrase = "amber mountain carries the quiet signal across seven green fields"
    digest = hashlib.sha256(b"synthetic file bytes").hexdigest()
    try:
        try:
            _post(
                address,
                "/v1/events",
                {"kind": "file"},
            )
        except HTTPError as error:
            assert error.code == 401
        else:
            raise AssertionError("agent API accepted an unauthenticated event")

        with _post(
            address,
            "/v1/events",
            {
                "kind": "file",
                "action": "copy_detected",
                "user": "test-user",
                "path": str(tmp_path / "usb" / "renamed.bin"),
                "size": len(b"synthetic file bytes"),
                "duplicate_paths": [source_path],
                "duplicate_method": "sha256",
                "storage_type": "removable",
                "device_label": "USB test device",
            },
            "synthetic-test-token",
        ) as response:
            assert json.loads(response.read())["endpoint_ip"] == "127.0.0.1"

        with _post(
            address,
            "/v1/inventory",
            {
                "root_path": str(tmp_path / "protected"),
                "files": [
                    {
                        "file_path": source_path,
                        "size": len(b"synthetic file bytes"),
                        "digest": digest,
                        "fingerprints": list(fingerprint_texts([phrase])),
                    }
                ],
            },
            "synthetic-test-token",
        ) as response:
            assert json.loads(response.read())["accepted_files"] == 1

        recorded = bus.recent_events(limit=1)[0]
        assert recorded.endpoint_ip == "127.0.0.1"
        assert bus.list_episodes(limit=1)[0]["endpoint_ip"] == "127.0.0.1"
        assert bus.agent_file_records()[0]["size"] == len(b"synthetic file bytes")
        matches = LocalContentMatcher(bus).find_matches([phrase], digests={digest})
        assert {(match.endpoint_ip, match.file_path) for match in matches} == {
            ("127.0.0.1", source_path)
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        bus.close()


def test_agent_reporter_forwards_local_events_and_inventory(tmp_path):
    root = tmp_path / "protected"
    root.mkdir()
    source = root / "synthetic.txt"
    source.write_text(
        "amber mountain carries the quiet signal across seven green fields",
        encoding="utf-8",
    )
    central_bus = EventBus(":memory:")
    local_bus = EventBus(":memory:")
    LocalContentMatcher(local_bus).index_file(source)
    server = create_agent_server(
        central_bus,
        host="127.0.0.1",
        port=0,
        token="synthetic-test-token",
    )
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    reporter = AgentReporter(
        local_bus,
        server_url=f"http://127.0.0.1:{server.server_address[1]}",
        token="synthetic-test-token",
        watch_directory=root,
    )
    try:
        reporter.start()
        reporter.submit_inventory()
        local_bus.append_event(
            NormalizedEvent(
                kind=EventKind.FILE,
                action="modified",
                user="test-user",
                path=str(source),
                size=source.stat().st_size,
            )
        )
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if central_bus.agent_file_records() and central_bus.all_events():
                break
            time.sleep(0.05)

        assert len(central_bus.agent_file_records()) == 1
        assert central_bus.recent_events(limit=1)[0].action == "modified"
        assert central_bus.recent_events(limit=1)[0].endpoint_ip == "127.0.0.1"
    finally:
        reporter.stop()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        local_bus.close()
        central_bus.close()
