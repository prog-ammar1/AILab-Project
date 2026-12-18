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
from core.remote_matcher import HubFingerprintMatcher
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


def test_agent_api_serves_hub_catalog_and_accepts_endpoint_events(tmp_path):
    bus = EventBus(":memory:")
    phrase = "amber mountain carries the quiet signal across seven green fields"
    hub_file = tmp_path / "hub-protected" / "secret.txt"
    hub_file.parent.mkdir()
    hub_file.write_text(phrase, encoding="utf-8")
    LocalContentMatcher(bus).index_file(hub_file)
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
    digest = hashlib.sha256(b"synthetic file bytes").hexdigest()
    try:
        for request in (
            Request(
                address + "/v1/fingerprints",
            ),
            Request(
                address + "/v1/events",
                data=b'{"kind":"file"}',
                headers={"Content-Type": "application/json"},
                method="POST",
            ),
        ):
            try:
                urlopen(request)
            except HTTPError as error:
                assert error.code == 401
            else:
                raise AssertionError("agent API accepted an unauthenticated request")

        with urlopen(
            Request(
                address + "/v1/fingerprints",
                headers={"Authorization": "Bearer synthetic-test-token"},
            )
        ) as response:
            catalog = json.loads(response.read())["files"]
        assert catalog[0]["file_path"] == str(hub_file.resolve())
        assert catalog[0]["digest"] == hashlib.sha256(
            phrase.encode("utf-8")
        ).hexdigest()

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
        matcher = HubFingerprintMatcher(
            server_url=address,
            token="synthetic-test-token",
        )
        matcher.refresh()
        usb_copy = tmp_path / "usb" / "renamed-copy.txt"
        usb_copy.parent.mkdir()
        usb_copy.write_text(phrase, encoding="utf-8")
        assert matcher.find_duplicate_paths(usb_copy) == (
            [str(hub_file.resolve())],
            "sha256",
        )

        text_source = hub_file.parent / "long-note.txt"
        long_text = (
            "amber mountain carries the quiet signal across seven green fields "
            "while the hidden notebook protects synthetic research from "
            "accidental transfers beyond blue rivers"
        )
        text_source.write_text(long_text, encoding="utf-8")
        LocalContentMatcher(bus).index_file(text_source)
        matcher.refresh()
        edited_text_copy = tmp_path / "usb" / "edited-note.txt"
        edited_text_copy.write_text(
            "local copy header " + long_text + " local copy footer",
            encoding="utf-8",
        )
        assert matcher.find_duplicate_paths(edited_text_copy) == (
            [str(text_source.resolve())],
            "text_fingerprint",
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        bus.close()


def test_agent_reporter_sends_only_usb_and_copy_events(tmp_path):
    central_bus = EventBus(":memory:")
    local_bus = EventBus(":memory:")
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
    )
    try:
        reporter.start()
        local_bus.append_event(
            NormalizedEvent(
                kind=EventKind.FILE,
                action="modified",
                user="test-user",
                path=str(tmp_path / "ordinary" / "file.txt"),
            )
        )
        local_bus.append_event(
            NormalizedEvent(
                kind=EventKind.FILE,
                action="copy_detected",
                user="test-user",
                endpoint_ip="",
                path=str(tmp_path / "usb" / "copy.bin"),
                duplicate_paths=[str(tmp_path / "hub" / "source.bin")],
                duplicate_method="sha256",
                storage_type="removable",
            )
        )
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if central_bus.all_events():
                break
            time.sleep(0.05)

        assert len(central_bus.all_events()) == 1
        assert central_bus.recent_events(limit=1)[0].action == "copy_detected"
        assert central_bus.recent_events(limit=1)[0].endpoint_ip == "127.0.0.1"
    finally:
        reporter.stop()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        local_bus.close()
        central_bus.close()
