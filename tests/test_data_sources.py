import json
import httpx
from datetime import datetime

from src.data_sources.freshness import compare_freshness
from src.data_sources.registry import resolve_package
from src.data_sources.vuln_feeds import query_ghsa, query_osv
from src.schemas import PackageMetadata


def test_resolve_pypi_with_mock(monkeypatch):
    payload = {
        "info": {"version": "2.0.0", "deprecated": False},
        "releases": {"2.0.0": [{"upload_time_iso_8601": "2025-01-02T00:00:00Z"}]},
    }

    def handler(request):
        return httpx.Response(200, json=payload)

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        metadata = resolve_package("demo", "pypi", "1.0.0", client)

    assert metadata.exists is True
    assert metadata.latest_version == "2.0.0"
    assert isinstance(metadata.publish_date, datetime)


def test_resolve_nonexistent_pypi():
    def handler(request):
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        metadata = resolve_package("does-not-exist-123", "pypi", client=client)
    assert metadata.exists is False


def test_resolve_go_module_escapes_uppercase_path_components():
    def handler(request):
        assert request.url.path == "/github.com/!azure/azure-sdk-for-go/@latest"
        return httpx.Response(200, json={
            "Version": "v1.2.3",
            "Time": "2025-01-02T00:00:00Z",
        })

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        metadata = resolve_package(
            "github.com/Azure/azure-sdk-for-go", "go", "v1.0.0", client
        )

    assert metadata.exists is True
    assert metadata.latest_version == "v1.2.3"
    assert metadata.publish_date == datetime.fromisoformat("2025-01-02T00:00:00+00:00")


def test_resolve_crate_uses_latest_stable_version():
    def handler(request):
        assert request.url.host == "crates.io"
        assert request.headers["user-agent"] == "agentic-package-risk-verifier/0.1.0"
        return httpx.Response(200, json={
            "crate": {
                "name": "serde",
                "max_version": "2.0.0-alpha",
                "max_stable_version": "1.0.0",
            }
        })

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        metadata = resolve_package("serde", "crates.io", "0.9.0", client)

    assert metadata.exists is True
    assert metadata.latest_version == "1.0.0"


def test_freshness_detects_outdated():
    metadata = PackageMetadata(
        name="demo", ecosystem="pypi", exists=True,
        latest_version="2.0.0", requested_version="1.0.0",
    )
    result = compare_freshness(metadata)
    assert result["requested_is_latest"] is False
    assert result["alternative"] == "demo==2.0.0"


def test_freshness_compares_go_versions_with_optional_v_prefix():
    metadata = PackageMetadata(
        name="example.com/module", ecosystem="go", exists=True,
        latest_version="v1.2.3", requested_version="1.2.3",
    )

    result = compare_freshness(metadata)

    assert result["requested_is_latest"] is True
    assert result["alternative"] is None


def test_freshness_formats_crates_io_alternative_for_cargo():
    metadata = PackageMetadata(
        name="serde", ecosystem="crates.io", exists=True,
        latest_version="1.0.0", requested_version="0.9.0",
    )

    result = compare_freshness(metadata)

    assert result["alternative"] == 'serde = "1.0.0"'


def test_osv_mock():
    def handler(request):
        return httpx.Response(200, json={"vulns": [{
            "id": "OSV-1",
            "summary": "Test vulnerability",
            "published": "2025-02-01T00:00:00Z",
            "database_specific": {"severity": "HIGH"},
        }]})

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        findings = query_osv("demo", "pypi", "1.0.0", client)
    assert len(findings) == 1
    assert findings[0].id == "OSV-1"


def test_osv_uses_canonical_go_and_crates_io_ecosystems():
    requested_ecosystems = []

    def handler(request):
        requested_ecosystems.append(
            json.loads(request.read())["package"]["ecosystem"]
        )
        return httpx.Response(200, json={"vulns": []})

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        query_osv("example.com/module", "go", "v1.0.0", client)
        query_osv("serde", "crates.io", "1.0.0", client)

    assert requested_ecosystems == ["Go", "crates.io"]


def test_ghsa_uses_go_and_rust_ecosystem_filters():
    requested_ecosystems = []

    def handler(request):
        requested_ecosystems.append(request.url.params["ecosystem"])
        return httpx.Response(200, json=[])

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        query_ghsa("example.com/module", "go", client)
        query_ghsa("serde", "crates.io", client)

    assert requested_ecosystems == ["go", "rust"]
