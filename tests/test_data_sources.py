import httpx
from datetime import datetime

from src.data_sources.freshness import compare_freshness
from src.data_sources.registry import resolve_package
from src.data_sources.vuln_feeds import query_osv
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


def test_freshness_detects_outdated():
    metadata = PackageMetadata(
        name="demo", ecosystem="pypi", exists=True,
        latest_version="2.0.0", requested_version="1.0.0",
    )
    result = compare_freshness(metadata)
    assert result["requested_is_latest"] is False
    assert result["alternative"] == "demo==2.0.0"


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
