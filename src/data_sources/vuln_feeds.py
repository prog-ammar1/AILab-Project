from datetime import datetime
from typing import Any

import httpx

from src.schemas import VulnFinding

REQUEST_TIMEOUT = 10.0
OSV_ECOSYSTEMS = {
    "pypi": "PyPI",
    "npm": "npm",
    "go": "Go",
    "crates.io": "crates.io",
}
GHSA_ECOSYSTEMS = {
    "pypi": "pip",
    "npm": "npm",
    "go": "go",
    "crates.io": "rust",
}


def _parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def query_osv(name: str, ecosystem: str, version: str | None = None,
              client: httpx.Client | None = None) -> list[VulnFinding]:
    if ecosystem not in OSV_ECOSYSTEMS:
        raise ValueError(f"Unsupported ecosystem: {ecosystem}")
    query: dict[str, Any] = {
        "package": {"name": name, "ecosystem": OSV_ECOSYSTEMS[ecosystem]},
    }
    if version:
        query["version"] = version

    try:
        owned_client = client is None
        http = client or httpx.Client(timeout=REQUEST_TIMEOUT)
        response = http.post("https://api.osv.dev/v1/query", json=query)
        response.raise_for_status()
        vulns = response.json().get("vulns") or []
        return [_osv_finding(item) for item in vulns]
    except (httpx.HTTPError, ValueError, TimeoutError):
        return []
    finally:
        if owned_client:
            http.close()


def _osv_finding(item: dict[str, Any]) -> VulnFinding:
    aliases = item.get("aliases") or []
    severity = None
    severity_items = item.get("database_specific", {}).get("severity")
    if isinstance(severity_items, str):
        severity = severity_items
    elif item.get("severity"):
        severity = str(item["severity"][0].get("score")) if item["severity"] else None
    return VulnFinding(
        source="osv",
        id=item.get("id") or (aliases[0] if aliases else "unknown"),
        severity=severity,
        published=_parse_datetime(item.get("published")),
        summary=item.get("summary") or item.get("details") or "No summary provided",
    )


def query_ghsa(name: str, ecosystem: str,
               client: httpx.Client | None = None) -> list[VulnFinding]:
    if ecosystem not in GHSA_ECOSYSTEMS:
        raise ValueError(f"Unsupported ecosystem: {ecosystem}")
    ecosystem_name = GHSA_ECOSYSTEMS[ecosystem]
    try:
        owned_client = client is None
        http = client or httpx.Client(timeout=REQUEST_TIMEOUT)
        response = http.get(
            "https://api.github.com/advisories",
            params={"ecosystem": ecosystem_name, "per_page": 100},
            headers={"Accept": "application/vnd.github+json"},
        )
        response.raise_for_status()
        findings = []
        name_lower = name.lower()
        for item in response.json():
            package_names = [
                (v.get("package") or {}).get("name", "").lower()
                for v in item.get("vulnerabilities") or []
            ]
            if name_lower not in package_names:
                continue
            finding = VulnFinding(
                source="ghsa",
                id=item.get("ghsa_id") or item.get("cve_id") or "unknown",
                severity=item.get("severity"),
                published=_parse_datetime(item.get("published_at")),
                summary=item.get("summary") or "No summary provided",
            )
            findings.append(finding)
        return findings
    except (httpx.HTTPError, ValueError, TimeoutError):
        return []
    finally:
        if owned_client:
            http.close()


def query_vulnerabilities(name: str, ecosystem: str,
                          version: str | None = None,
                          client: httpx.Client | None = None) -> list[VulnFinding]:
    osv = query_osv(name, ecosystem, version, client)
    ghsa = query_ghsa(name, ecosystem, client)
    unique = {}
    for finding in osv + ghsa:
        unique[finding.id] = finding
    return list(unique.values())
