from datetime import datetime
from typing import Any
from urllib.parse import quote

import httpx

from src.schemas import PackageMetadata

REQUEST_TIMEOUT = 10.0
SUPPORTED_ECOSYSTEMS = {"pypi", "npm", "go", "crates.io"}


def _json_get(
    url: str,
    client: httpx.Client | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    owned_client = client is None
    http = client or httpx.Client(timeout=REQUEST_TIMEOUT)
    try:
        response = http.get(url, headers=headers)
        response.raise_for_status()
        return response.json()
    except (httpx.HTTPError, ValueError, TimeoutError):
        return None
    finally:
        if owned_client:
            http.close()


def _escape_go_module_path(name: str) -> str:
    escaped = "".join(f"!{char.lower()}" if char.isupper() else char for char in name)
    return quote(escaped, safe="/!.-_")


def resolve_package(
    name: str,
    ecosystem: str,
    requested_version: str | None = None,
    client: httpx.Client | None = None,
) -> PackageMetadata:
    ecosystem = ecosystem.lower()
    if ecosystem not in SUPPORTED_ECOSYSTEMS:
        raise ValueError(
            "ecosystem must be 'pypi', 'npm', 'go', or 'crates.io'"
        )

    if ecosystem == "pypi":
        payload = _json_get(f"https://pypi.org/pypi/{name}/json", client)
        if not payload:
            return PackageMetadata(name=name, ecosystem="pypi", exists=False,
                                   requested_version=requested_version)
        info = payload.get("info") or {}
        latest = info.get("version")
        upload_time = None
        releases = payload.get("releases") or {}
        if latest and latest in releases and releases[latest]:
            upload_time = releases[latest][0].get("upload_time_iso_8601")
        return PackageMetadata(
            name=name,
            ecosystem="pypi",
            exists=True,
            latest_version=latest,
            requested_version=requested_version,
            is_deprecated=bool(info.get("yanked")) or info.get("deprecated") is True,
            publish_date=_parse_datetime(upload_time),
            maintainer_count=None,
        )

    if ecosystem == "npm":
        payload = _json_get(
            f"https://registry.npmjs.org/{name.replace('/', '%2f')}",
            client,
        )
        if not payload:
            return PackageMetadata(name=name, ecosystem="npm", exists=False,
                                   requested_version=requested_version)
        dist_tags = payload.get("dist-tags") or {}
        latest = dist_tags.get("latest")
        time = payload.get("time") or {}
        return PackageMetadata(
            name=name,
            ecosystem="npm",
            exists=True,
            latest_version=latest,
            requested_version=requested_version,
            is_deprecated=bool(payload.get("deprecated")),
            publish_date=_parse_datetime(time.get(latest)),
            maintainer_count=len(payload.get("maintainers") or []),
        )

    if ecosystem == "go":
        module_path = _escape_go_module_path(name)
        payload = _json_get(
            f"https://proxy.golang.org/{module_path}/@latest",
            client,
        )
        if not payload:
            return PackageMetadata(name=name, ecosystem="go", exists=False,
                                   requested_version=requested_version)
        return PackageMetadata(
            name=name,
            ecosystem="go",
            exists=True,
            latest_version=payload.get("Version"),
            requested_version=requested_version,
            publish_date=_parse_datetime(payload.get("Time")),
        )

    crate_name = quote(name, safe="-")
    payload = _json_get(
        f"https://crates.io/api/v1/crates/{crate_name}",
        client,
        headers={"User-Agent": "agentic-package-risk-verifier/0.1.0"},
    )
    if not payload:
        return PackageMetadata(name=name, ecosystem="crates.io", exists=False,
                               requested_version=requested_version)
    crate = payload.get("crate") or {}
    return PackageMetadata(
        name=name,
        ecosystem="crates.io",
        exists=True,
        latest_version=crate.get("max_stable_version") or crate.get("max_version"),
        requested_version=requested_version,
    )


def _parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
