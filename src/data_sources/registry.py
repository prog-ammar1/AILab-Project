from datetime import datetime
from typing import Any

import httpx

from src.schemas import PackageMetadata

REQUEST_TIMEOUT = 10.0


def _json_get(url: str, client: httpx.Client | None = None) -> dict[str, Any] | None:
    try:
        owned_client = client is None
        http = client or httpx.Client(timeout=REQUEST_TIMEOUT)
        response = http.get(url)
        response.raise_for_status()
        return response.json()
    except (httpx.HTTPError, ValueError, TimeoutError):
        return None
    finally:
        if owned_client:
            http.close()


def resolve_package(
    name: str,
    ecosystem: str,
    requested_version: str | None = None,
    client: httpx.Client | None = None,
) -> PackageMetadata:
    ecosystem = ecosystem.lower()
    if ecosystem not in {"pypi", "npm"}:
        raise ValueError("ecosystem must be 'pypi' or 'npm'")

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


def _parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
