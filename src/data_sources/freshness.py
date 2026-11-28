from packaging.version import InvalidVersion, Version

from src.schemas import PackageMetadata


def compare_freshness(metadata: PackageMetadata) -> dict:
    if not metadata.exists:
        return {
            "fresh": False,
            "requested_is_latest": False,
            "is_deprecated": False,
            "alternative": None,
        }

    requested = metadata.requested_version
    latest = metadata.latest_version
    requested_is_latest = False
    if requested and latest:
        try:
            requested_is_latest = Version(requested) == Version(latest)
        except InvalidVersion:
            requested_is_latest = requested == latest

    alternative = None
    if not requested_is_latest and latest:
        alternative = f"{metadata.name}@{latest}" if metadata.ecosystem == "npm" else f"{metadata.name}=={latest}"

    return {
        "fresh": requested_is_latest and not metadata.is_deprecated,
        "requested_is_latest": requested_is_latest,
        "is_deprecated": metadata.is_deprecated,
        "alternative": alternative,
    }
