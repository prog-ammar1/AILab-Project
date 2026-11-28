from src.data_sources.freshness import compare_freshness
from src.schemas import PackageMetadata


def freshness_tool(metadata: PackageMetadata) -> dict:
    """Deterministic freshness and deprecation check."""
    return compare_freshness(metadata)
