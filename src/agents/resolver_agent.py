import httpx

from src.data_sources.registry import resolve_package
from src.schemas import PackageMetadata


def resolver_tool(name: str, ecosystem: str, version: str | None = None,
                  client: httpx.Client | None = None) -> PackageMetadata:
    """Deterministic package registry lookup."""
    return resolve_package(name, ecosystem, version, client)
