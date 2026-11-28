from mcp.server.fastmcp import FastMCP

from src.pipeline import run

mcp = FastMCP("package-risk-verifier")


@mcp.tool()
def verify_package(name: str, ecosystem: str, version: str | None = None) -> dict:
    """Verify a PyPI or npm package before it is adopted."""
    return run(name=name, ecosystem=ecosystem, version=version).model_dump(mode="json")


if __name__ == "__main__":
    mcp.run()
