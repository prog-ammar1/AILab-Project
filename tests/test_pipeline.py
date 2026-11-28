from unittest.mock import patch

from src.pipeline import run
from src.schemas import PackageMetadata, VulnFinding, SignalResult


def test_hallucinated_package_short_circuits():
    missing = PackageMetadata(name="hallucinated_xyz", ecosystem="pypi", exists=False)
    with patch("src.pipeline.resolver_tool", return_value=missing):
        result = run("hallucinated_xyz", "pypi")
    assert result.verdict == "blocked"
    assert result.contributing_agents == ["Resolver"]


def test_pipeline_wires_deterministic_agents():
    metadata = PackageMetadata(
        name="requests", ecosystem="pypi", exists=True,
        latest_version="2.32.5", requested_version="2.32.5",
    )
    with (
        patch("src.pipeline.resolver_tool", return_value=metadata),
        patch("src.pipeline.freshness_tool", return_value={
            "fresh": True, "requested_is_latest": True,
            "is_deprecated": False, "alternative": None,
        }),
        patch("src.pipeline.vulnerability_tool", return_value=[
            VulnFinding(source="osv", id="OSV-TEST", summary="none")
        ]),
        patch("src.pipeline.search_web", return_value=[]),
        patch("src.pipeline.interpret_signals",
              return_value=SignalResult(summary="No risk")),
        patch("src.pipeline.aggregate_verdict") as aggregate,
    ):
        aggregate.return_value = __import__(
            "src.schemas", fromlist=["Verdict"]
        ).Verdict(
            package="requests", ecosystem="pypi", verdict="safe",
            confidence=0.9, reasoning="No evidence", contributing_agents=["Resolver"],
        )
        result = run("requests", "pypi", "2.32.5")

    assert result.verdict == "safe"
    assert aggregate.called
