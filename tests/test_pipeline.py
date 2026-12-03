from unittest.mock import patch

from src.pipeline import run
from src.schemas import PackageMetadata, VulnFinding, SignalResult
from src.agents.verdict_agent import aggregate_verdict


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


def test_suspicious_fallback_names_advisory_reason():
    context = {
        "name": "demo",
        "ecosystem": "pypi",
        "metadata": {"exists": True},
        "freshness": {"requested_is_latest": True, "is_deprecated": False},
        "formal_vulnerabilities": [{
            "source": "osv",
            "id": "OSV-DEMO",
            "severity": "HIGH",
            "summary": "Remote code execution",
        }],
        "informal_signals": {"risk_detected": False, "summary": ""},
    }

    with patch("src.agents.verdict_agent.chat_json", return_value=None):
        result = aggregate_verdict(context)

    assert result.verdict == "suspicious"
    assert "OSV-DEMO" in result.reasoning
    assert "Remote code execution" in result.reasoning
    assert "Formal Vulnerability" in result.contributing_agents


def test_suspicious_llm_reason_is_enriched_with_informal_source():
    context = {
        "name": "demo",
        "ecosystem": "npm",
        "metadata": {"exists": True},
        "freshness": {"requested_is_latest": True, "is_deprecated": False},
        "formal_vulnerabilities": [],
        "informal_signals": {
            "risk_detected": True,
            "confidence": 0.9,
            "summary": "Package was reported as compromised",
            "source_urls": ["https://example.com/report"],
        },
    }
    llm_payload = {
        "verdict": "suspicious",
        "confidence": 0.9,
        "reasoning": "Risk evidence was identified.",
        "suggested_alternative": None,
        "contributing_agents": [],
    }

    with patch("src.agents.verdict_agent.chat_json", return_value=llm_payload):
        result = aggregate_verdict(context)

    assert "Package was reported as compromised" in result.reasoning
    assert "https://example.com/report" in result.reasoning
    assert "Informal Signal" in result.contributing_agents
