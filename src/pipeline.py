from src.agents.freshness_agent import freshness_tool
from src.agents.informal_signal_agent import interpret_signals
from src.agents.resolver_agent import resolver_tool
from src.agents.verdict_agent import aggregate_verdict
from src.agents.vulnerability_agent import vulnerability_tool
from src.data_sources.web_signals import search_web
from src.schemas import Verdict


def run(name: str, ecosystem: str, version: str | None = None) -> Verdict:
    ecosystem = ecosystem.lower()
    if ecosystem not in {"pypi", "npm", "go", "crates.io"}:
        raise ValueError("ecosystem must be 'pypi', 'npm', 'go', or 'crates.io'")

    metadata = resolver_tool(name, ecosystem, version)
    if not metadata.exists:
        return Verdict(
            package=name,
            ecosystem=ecosystem,
            verdict="blocked",
            confidence=0.99,
            reasoning="The package was not found in the requested package registry, indicating likely hallucination.",
            suggested_alternative=None,
            contributing_agents=["Resolver"],
        )

    freshness = freshness_tool(metadata)
    findings = vulnerability_tool(name, ecosystem, version)
    snippets = search_web(name, ecosystem)
    signal = interpret_signals(name, ecosystem, snippets)

    context = {
        "name": name,
        "ecosystem": ecosystem,
        "metadata": metadata.model_dump(mode="json"),
        "freshness": freshness,
        "formal_vulnerabilities": [finding.model_dump(mode="json") for finding in findings],
        "informal_signals": signal.model_dump(mode="json"),
    }
    return aggregate_verdict(context)
