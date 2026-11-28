"""Optional AG2 tool registration for deterministic pipeline agents.

The pipeline invokes these functions directly so external APIs remain deterministic
and are never delegated to an LLM tool call.
"""


def register_deterministic_tools(agent) -> None:
    try:
        from src.agents.freshness_agent import freshness_tool
        from src.agents.resolver_agent import resolver_tool
        from src.agents.vulnerability_agent import vulnerability_tool
    except ImportError:
        return

    register = getattr(agent, "register_for_llm", None)
    if register is None:
        return
    register(name="resolve_package", description="Look up PyPI/npm package metadata")(resolver_tool)
    register(name="check_freshness", description="Compare package versions")(freshness_tool)
    register(name="query_vulnerabilities", description="Query formal vulnerability feeds")(vulnerability_tool)
