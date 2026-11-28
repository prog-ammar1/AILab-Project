from src.llm import chat_json
from src.schemas import Verdict

SYSTEM = (
    "Merge package verification evidence into exactly one verdict. "
    "Return strict JSON only with keys package, ecosystem, verdict, confidence, "
    "reasoning, suggested_alternative, and contributing_agents. "
    "Verdict rules: nonexistent = blocked; credible compromise evidence or formal "
    "advisories = suspicious; deprecated or outdated = outdated; otherwise safe."
)


def aggregate_verdict(context: dict) -> Verdict:
    payload = chat_json(SYSTEM, f"EVIDENCE:\n{context}", retries=1)
    if payload is None:
        metadata = context.get("metadata") or {}
        freshness = context.get("freshness") or {}
        findings = context.get("formal_vulnerabilities") or []
        signal = context.get("informal_signals") or {}
        if not metadata.get("exists", True):
            verdict = "blocked"
            confidence = 0.99
        elif findings or signal.get("risk_detected"):
            verdict = "suspicious"
            confidence = 0.75
        elif freshness.get("is_deprecated") or not freshness.get("requested_is_latest", True):
            verdict = "outdated"
            confidence = 0.85
        else:
            verdict = "safe"
            confidence = 0.75
        return Verdict(
            package=context["name"],
            ecosystem=context["ecosystem"],
            verdict=verdict,
            confidence=confidence,
            reasoning="LLM aggregation unavailable; verdict is a conservative metadata fallback.",
            suggested_alternative=freshness.get("alternative"),
            contributing_agents=["Resolver", "Verdict Aggregator"],
        )
    try:
        payload["package"] = context["name"]
        payload["ecosystem"] = context["ecosystem"]
        return Verdict.model_validate(payload)
    except (ValueError, TypeError):
        return Verdict(
            package=context["name"],
            ecosystem=context["ecosystem"],
            verdict="blocked" if not (context.get("metadata") or {}).get("exists", True) else "suspicious",
            confidence=0.5,
            reasoning="LLM verdict JSON failed validation; conservative fallback applied.",
            suggested_alternative=None,
            contributing_agents=["Verdict Aggregator"],
        )
