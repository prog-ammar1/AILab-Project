from src.llm import chat_json
from src.schemas import Verdict

SYSTEM = (
    "Merge package verification evidence into exactly one verdict. "
    "Return strict JSON only with keys package, ecosystem, verdict, confidence, "
    "reasoning, suggested_alternative, and contributing_agents. "
    "Verdict rules: nonexistent = blocked; credible compromise evidence or formal "
    "advisories = suspicious; deprecated or outdated = outdated; otherwise safe. "
    "For suspicious verdicts, reasoning must explicitly name the formal advisory IDs "
    "and summaries or the informal signal summary and source URLs that drove the verdict."
)


def _suspicious_reason(context: dict) -> str | None:
    findings = context.get("formal_vulnerabilities") or []
    signal = context.get("informal_signals") or {}
    evidence = []

    if findings:
        advisory_details = []
        for finding in findings:
            finding_id = finding.get("id", "unknown")
            source = finding.get("source", "formal advisory")
            severity = finding.get("severity")
            summary = finding.get("summary") or "No summary provided"
            severity_text = f", severity {severity}" if severity else ""
            advisory_details.append(
                f"{source.upper()} {finding_id}{severity_text}: {summary}"
            )
        evidence.append("Formal advisory evidence: " + "; ".join(advisory_details))

    if signal.get("risk_detected"):
        summary = signal.get("summary") or "A credible compromise risk was detected"
        urls = [url for url in signal.get("source_urls") or [] if url]
        url_text = f" Sources: {', '.join(urls)}." if urls else ""
        evidence.append(f"Informal risk signal: {summary}.{url_text}")

    if evidence:
        return " ".join(evidence)
    return None


def _suspicious_agents(context: dict) -> list[str]:
    findings = context.get("formal_vulnerabilities") or []
    signal = context.get("informal_signals") or {}
    agents = []
    if findings:
        agents.append("Formal Vulnerability")
    if signal.get("risk_detected"):
        agents.append("Informal Signal")
    agents.append("Verdict Aggregator")
    return agents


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
        suspicious_reason = _suspicious_reason(context) if verdict == "suspicious" else None
        return Verdict(
            package=context["name"],
            ecosystem=context["ecosystem"],
            verdict=verdict,
            confidence=confidence,
            reasoning=(
                suspicious_reason
                if suspicious_reason
                else "LLM aggregation unavailable; verdict is a conservative metadata fallback."
            ),
            suggested_alternative=freshness.get("alternative"),
            contributing_agents=(
                _suspicious_agents(context)
                if verdict == "suspicious"
                else ["Resolver", "Freshness", "Verdict Aggregator"]
            ),
        )
    try:
        payload["package"] = context["name"]
        payload["ecosystem"] = context["ecosystem"]
        if payload.get("verdict") == "suspicious":
            evidence_reason = _suspicious_reason(context)
            if evidence_reason:
                llm_reason = str(payload.get("reasoning") or "").strip()
                payload["reasoning"] = (
                    f"{llm_reason} Evidence: {evidence_reason}"
                    if llm_reason
                    else evidence_reason
                )
                payload["contributing_agents"] = _suspicious_agents(context)
        return Verdict.model_validate(payload)
    except (ValueError, TypeError):
        metadata = context.get("metadata") or {}
        verdict = "blocked" if not metadata.get("exists", True) else "suspicious"
        return Verdict(
            package=context["name"],
            ecosystem=context["ecosystem"],
            verdict=verdict,
            confidence=0.5,
            reasoning=(
                _suspicious_reason(context)
                if verdict == "suspicious" and _suspicious_reason(context)
                else "LLM verdict JSON failed validation; conservative fallback applied."
            ),
            suggested_alternative=None,
            contributing_agents=(
                _suspicious_agents(context)
                if verdict == "suspicious"
                else ["Resolver", "Verdict Aggregator"]
            ),
        )
