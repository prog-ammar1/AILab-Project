from datetime import datetime
from typing import Any

from src.llm import chat_json
from src.schemas import SignalResult

SYSTEM = (
    "You analyze only supplied web-search snippets for supply-chain risk. "
    "Do not claim information that is not in the snippets. "
    "Return strict JSON with keys risk_detected, confidence, earliest_mention_date, "
    "summary, and source_urls."
)


def interpret_signals(name: str, ecosystem: str,
                      snippets: list[dict[str, Any]]) -> SignalResult:
    if not snippets:
        return SignalResult(summary="No informal web-search signals were available.")

    prompt = (
        f"Package: {name}\nEcosystem: {ecosystem}\n"
        f"Search results:\n{snippets}\n\n"
        "Classify whether the snippets contain credible evidence of malicious, "
        "compromised, backdoored, or supply-chain risk. Use earliest_mention_date "
        "as an ISO-8601 datetime or null if no date is established."
    )
    payload = chat_json(SYSTEM, prompt)
    if payload is None:
        return SignalResult(summary="Informal signal interpretation unavailable.")
    try:
        date = payload.get("earliest_mention_date")
        if date:
            date = datetime.fromisoformat(str(date).replace("Z", "+00:00"))
        payload["earliest_mention_date"] = date
        return SignalResult.model_validate(payload)
    except (ValueError, TypeError):
        return SignalResult(summary="Informal signal output could not be validated.")
