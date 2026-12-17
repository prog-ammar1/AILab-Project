import json
from typing import Literal
from urllib.error import URLError
from urllib.request import Request, urlopen

from pydantic import BaseModel, ConfigDict, Field, ValidationError


class TriageResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    risk_tier: Literal["low", "medium", "high"]
    justification: str = Field(min_length=1, max_length=240)


class TriageAgent:
    def __init__(
        self,
        model: str = "qwen2.5:1.5b",
        endpoint: str = "http://127.0.0.1:11434/api/chat",
        timeout_seconds: float = 12,
    ):
        self.model = model
        self.endpoint = endpoint
        self.timeout_seconds = timeout_seconds

    def classify(self, context: dict) -> tuple[TriageResult | None, str | None, str | None]:
        safe_context = {
            "sensitivity_tier": context["sensitivity_tier"],
            "destination_tier": context["destination_tier"],
            "baseline_deviation": context["baseline_deviation"],
            "file_actions": context["file_actions"],
            "content_match": context.get("content_match", False),
            "exact_content_match": context.get("exact_content_match", False),
            "matched_file_count": context.get("matched_file_count", 0),
        }
        payload = {
            "model": self.model,
            "stream": False,
            "format": TriageResult.model_json_schema(),
            "options": {"temperature": 0, "num_predict": 128},
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Classify the supplied metadata only. It contains no file content. "
                        "Return a risk_tier and one short sentence under 35 words. "
                        "Explain only the supplied values. Do not claim a tier has "
                        "properties not stated here, infer file contents, or invent facts. "
                        "A temporal match is not proof of upload. A content_match means "
                        "either an exact SHA-256 match or a text fingerprint matched "
                        "locally; the request body was not stored."
                    ),
                },
                {
                    "role": "user",
                    "content": (
                        "Examples: a content match from a high-sensitivity file to an "
                        "AI-tools destination is high; "
                        "low sensitivity plus sanctioned SaaS and normal behavior is low; "
                        "medium sensitivity plus an unknown destination and an anomalous "
                        "time is medium. Context JSON: "
                        + json.dumps(safe_context, sort_keys=True)
                    ),
                },
            ],
        }
        request = Request(
            self.endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                raw_response = response.read().decode("utf-8")
            envelope = json.loads(raw_response)
            if not isinstance(envelope, dict):
                return None, None, "ValueError: Ollama response is not a JSON object"
            message = envelope.get("message")
            if not isinstance(message, dict) or not isinstance(message.get("content"), str):
                return None, None, "ValueError: Ollama response has no message content"
            raw_output = message["content"]
            result = TriageResult.model_validate_json(raw_output)
            return result, raw_output, None
        except (
            URLError,
            TimeoutError,
            OSError,
            UnicodeDecodeError,
            TypeError,
            json.JSONDecodeError,
            ValidationError,
        ) as error:
            return None, None, f"{type(error).__name__}: {error}"


def rule_based_triage(context: dict) -> TriageResult:
    sensitivity = context["sensitivity_tier"]
    destination = context["destination_tier"]
    deviation = context["baseline_deviation"]
    risky_destinations = {"personal_cloud", "ai_tools", "pastebins"}
    if context.get("content_match"):
        if sensitivity == "high" and destination in risky_destinations:
            return TriageResult(
                risk_tier="high",
                justification="A local content fingerprint matched a high-sensitivity file sent to a high-risk destination.",
            )
        return TriageResult(
            risk_tier="medium",
            justification="A local content fingerprint matched a monitored file in an outbound request.",
        )
    if sensitivity == "high" and destination in risky_destinations:
        tier = "high"
        reason = "High-sensitivity file activity correlated with a high-risk destination."
    elif (
        (sensitivity in {"medium", "high"} and destination in {"unknown", "personal_cloud", "ai_tools", "pastebins"})
        or (deviation is not None and deviation >= 0.7)
    ):
        tier = "medium"
        reason = "Sensitive or unusual activity warrants analyst review."
    else:
        tier = "low"
        reason = "Available metadata does not meet the deterministic elevated-risk criteria."
    return TriageResult(risk_tier=tier, justification=reason)
