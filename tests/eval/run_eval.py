import json
from datetime import datetime
from pathlib import Path

from src.pipeline import run


def load(name: str) -> list[dict]:
    base = Path(__file__).parent
    return json.loads((base / name).read_text(encoding="utf-8"))


def main() -> None:
    hallucinated = load("known_hallucinated.json")
    malicious = load("known_malicious.json")
    safe = load("known_safe.json")

    predicted_positive = 0
    true_positive = 0
    false_positive = 0
    lead_times = []

    for item in safe + malicious:
        result = run(item["name"], item["ecosystem"])
        is_malicious = item in malicious
        positive = result.verdict in {"suspicious", "blocked"}
        predicted_positive += positive
        if positive and is_malicious:
            true_positive += 1
        if positive and not is_malicious:
            false_positive += 1

    blocked_hallucinations = 0
    for item in hallucinated:
        result = run(item["name"], item["ecosystem"])
        if result.verdict == "blocked":
            blocked_hallucinations += 1
            true_positive += 1

    for item in malicious:
        advisory = datetime.fromisoformat(item["advisory_publish_date"].replace("Z", "+00:00"))
        informal = datetime.fromisoformat(item["informal_mention_date"].replace("Z", "+00:00"))
        lead_times.append((advisory - informal).total_seconds() / 86400)

    precision = true_positive / predicted_positive if predicted_positive else 0.0
    recall = true_positive / (len(malicious) + len(hallucinated)) if malicious or hallucinated else 0.0
    fpr = false_positive / len(safe) if safe else 0.0
    avg_lead = sum(lead_times) / len(lead_times) if lead_times else 0.0

    print(json.dumps({
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "false_positive_rate": round(fpr, 3),
        "average_informal_lead_time_days": round(avg_lead, 2),
        "blocked_hallucinations": blocked_hallucinations,
        "hallucination_count": len(hallucinated),
    }, indent=2))


if __name__ == "__main__":
    main()
