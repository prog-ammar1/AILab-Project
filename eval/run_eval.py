import json
from pathlib import Path

from agents.triage_agent import rule_based_triage
from decision.escalation_rules import escalation_action


def run_evaluation() -> dict:
    scenarios_path = Path(__file__).parent / "scenarios" / "scenarios.json"
    scenarios = json.loads(scenarios_path.read_text(encoding="utf-8"))
    outcomes = []
    for scenario in scenarios:
        context = {
            key: scenario[key]
            for key in ("sensitivity_tier", "destination_tier", "baseline_deviation")
        }
        context["content_match"] = scenario.get("content_match", False)
        context["file_actions"] = ["moved"]
        triage = rule_based_triage(context)
        action = escalation_action(
            triage.risk_tier,
            scenario["destination_tier"],
            scenario["sensitivity_tier"],
            content_match=context["content_match"],
        )
        outcomes.append(
            {
                "name": scenario["name"],
                "label": scenario["label"],
                "predicted_alert": action != "log_only",
                "expected_action": scenario["expected_action"],
                "actual_action": action,
            }
        )

    tp = sum(item["label"] == "malicious" and item["predicted_alert"] for item in outcomes)
    fp = sum(item["label"] == "benign" and item["predicted_alert"] for item in outcomes)
    fn = sum(item["label"] == "malicious" and not item["predicted_alert"] for item in outcomes)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    benign_count = sum(item["label"] == "benign" for item in outcomes)
    false_positive_rate = fp / benign_count if benign_count else 0.0
    return {
        "precision": precision,
        "recall": recall,
        "false_positive_rate": false_positive_rate,
        "action_matches": sum(
            item["actual_action"] == item["expected_action"] for item in outcomes
        ),
        "scenario_count": len(outcomes),
        "scenarios": outcomes,
    }


if __name__ == "__main__":
    print(json.dumps(run_evaluation(), indent=2))
