def escalation_action(
    risk_tier: str,
    destination_tier: str,
    sensitivity_tier: str,
) -> str:
    risky_destinations = {"personal_cloud", "ai_tools", "pastebins"}
    if risk_tier == "high" or (
        sensitivity_tier == "high" and destination_tier in risky_destinations
    ):
        return "flag_for_review"
    if risk_tier == "medium" or (
        sensitivity_tier in {"medium", "high"}
        and destination_tier in {"unknown", *risky_destinations}
    ):
        return "notify_analyst"
    return "log_only"
