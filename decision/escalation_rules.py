def escalation_action(
    risk_tier: str,
    destination_tier: str,
    sensitivity_tier: str,
    *,
    content_match: bool = False,
) -> str:
    risky_destinations = {"personal_cloud", "ai_tools", "pastebins"}
    if content_match:
        if sensitivity_tier == "high" and destination_tier in risky_destinations:
            return "flag_for_review"
        return "notify_analyst"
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
