import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml


RISK_TIERS = ("low", "medium", "high")


def _read_yaml(path: str | Path) -> dict:
    with Path(path).open("r", encoding="utf-8") as file:
        data = yaml.safe_load(file)
    if not isinstance(data, dict):
        raise ValueError(f"Expected a YAML mapping in {path}")
    return data


def domain_risk_lookup(host: str, config_path: str | Path) -> str:
    normalized_host = (urlsplit("//" + host).hostname or "").lower().rstrip(".")
    config = _read_yaml(config_path)
    for tier, domains in config.get("tiers", {}).items():
        for domain in domains:
            normalized_domain = str(domain).lower().rstrip(".")
            if normalized_host == normalized_domain or normalized_host.endswith(
                "." + normalized_domain
            ):
                return tier
    return "unknown"


def sensitivity_lookup(path: str | None, config_path: str | Path) -> str:
    if not path:
        return "low"
    config = _read_yaml(config_path)
    normalized_path = path.replace("/", "\\").lower()
    filename = Path(path).name
    matches: list[str] = []
    for tier, fragments in config.get("path_contains", {}).items():
        if any(str(fragment).replace("/", "\\").lower() in normalized_path for fragment in fragments):
            matches.append(tier)
    for tier, patterns in config.get("filename_regex", {}).items():
        if any(re.search(str(pattern), filename) for pattern in patterns):
            matches.append(tier)
    rank = {tier: index for index, tier in enumerate(RISK_TIERS)}
    valid_matches = [tier for tier in matches if tier in rank]
    if valid_matches:
        return max(valid_matches, key=rank.__getitem__)
    default_tier = str(config.get("default_tier", "low"))
    if default_tier not in rank:
        raise ValueError(f"Invalid default sensitivity tier: {default_tier}")
    return default_tier
