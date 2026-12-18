"""Load the policy file (YAML, or JSON) and build the agents."""
from __future__ import annotations

import json
from pathlib import Path

from .agents import DDSConfigAgent, GraphAgent, PolicyAgent, RateAgent, ValueAgent


def load_policy(path: str | None) -> dict:
    if not path:
        return {}
    text = Path(path).read_text(encoding="utf-8")
    if path.endswith(".json"):
        return json.loads(text)
    try:
        import yaml
    except ImportError as exc:
        raise RuntimeError("PyYAML is needed for .yaml policies (pip install pyyaml) - or use a .json policy") from exc
    return yaml.safe_load(text) or {}


def build_agents(policy: dict, env: dict | None = None, own_node: str = "/ros2_secmon") -> list:
    pol = dict(policy.get("policy", {}))
    pol["ignore_nodes"] = list(pol.get("ignore_nodes", [])) + [own_node]
    return [
        GraphAgent(),
        PolicyAgent(pol),
        RateAgent(policy.get("rate", {})),
        ValueAgent(policy.get("value", {})),
        DDSConfigAgent(policy.get("dds", {}), env=env),
    ]
