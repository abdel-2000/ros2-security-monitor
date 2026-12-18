"""Load the policy file (YAML, or JSON) and build the agents."""
from __future__ import annotations

import json
from pathlib import Path

from .agents import DDSConfigAgent, GateAgent, GraphAgent, PolicyAgent, RateAgent, ValueAgent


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


def build_agents(policy: dict, env: dict | None = None, own_node: str = "/ros2_secmon", gate: bool = True) -> list:
    """gate=False: IDS only (detect and report). gate=True and a 'gate' section in the policy: IDS + IPS."""
    pol = dict(policy.get("policy", {}))
    pol["ignore_nodes"] = list(pol.get("ignore_nodes", [])) + [own_node]
    extra = []
    if gate and policy.get("gate", {}).get("routes"):
        gcfg = dict(policy["gate"])
        gcfg["_allowed"] = dict(pol.get("protected_topics", {}))        # the gate locks on the same allow-list
        extra.append(GateAgent(gcfg, own_node=own_node))
    return extra + [
        GraphAgent(),
        PolicyAgent(pol),
        RateAgent(policy.get("rate", {})),
        ValueAgent(policy.get("value", {})),
        DDSConfigAgent(policy.get("dds", {}), env=env),
    ]
