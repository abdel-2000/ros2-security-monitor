"""Data model shared by all agents."""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field

SEVERITIES = ("info", "low", "medium", "high", "critical")


def sev_rank(s: str) -> int:
    return SEVERITIES.index(s)


@dataclass
class Endpoint:
    """A publisher or subscriber of a topic."""
    node: str                      # fully qualified node name, e.g. "/teleop"
    qos_reliability: str = ""      # "reliable" / "best_effort" (if known)


@dataclass
class GraphSnapshot:
    """What the ROS 2 graph looks like at one moment."""
    t: float
    nodes: set[str] = field(default_factory=set)                       # "/ns/name"
    topics: dict[str, list[str]] = field(default_factory=dict)         # topic -> types
    publishers: dict[str, list[Endpoint]] = field(default_factory=dict)
    subscribers: dict[str, list[Endpoint]] = field(default_factory=dict)
    services: dict[str, list[str]] = field(default_factory=dict)


@dataclass
class MessageEvent:
    """One message seen on a monitored topic (already converted to a dict)."""
    t: float
    topic: str
    data: dict
    publisher: str = ""            # if known (not available from rclpy for normal subscriptions)
    raw: object = None             # the original ROS message (the gate forwards it unchanged when possible)


@dataclass
class Finding:
    """Something an agent wants to report."""
    agent: str
    severity: str                  # info / low / medium / high / critical
    code: str                      # stable id, e.g. "UNAUTHORIZED_PUBLISHER"
    message: str                   # human readable (English)
    key: str = ""                  # what it is about (topic, node, ...) - used for de-duplication
    details: dict = field(default_factory=dict)
    t: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return asdict(self)


UNKNOWN_NODE_NAME = "_NODE_NAMESPACE_UNKNOWN_/_NODE_NAME_UNKNOWN_"


def node_label(name: str) -> str:
    """DDS shows a placeholder name until discovery has resolved the node; make it readable."""
    if "_NODE_NAME_UNKNOWN_" in name:
        return "<unknown node: name not yet discovered>"
    return name
