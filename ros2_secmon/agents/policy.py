"""PolicyAgent — ONE job: compare the graph with the allow-list (policy).

- unknown node                          -> medium  UNKNOWN_NODE
- publisher not allowed on a protected  -> critical UNAUTHORIZED_PUBLISHER   (e.g. someone driving /cmd_vel)
  topic
- topic not in the list of expected     -> low     UNEXPECTED_TOPIC
  topics
Each problem is reported once while it lasts; when it disappears an info "..._GONE" is reported.
Names support shell-style wildcards: "/carebot/*".
"""
from __future__ import annotations

from fnmatch import fnmatch

from .base import Agent
from ..model import node_label

DEFAULT_IGNORE = ["/ros2_secmon", "/_ros2cli_*", "/launch_ros_*", "/rviz*", "/transform_listener_impl_*"]
SYSTEM_TOPICS = ["/rosout", "/parameter_events", "/secmon/*", "*/_action/*", "/clock"]


def _any(name: str, patterns) -> bool:
    return any(fnmatch(name, p) for p in patterns)


class PolicyAgent(Agent):
    name = "policy"

    def __init__(self, config=None):
        super().__init__(config)
        c = self.config
        self.allowed_nodes = list(c.get("allowed_nodes", [])) + DEFAULT_IGNORE + list(c.get("ignore_nodes", []))
        self.protected = dict(c.get("protected_topics", {}))          # topic -> allowed publisher patterns
        self.allowed_topics = c.get("allowed_topics")                 # None = do not check topics
        self.active: dict[tuple, bool] = {}

    def _diff(self, current: dict[tuple, tuple], t: float):
        out = []
        for key, (sev, code, msg, det) in current.items():
            if key not in self.active:
                out.append(self.finding(sev, code, msg, key[1], t, **det))
        for key in list(self.active):
            if key not in current:
                out.append(self.finding("info", key[0] + "_GONE", f"resolved: {key[0].lower()} {key[1]}", key[1], t))
        self.active = {k: True for k in current}
        return out

    def on_snapshot(self, snap):
        cur: dict[tuple, tuple] = {}
        for n in sorted(snap.nodes):
            if self.allowed_nodes and not _any(n, self.allowed_nodes):
                cur[("UNKNOWN_NODE", n)] = ("medium", "UNKNOWN_NODE", f"unknown node {n} is in the graph", {})
        for topic, allowed in self.protected.items():
            for ep in snap.publishers.get(topic, []):
                if not _any(ep.node, allowed):
                    k = f"{topic} <- {node_label(ep.node)}"
                    cur[("UNAUTHORIZED_PUBLISHER", k)] = (
                        "critical", "UNAUTHORIZED_PUBLISHER",
                        f"{node_label(ep.node)} publishes on protected topic {topic} (allowed: {', '.join(allowed)})",
                        {"topic": topic, "node": ep.node})
        if self.allowed_topics is not None:
            for topic in sorted(snap.topics):
                if not _any(topic, list(self.allowed_topics) + SYSTEM_TOPICS):
                    pubs = [e.node for e in snap.publishers.get(topic, [])]
                    cur[("UNEXPECTED_TOPIC", topic)] = ("low", "UNEXPECTED_TOPIC",
                                                        f"unexpected topic {topic} (publishers: {', '.join(pubs) or '-'})",
                                                        {"publishers": pubs})
        return self._diff(cur, snap.t)
