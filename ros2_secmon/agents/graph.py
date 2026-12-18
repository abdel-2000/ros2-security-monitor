"""GraphAgent — ONE job: notice what changes in the ROS 2 graph (nodes and topics that appear/disappear)."""
from __future__ import annotations

from .base import Agent


class GraphAgent(Agent):
    name = "graph"

    def __init__(self, config=None):
        super().__init__(config)
        self.nodes: set[str] | None = None
        self.topics: set[str] | None = None

    def on_snapshot(self, snap):
        out = []
        if self.nodes is not None:
            for n in sorted(snap.nodes - self.nodes):
                out.append(self.finding("info", "NODE_JOINED", f"node {n} joined the graph", n, snap.t))
            for n in sorted(self.nodes - snap.nodes):
                out.append(self.finding("info", "NODE_LEFT", f"node {n} left the graph", n, snap.t))
            for tp in sorted(set(snap.topics) - self.topics):
                out.append(self.finding("info", "TOPIC_NEW", f"new topic {tp} ({', '.join(snap.topics[tp])})", tp,
                                        snap.t, types=snap.topics[tp]))
        self.nodes, self.topics = set(snap.nodes), set(snap.topics)
        return out
