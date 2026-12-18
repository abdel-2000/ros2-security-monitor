"""The coordinator: passes events from a source to the agents, and findings to the sinks.

Detection agents (graph, policy, rate, value, dds) produce findings.
Sink agents (alert, dashboard) receive every finding through `on_finding`.
"""
from __future__ import annotations

from .model import Finding, GraphSnapshot, MessageEvent


class Coordinator:
    def __init__(self, agents: list, sinks: list):
        self.agents = agents
        self.sinks = sinks
        self.findings: list[Finding] = []

    def monitored_topics(self) -> set[str]:
        out: set[str] = set()
        for a in self.agents:
            out |= a.monitored_topics()
        return out

    def _emit(self, found: list[Finding]) -> None:
        queue = list(found)
        while queue:
            f = queue.pop(0)
            self.findings.append(f)
            for s in self.sinks:
                s.on_finding(f)
            for a in self.agents:                     # IPS: findings of one agent can trigger the gate
                if hasattr(a, "on_finding_from_others") and f.agent != a.name:
                    queue += a.on_finding_from_others(f)

    def command(self, name: str, t: float) -> None:
        """Operator commands (e.g. 'unlock' from the dashboard, the keyboard or /secmon/unlock)."""
        for a in self.agents:
            if hasattr(a, "command"):
                self._emit(a.command(name, t))

    def gate(self):
        return next((a for a in self.agents if a.name == "gate"), None)

    def start(self, t: float) -> None:
        for a in self.agents:
            self._emit(a.on_start(t))

    def snapshot(self, snap: GraphSnapshot) -> None:
        for a in self.agents:
            self._emit(a.on_snapshot(snap))

    def message(self, ev: MessageEvent) -> None:
        for a in self.agents:
            if ev.topic in a.monitored_topics():
                self._emit(a.on_message(ev))

    def tick(self, t: float) -> None:
        for a in self.agents:
            self._emit(a.on_tick(t))

    def stop(self) -> None:
        for s in self.sinks:
            if hasattr(s, "close"):
                s.close()
