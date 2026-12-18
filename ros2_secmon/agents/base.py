"""Base class: every agent does ONE job and returns Findings."""
from __future__ import annotations

from ..model import Finding, GraphSnapshot, MessageEvent


class Agent:
    name = "agent"

    def __init__(self, config: dict | None = None):
        self.config = config or {}

    # Each hook returns a list of findings (possibly empty).
    def on_start(self, t: float) -> list[Finding]:
        return []

    def on_snapshot(self, snap: GraphSnapshot) -> list[Finding]:
        return []

    def on_message(self, ev: MessageEvent) -> list[Finding]:
        return []

    def on_tick(self, t: float) -> list[Finding]:
        return []

    def monitored_topics(self) -> set[str]:
        """Topics this agent needs to receive messages from."""
        return set()

    def finding(self, severity: str, code: str, message: str, key: str = "", t: float | None = None,
                **details) -> Finding:
        f = Finding(self.name, severity, code, message, key, details)
        if t is not None:
            f.t = t
        return f
