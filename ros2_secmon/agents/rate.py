"""RateAgent — ONE job: watch how often messages arrive.

- more than max_hz (sliding window)          -> high   FLOOD    (possible denial of service / runaway node)
- nothing for timeout_s                      -> medium SILENCE  (crashed driver, lost heartbeat, jamming)
When the rate is normal again an info "..._RECOVERED" is reported.
"""
from __future__ import annotations

from collections import deque

from .base import Agent


class RateAgent(Agent):
    name = "rate"

    def __init__(self, config=None):
        super().__init__(config)
        self.rules = dict(self.config.get("topics", {}))          # topic -> {max_hz, timeout_s, severity_silence}
        self.window = float(self.config.get("window_s", 2.0))
        self.times = {t: deque() for t in self.rules}
        self.last = {}
        self.start_t = None
        self.flooding, self.silent = set(), set()
        self.short = min(0.5, self.window)                         # flood: reacts within half a second
        self.peak: dict[str, float] = {}

    def monitored_topics(self):
        return set(self.rules)

    def on_start(self, t):
        self.start_t = t
        return []

    def on_message(self, ev):
        q = self.times[ev.topic]
        q.append(ev.t)
        self.last[ev.topic] = ev.t
        return []

    def rate(self, topic: str, now: float, span: float | None = None) -> float:
        """Messages per second over the last `span` seconds (default: window_s)."""
        q = self.times[topic]
        while q and q[0] < now - self.window:
            q.popleft()
        span = span or self.window
        return sum(1 for x in q if x > now - span) / span

    def on_tick(self, now):
        out = []
        for topic, r in self.rules.items():
            hz = self.rate(topic, now, self.short)
            mx = r.get("max_hz")
            if mx is not None:
                if topic in self.flooding:
                    self.peak[topic] = max(self.peak.get(topic, 0.0), hz)
                if hz > mx and topic not in self.flooding:
                    self.flooding.add(topic)
                    self.peak[topic] = hz
                    out.append(self.finding(r.get("severity_flood", "high"), "FLOOD",
                                            f"{topic}: {hz:.0f} msg/s (max {mx})", topic, now, rate_hz=round(hz, 1)))
                elif self.rate(topic, now) <= mx and topic in self.flooding:
                    self.flooding.discard(topic)
                    out.append(self.finding("info", "FLOOD_RECOVERED",
                                            f"{topic}: back to {self.rate(topic, now):.0f} msg/s "
                                            f"(peak {self.peak.pop(topic, hz):.0f} msg/s)", topic, now))
            to = r.get("timeout_s")
            if to is not None:
                ref = self.last.get(topic, self.start_t if self.start_t is not None else now)
                if now - ref > to and topic not in self.silent:
                    self.silent.add(topic)
                    out.append(self.finding(r.get("severity_silence", "medium"), "SILENCE",
                                            f"{topic}: no message for {now - ref:.1f} s (timeout {to} s)", topic, now))
                elif now - ref <= to and topic in self.silent:
                    self.silent.discard(topic)
                    out.append(self.finding("info", "SILENCE_RECOVERED", f"{topic}: messages again", topic, now))
        return out
