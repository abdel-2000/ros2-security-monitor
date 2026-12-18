"""AlertAgent — ONE job: report findings (terminal + JSON Lines file), without repeating itself."""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

from ..model import sev_rank

COLORS = {"info": "\033[37m", "low": "\033[36m", "medium": "\033[33m", "high": "\033[31m", "critical": "\033[1;41;97m"}
RESET = "\033[0m"


class AlertAgent:
    name = "alert"

    def __init__(self, min_severity: str = "low", log_path: str | None = None, cooldown_s: float = 10.0,
                 stream=None, color: bool | None = None):
        self.min_rank = sev_rank(min_severity)
        self.cooldown = cooldown_s
        self.stream = stream or sys.stdout
        self.color = self.stream.isatty() if color is None and hasattr(self.stream, "isatty") else bool(color)
        self.log = open(log_path, "a", encoding="utf-8") if log_path else None
        if log_path:
            Path(log_path).parent.mkdir(parents=True, exist_ok=True)
        self.last: dict[tuple, float] = {}
        self.counts: Counter = Counter()
        self.shown: list = []
        self.forward: list = []            # other sinks (e.g. the dashboard) get ONLY the de-duplicated findings

    def on_finding(self, f) -> None:
        k = (f.code, f.key)
        if f.t - self.last.get(k, -1e18) < self.cooldown:       # same problem, too soon: not repeated
            return
        self.last[k] = f.t
        self.counts[f.severity] += 1
        for s in self.forward:
            s.on_finding(f)
        if self.log:
            self.log.write(json.dumps(f.to_dict(), default=str) + "\n")
            self.log.flush()
        if sev_rank(f.severity) >= self.min_rank:
            self.shown.append(f)
            c, r = (COLORS.get(f.severity, ""), RESET) if self.color else ("", "")
            self.stream.write(f"{c}[{f.severity.upper():8}]{r} {f.agent:7} {f.code:24} {f.message}\n")
            self.stream.flush()

    def summary(self) -> str:
        order = ["critical", "high", "medium", "low", "info"]
        return "  ".join(f"{s}: {self.counts.get(s, 0)}" for s in order)

    def close(self) -> None:
        if self.log:
            self.log.close()
            self.log = None
