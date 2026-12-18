"""ValueAgent — ONE job: check that message VALUES are inside safe limits.

Rules (policy "values"):
  - {topic: /cmd_vel, field: linear.x, abs_max: 0.5}                     scalar field
  - {topic: /joint_command, joints: {gripper: [-0.2, 1.8]}}              JointState: per-joint position limits
Out of range -> high VALUE_OUT_OF_RANGE (at most once every cooldown_s per rule).
"""
from __future__ import annotations

import math

from .base import Agent


def get_field(data: dict, path: str):
    cur = data
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


class ValueAgent(Agent):
    name = "value"

    def __init__(self, config=None):
        super().__init__(config)
        self.rules = list(self.config.get("rules", []))
        self.cooldown = float(self.config.get("cooldown_s", 5.0))
        self.last_report: dict[tuple, float] = {}

    def monitored_topics(self):
        return {r["topic"] for r in self.rules}

    def _report(self, i, t: float) -> bool:
        if t - self.last_report.get(i, -1e9) < self.cooldown:
            return False
        self.last_report[i] = t
        return True

    def on_message(self, ev):
        out = []
        for i, r in enumerate(self.rules):
            if r["topic"] != ev.topic:
                continue
            sev = r.get("severity", "high")
            if "field" in r:
                v = get_field(ev.data, r["field"])
                if not isinstance(v, (int, float)):
                    continue
                bad = (not math.isfinite(v)) or ("abs_max" in r and abs(v) > r["abs_max"]) \
                    or ("min" in r and v < r["min"]) or ("max" in r and v > r["max"])
                if bad and self._report(i, ev.t):
                    out.append(self.finding(sev, "VALUE_OUT_OF_RANGE",
                                            f"{ev.topic}.{r['field']} = {v:.3g} outside the limit "
                                            f"({_limits(r)})", f"{ev.topic}.{r['field']}", ev.t, field=r["field"], value=v,
                                            publisher=ev.publisher))
            if "joints" in r:
                names, pos = ev.data.get("name", []), ev.data.get("position", [])
                for n, p in zip(names, pos):
                    lim = r["joints"].get(n)
                    if lim and (not math.isfinite(p) or p < lim[0] or p > lim[1]) and self._report((i, n), ev.t):
                        out.append(self.finding(sev, "VALUE_OUT_OF_RANGE",
                                                f"{ev.topic}: joint {n} = {p:.3f} outside [{lim[0]}, {lim[1]}]",
                                                f"{ev.topic}:{n}", ev.t, joint=n, value=p, publisher=ev.publisher))
        return out


def _limits(r: dict) -> str:
    return ", ".join(f"{k} {r[k]}" for k in ("abs_max", "min", "max") if k in r)
