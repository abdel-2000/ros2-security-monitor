"""GateAgent — ONE job: let through to the robot ONLY safe commands. This is the IPS part (prevention).

The robot driver no longer listens to the raw topic (e.g. /cmd_vel) but to a safe copy (/cmd_vel_safe)
that only this gate publishes. For every message on the raw topic the gate decides, in this order:

  1. LOCKED  -> the route is locked (unauthorized publisher on the topic, or somebody bypassing the gate):
               nothing passes; a STOP message (e.g. zero velocity) is sent instead.          action: BLOCK
  2. RATE    -> more than max_hz messages per second: the extra messages are dropped.        action: DROP_RATE
  3. INVALID -> NaN/inf, or a joint command outside its limits: the message is dropped.      action: DROP_INVALID
  4. CLAMP   -> a value above its limit (e.g. speed) is cut to the limit, then forwarded.    action: CLAMP
  5. PASS    -> forwarded unchanged.

Fail-safe rules (robot next to a person):
  - when in doubt the gate STOPS; it never invents a motion;
  - a lock is released only by a person ("manual", default) and only when the cause is gone;
  - if the monitor itself dies, nothing reaches the safe topic: the driver must stop on its own timeout.
"""
from __future__ import annotations

import copy
import math

from .base import Agent
from ..model import node_label

LOCK_CODES = {"UNAUTHORIZED_PUBLISHER", "GATE_BYPASS"}


def _get(d: dict, path: str):
    for p in path.split("."):
        if not isinstance(d, dict) or p not in d:
            return None
        d = d[p]
    return d


def _set(d: dict, path: str, v) -> None:
    parts = path.split(".")
    for p in parts[:-1]:
        d = d.setdefault(p, {})
    d[parts[-1]] = v


def _finite(x) -> bool:
    if isinstance(x, (int, float)):
        return math.isfinite(x)
    if isinstance(x, dict):
        return all(_finite(v) for v in x.values())
    if isinstance(x, (list, tuple)):
        return all(_finite(v) for v in x)
    return True


class Route:
    def __init__(self, r: dict):
        self.input, self.output = r["input"], r["output"]
        self.type = r.get("type", "")
        self.max_hz = r.get("max_hz")
        self.clamp = dict(r.get("clamp", {}))            # field -> absolute limit
        self.joints = dict(r.get("joints", {}))          # joint -> [min, max]  (out of range = dropped)
        self.stop = r.get("stop")                        # message sent while locked (None = send nothing)
        self.stop_hz = float(r.get("stop_hz", 10.0))
        self.burst = max(1.0, float(self.max_hz or 0) * 0.2)   # token bucket: at most max_hz/s, small bursts only
        self.bucket = self.burst
        self.bucket_t = None
        self.locked_by: str = ""
        self.last_stop_t = -1e9
        self.stats = {"received": 0, "forwarded": 0, "clamped": 0, "dropped_rate": 0, "dropped_invalid": 0,
                      "blocked": 0, "stop_sent": 0}


class GateAgent(Agent):
    name = "gate"

    def __init__(self, config=None, own_node: str = "/ros2_secmon"):
        super().__init__(config)
        self.routes = [Route(r) for r in self.config.get("routes", [])]
        self.unlock_mode = self.config.get("unlock", "manual")            # manual | auto
        self.auto_after = float(self.config.get("auto_unlock_after_s", 5.0))
        self.own = own_node
        self.publish = None                  # set by the source: publish(topic, data, t, raw=None, type="")
        self.cause_gone_t: dict[str, float] = {}
        self.cooldown = float(self.config.get("report_cooldown_s", 5.0))
        self.last_report: dict[tuple, float] = {}

    # ---------- wiring ----------
    def monitored_topics(self):
        return {r.input for r in self.routes}

    def output_types(self) -> dict:
        return {r.output: r.type for r in self.routes}

    def _report(self, key, t) -> bool:
        if t - self.last_report.get(key, -1e9) < self.cooldown:
            return False
        self.last_report[key] = t
        return True

    # ---------- lock / unlock ----------
    def _lock(self, r: Route, why: str, t: float) -> list:
        if r.locked_by:
            return []
        r.locked_by = why
        self.cause_gone_t.pop(r.input, None)
        out = [self.finding("high", "GATE_LOCKED", f"gate {r.input} -> {r.output} LOCKED: {why}. "
                            f"Nothing passes, STOP sent to the robot", r.input, t, reason=why)]
        out += self._send_stop(r, t, force=True)
        return out

    def _send_stop(self, r: Route, t: float, force: bool = False) -> list:
        if r.stop is None or self.publish is None:
            return []
        if force or t - r.last_stop_t >= 1.0 / r.stop_hz:
            self.publish(r.output, copy.deepcopy(r.stop), t, None, r.type)
            r.last_stop_t = t
            r.stats["stop_sent"] += 1
        return []

    def cause_present(self, r: Route, snap) -> str:
        """Unauthorized publisher on the raw topic, or anybody but the gate publishing on the safe topic."""
        allowed = self.config.get("_allowed", {}).get(r.input)
        if allowed is not None:
            from fnmatch import fnmatch
            for ep in snap.publishers.get(r.input, []):
                if not any(fnmatch(ep.node, p) for p in allowed):
                    return f"unauthorized publisher {node_label(ep.node)} on {r.input}"
        for ep in snap.publishers.get(r.output, []):
            if ep.node != self.own:
                return f"{node_label(ep.node)} publishes directly on the safe topic {r.output} (bypassing the gate)"
        return ""

    def on_snapshot(self, snap):
        out = []
        for r in self.routes:
            why = self.cause_present(r, snap)
            if why and "bypassing" in why:
                if self._report(("bypass", r.output), snap.t):
                    out.append(self.finding("critical", "GATE_BYPASS", why, r.output, snap.t, topic=r.output))
            if why:
                out += self._lock(r, why, snap.t)
                self.cause_gone_t.pop(r.input, None)
            elif r.locked_by:
                self.cause_gone_t.setdefault(r.input, snap.t)
                if self.unlock_mode == "auto" and snap.t - self.cause_gone_t[r.input] >= self.auto_after:
                    out += self._unlock(r, snap.t, "auto: cause gone for %.0f s" % self.auto_after)
        self._snap = snap
        return out

    def _unlock(self, r: Route, t: float, how: str) -> list:
        r.locked_by = ""
        r.bucket, r.bucket_t = r.burst, None
        self.cause_gone_t.pop(r.input, None)
        return [self.finding("info", "GATE_UNLOCKED", f"gate {r.input} -> {r.output} unlocked ({how})", r.input, t)]

    def command(self, name: str, t: float) -> list:
        """Operator commands. 'unlock' works only if the cause of every lock is gone."""
        if name != "unlock":
            return []
        out = []
        snap = getattr(self, "_snap", None)
        for r in self.routes:
            if not r.locked_by:
                continue
            why = self.cause_present(r, snap) if snap is not None else "no graph information yet"
            if why:
                out.append(self.finding("medium", "GATE_UNLOCK_REFUSED",
                                        f"unlock refused for {r.input}: {why}", r.input, t))
            else:
                out += self._unlock(r, t, "operator")
        return out

    def locked(self) -> dict:
        return {r.input: r.locked_by for r in self.routes if r.locked_by}

    # ---------- every message ----------
    def on_finding_from_others(self, f) -> list:
        """Findings of the other agents (policy) can lock a route too."""
        if f.code in LOCK_CODES:
            for r in self.routes:
                if f.details.get("topic") in (r.input, r.output):
                    return self._lock(r, f.message, f.t)
        return []

    def on_message(self, ev):
        out = []
        for r in self.routes:
            if r.input != ev.topic:
                continue
            r.stats["received"] += 1
            if r.locked_by:                                                     # 1. locked
                r.stats["blocked"] += 1
                self._send_stop(r, ev.t)
                continue
            if r.max_hz:                                                        # 2. rate limit (token bucket)
                if r.bucket_t is not None:
                    r.bucket = min(r.burst, r.bucket + (ev.t - r.bucket_t) * r.max_hz)
                r.bucket_t = ev.t
                if r.bucket < 1.0:
                    r.stats["dropped_rate"] += 1
                    if self._report(("rate", r.input), ev.t):
                        out.append(self.finding("medium", "GATE_RATE_LIMITED",
                                                f"{r.input}: messages above {r.max_hz}/s are dropped", r.input, ev.t))
                    continue
                r.bucket -= 1.0
            data = ev.data
            bad = not _finite(data)                                             # 3. invalid
            for n, p in zip(data.get("name", []) if r.joints else [], data.get("position", []) if r.joints else []):
                lim = r.joints.get(n)
                if lim and not (lim[0] <= p <= lim[1]):
                    bad = True
            if bad:
                r.stats["dropped_invalid"] += 1
                if self._report(("invalid", r.input), ev.t):
                    out.append(self.finding("high", "GATE_DROPPED", f"{r.input}: unsafe command dropped "
                                            f"(NaN or joint outside its limits)", r.input, ev.t))
                continue
            clamped = None                                                      # 4. clamp
            for field, lim in r.clamp.items():
                v = _get(data, field)
                if isinstance(v, (int, float)) and abs(v) > lim:
                    clamped = clamped or copy.deepcopy(data)
                    _set(clamped, field, math.copysign(lim, v))
            if clamped is not None:
                r.stats["clamped"] += 1
                if self._report(("clamp", r.input), ev.t):
                    out.append(self.finding("medium", "GATE_CLAMPED", f"{r.input}: values cut to the limits "
                                            f"({', '.join(f'{k} {v}' for k, v in r.clamp.items())})", r.input, ev.t))
            if self.publish is not None:                                        # 5. forward
                self.publish(r.output, clamped if clamped is not None else data, ev.t,
                             None if clamped is not None else ev.raw, r.type)
            r.stats["forwarded"] += 1
        return out

    def on_tick(self, t):
        for r in self.routes:                         # keep telling the robot to stop while locked
            if r.locked_by:
                self._send_stop(r, t)
        return []
