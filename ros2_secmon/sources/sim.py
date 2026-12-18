"""Simulated ROS 2 graph: runs a scenario (robot + attacks) without ROS 2 installed.

A scenario is a dict:
  nodes:      initial nodes
  publishers: {topic: [node, ...]}     subscribers: {topic: [node, ...]}
  types:      {topic: "pkg/msg/Type"}
  streams:    [{topic, publisher, rate_hz, start, stop, value: fn(t) -> dict}]
  events:     [(t, "add_node"|"remove_node"|"add_pub"|"remove_pub", ...)]
  env:        environment seen by the DDS agent (instead of os.environ)
Time is virtual: a 60 s scenario runs in a fraction of a second (or in real time with realtime=True).
"""
from __future__ import annotations

import copy
import time

from ..model import Endpoint, GraphSnapshot, MessageEvent


class SimSource:
    def __init__(self, scenario: dict, tick_s: float = 0.25, snapshot_s: float = 1.0):
        self.sc = copy.deepcopy(scenario)
        self.tick_s, self.snapshot_s = tick_s, snapshot_s
        self.nodes = set(self.sc.get("nodes", []))
        self.pubs = {k: list(v) for k, v in self.sc.get("publishers", {}).items()}
        self.subs = {k: list(v) for k, v in self.sc.get("subscribers", {}).items()}
        self.types = dict(self.sc.get("types", {}))
        self.delivered: dict[str, list] = {}           # what the ROBOT receives, per topic: [(t, data)]
        self.own = "/ros2_secmon"

    def publish(self, topic: str, data: dict, t: float, raw=None, typ: str = "") -> None:
        """Called by the gate: the message goes to the robot (recorded, to measure what the robot received)."""
        self.delivered.setdefault(topic, []).append((t, data))

    @property
    def env(self) -> dict:
        return dict(self.sc.get("env", {}))

    def _apply(self, ev: tuple) -> None:
        kind = ev[1]
        if kind == "add_node":
            self.nodes.add(ev[2])
        elif kind == "remove_node":
            self.nodes.discard(ev[2])
            for d in (self.pubs, self.subs):
                for k in d:
                    d[k] = [n for n in d[k] if n != ev[2]]
        elif kind == "add_pub":
            _, _, topic, node, *typ = ev
            self.pubs.setdefault(topic, [])
            if node not in self.pubs[topic]:
                self.pubs[topic].append(node)
            if typ:
                self.types[topic] = typ[0]
        elif kind == "unlock":                       # an operator presses "unlock"
            pass
        elif kind == "remove_pub":
            self.pubs[ev[2]] = [n for n in self.pubs.get(ev[2], []) if n != ev[3]]
        else:
            raise ValueError(f"unknown scenario event {kind}")

    def snapshot(self, t: float) -> GraphSnapshot:
        topics = set(self.pubs) | set(self.subs)
        return GraphSnapshot(
            t=t, nodes=set(self.nodes),
            topics={k: [self.types.get(k, "unknown")] for k in topics if self.pubs.get(k) or self.subs.get(k)},
            publishers={k: [Endpoint(n, "reliable") for n in v] for k, v in self.pubs.items() if v},
            subscribers={k: [Endpoint(n, "reliable") for n in v] for k, v in self.subs.items() if v},
        )

    def _wire_gate(self, coord) -> None:
        g = coord.gate()
        if g is None:
            return
        g.publish = self.publish
        self.nodes.add(self.own)
        for out, typ in g.output_types().items():
            self.pubs.setdefault(out, [])
            if self.own not in self.pubs[out]:
                self.pubs[out].append(self.own)
            self.types.setdefault(out, typ)
        # the robot driver listens to the SAFE topics instead of the raw ones
        for r in g.routes:
            for k in list(self.subs.get(r.input, [])):
                if k in self.sc.get("drivers", []):
                    self.subs[r.input].remove(k)
                    self.subs.setdefault(r.output, []).append(k)

    def received_by_robot(self, coord) -> dict:
        """Messages the robot driver received on each topic it listens to."""
        g = coord.gate()
        drivers = set(self.sc.get("drivers", []))
        if g is None:                               # IDS only: the driver reads the raw topics directly
            topics = [t for t, subs in self.subs.items() if drivers & set(subs)]
            return {t: self.raw.get(t, []) for t in topics}
        return {r.output: self.delivered.get(r.output, []) for r in g.routes}

    def run(self, coord, duration: float | None = None, realtime: bool = False) -> None:
        duration = duration if duration is not None else float(self.sc.get("duration", 30.0))
        self._wire_gate(coord)
        self.raw: dict[str, list] = {}
        events = sorted(self.sc.get("events", []), key=lambda e: e[0])
        streams = self.sc.get("streams", [])
        acc = {id(s): 0.0 for s in streams}
        t, next_snap, k = 0.0, 0.0, 0
        coord.start(0.0)
        wall0 = time.time()
        while t <= duration + 1e-9:
            while k < len(events) and events[k][0] <= t + 1e-9:
                self._apply(events[k])
                if events[k][1] == "unlock":
                    coord.command("unlock", t)
                k += 1
            if t >= next_snap - 1e-9:
                coord.snapshot(self.snapshot(t))
                next_snap += self.snapshot_s
            for s in streams:                                   # messages in (t - tick, t]
                if not (s.get("start", 0.0) <= t < s.get("stop", 1e9)):
                    continue
                if s["publisher"] not in self.nodes:
                    continue
                acc[id(s)] += s["rate_hz"] * self.tick_s
                n = int(acc[id(s)])
                acc[id(s)] -= n
                for j in range(n):
                    tm = t - self.tick_s + (j + 1) * self.tick_s / max(n, 1)
                    data = s["value"](tm)
                    self.raw.setdefault(s["topic"], []).append((tm, data))
                    coord.message(MessageEvent(tm, s["topic"], data, s["publisher"]))
            coord.tick(t)
            t = round(t + self.tick_s, 6)
            if realtime:
                time.sleep(max(0.0, wall0 + t - time.time()))
        coord.stop()
