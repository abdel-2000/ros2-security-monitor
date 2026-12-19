"""Command line:  ros2-secmon --source sim --scenario attack_demo --policy examples/carebot_policy.yaml --dashboard"""
from __future__ import annotations

import argparse
import sys
import time

from . import __version__
from .agents import AlertAgent, DashboardAgent
from .config import build_agents, load_policy
from .coordinator import Coordinator


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ros2-secmon", description="Multi-agent security monitor for ROS 2")
    ap.add_argument("--source", choices=["sim", "ros2"], default="sim",
                    help="sim = simulated graph (no ROS 2 needed); ros2 = live graph via rclpy")
    ap.add_argument("--scenario", default="attack_demo", help="sim scenario: normal | attack_demo")
    ap.add_argument("--policy", default=None, help="policy file (.yaml or .json)")
    ap.add_argument("--duration", type=float, default=None, help="seconds to run (default: scenario length / forever)")
    ap.add_argument("--realtime", action="store_true", help="sim: run at real speed (good with --dashboard)")
    ap.add_argument("--min-severity", default="low", choices=["info", "low", "medium", "high", "critical"])
    ap.add_argument("--log", default=None, help="write all findings to this JSON Lines file")
    ap.add_argument("--dashboard", nargs="?", const=8088, type=int, default=None, metavar="PORT",
                    help="live web dashboard on http://127.0.0.1:PORT (default 8088)")
    ap.add_argument("--publish-alerts", action="store_true", help="ros2: also publish findings on /secmon/alerts")
    ap.add_argument("--no-gate", action="store_true",
                    help="IDS only: detect and report, do not block (the 'gate' section of the policy is ignored)")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    a = ap.parse_args(argv)

    policy = load_policy(a.policy)
    if a.source == "sim":
        from .sources.scenarios import SCENARIOS
        from .sources.sim import SimSource
        if a.scenario not in SCENARIOS:
            ap.error(f"unknown scenario {a.scenario}: choose from {', '.join(SCENARIOS)}")
        source = SimSource(SCENARIOS[a.scenario]())
        env, own = source.env, "/ros2_secmon"
    else:
        from .sources.ros2 import RosSource
        source = RosSource(publish_alerts=a.publish_alerts)
        env, own = None, source.own_name

    alert = AlertAgent(a.min_severity, a.log, color=False if a.no_color else None)
    sinks = [alert]
    dash = None
    if a.dashboard is not None:
        dash = DashboardAgent(a.dashboard).start()
        alert.forward.append(dash)                       # same (de-duplicated) findings as the terminal
        if getattr(dash, "moved_from", None):
            print(f"dashboard: port {dash.moved_from} busy (another run still open?), using {dash.port}")
        print(f"dashboard: http://127.0.0.1:{dash.port}")
    coord = Coordinator(build_agents(policy, env=env, own_node=own, gate=not a.no_gate), sinks)
    if dash is not None:
        dash.coord = coord                                 # gate status + "unlock" button
    print(f"ros2-secmon {__version__}: source={a.source}"
          + (f" scenario={a.scenario}" if a.source == "sim" else "")
          + f", policy={a.policy or '(none)'}, agents={', '.join(x.name for x in coord.agents)}\n")
    source.run(coord, duration=a.duration, realtime=a.realtime or a.source == "ros2")
    print(f"\nsummary: {alert.summary()}")
    g = coord.gate()
    if g is not None:
        print("\nGATE (IPS):")
        for r in g.routes:
            print(f"  {r.input} -> {r.output}: " + ", ".join(f"{k} {v}" for k, v in r.stats.items())
                  + (f"   [LOCKED: {r.locked_by}]" if r.locked_by else ""))
    if a.source == "sim":
        print("\nWHAT THE ROBOT RECEIVED (" + ("IDS only, no gate" if g is None else "IDS + IPS gate") + "):")
        for line in robot_report(source.received_by_robot(coord)):
            print("  " + line)
    if dash is not None:
        print("dashboard still open - Ctrl+C to quit")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
    worst = max((["info", "low", "medium", "high", "critical"].index(f.severity) for f in coord.findings), default=0)
    return 2 if worst >= 3 else 0                       # exit code 2 = high/critical findings (useful in CI)


def robot_report(received: dict) -> list[str]:
    """Simple numbers about what reached the robot (sim only): fastest command and busiest second."""
    out = []
    for topic, msgs in sorted(received.items()):
        if not msgs:
            out.append(f"{topic}: nothing")
            continue
        vx = [abs(d.get("linear", {}).get("x", 0.0)) for _, d in msgs if isinstance(d.get("linear"), dict)]
        grip = [d["position"][d["name"].index("gripper")] for _, d in msgs if "gripper" in d.get("name", [])]
        ts = sorted(t for t, _ in msgs)
        busiest, j = 0, 0
        for i in range(len(ts)):
            while ts[i] - ts[j] > 1.0:
                j += 1
            busiest = max(busiest, i - j + 1)
        line = f"{topic}: {len(msgs)} messages, busiest second {busiest} msg/s"
        if vx:
            line += f", max speed {max(vx):.2f} m/s"
        if grip:
            line += f", max gripper {max(grip):.2f} rad"
        out.append(line)
    return out


if __name__ == "__main__":
    sys.exit(main())
