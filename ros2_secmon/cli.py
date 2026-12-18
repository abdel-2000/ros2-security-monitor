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
        print(f"dashboard: http://127.0.0.1:{dash.port}")
    coord = Coordinator(build_agents(policy, env=env, own_node=own), sinks)
    print(f"ros2-secmon {__version__}: source={a.source}"
          + (f" scenario={a.scenario}" if a.source == "sim" else "")
          + f", policy={a.policy or '(none)'}, agents={', '.join(x.name for x in coord.agents)}\n")
    source.run(coord, duration=a.duration, realtime=a.realtime or a.source == "ros2")
    print(f"\nsummary: {alert.summary()}")
    if dash is not None:
        print("dashboard still open - Ctrl+C to quit")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
    worst = max((["info", "low", "medium", "high", "critical"].index(f.severity) for f in coord.findings), default=0)
    return 2 if worst >= 3 else 0                       # exit code 2 = high/critical findings (useful in CI)


if __name__ == "__main__":
    sys.exit(main())
