"""Tests of the IPS part: the gate (GateAgent) lets only safe commands reach the robot."""
import io
import math
import urllib.request
import json

from ros2_secmon.agents import AlertAgent, DashboardAgent, GateAgent
from ros2_secmon.cli import main, robot_report
from ros2_secmon.config import build_agents, load_policy
from ros2_secmon.coordinator import Coordinator
from ros2_secmon.model import Endpoint, GraphSnapshot, MessageEvent
from ros2_secmon.sources.scenarios import SCENARIOS, twist
from ros2_secmon.sources.sim import SimSource
from test_monitor import POLICY

STOP = {"linear": {"x": 0.0, "y": 0.0, "z": 0.0}, "angular": {"x": 0.0, "y": 0.0, "z": 0.0}}


def gate(**kw):
    cfg = {"routes": [{"input": "/cmd_vel", "output": "/cmd_vel_safe", "max_hz": 50,
                       "clamp": {"linear.x": 0.5, "angular.z": 1.0}, "stop": STOP, "stop_hz": 10},
                      {"input": "/jc", "output": "/jc_safe", "joints": {"gripper": [-0.17, 1.75]}}],
           "_allowed": {"/cmd_vel": ["/teleop"]}}
    cfg.update(kw)
    g = GateAgent(cfg)
    sent = []
    g.publish = lambda topic, data, t, raw=None, typ="": sent.append((topic, data, t))
    return g, sent


def snap(t, pubs):
    return GraphSnapshot(t, {n for v in pubs.values() for n in v}, {k: ["x"] for k in pubs},
                         {k: [Endpoint(n) for n in v] for k, v in pubs.items()}, {})


def run(name, gate_on=True):
    src = SimSource(SCENARIOS[name]())
    coord = Coordinator(build_agents(load_policy(POLICY), env=src.env, gate=gate_on),
                        [AlertAgent("info", stream=io.StringIO(), color=False)])
    src.run(coord)
    return src, coord


def speeds(msgs):
    return [abs(d["linear"]["x"]) for _, d in msgs]


# ---------------- the gate alone ----------------
def test_pass_clamp_and_nan():
    g, sent = gate()
    g.on_message(MessageEvent(0.0, "/cmd_vel", twist(0.2)))
    g.on_message(MessageEvent(0.1, "/cmd_vel", twist(-3.0, 2.0)))
    g.on_message(MessageEvent(0.2, "/cmd_vel", twist(float("nan"))))
    assert [d["linear"]["x"] for _, d, _ in sent] == [0.2, -0.5]          # clamped with its sign, NaN dropped
    assert sent[1][1]["angular"]["z"] == 1.0
    assert g.routes[0].stats["dropped_invalid"] == 1


def test_rate_limit_keeps_max_hz():
    g, sent = gate()
    for i in range(1000):                                               # 1000 msg in 1 s
        g.on_message(MessageEvent(i / 1000, "/cmd_vel", twist(0.1)))
    assert 50 <= len(sent) <= 61                                        # ~max_hz plus a small burst


def test_joint_out_of_range_is_dropped_not_clamped():
    g, sent = gate()
    g.on_message(MessageEvent(0, "/jc", {"name": ["gripper"], "position": [2.6]}))
    g.on_message(MessageEvent(1, "/jc", {"name": ["gripper"], "position": [1.0]}))
    assert [d["position"] for _, d, _ in sent] == [[1.0]]


def test_lock_on_unauthorized_publisher_sends_stop():
    g, sent = gate()
    out = g.on_snapshot(snap(0, {"/cmd_vel": ["/teleop", "/evil"]}))
    assert [f.code for f in out] == ["GATE_LOCKED"]
    assert sent[-1] == ("/cmd_vel_safe", STOP, 0)                       # immediate STOP
    sent.clear()
    for i in range(20):
        g.on_message(MessageEvent(i * 0.05, "/cmd_vel", twist(0.3)))
    assert all(d == STOP for _, d, _ in sent)                           # nothing but STOP passes
    assert g.routes[0].stats["blocked"] == 20


def test_manual_unlock_only_when_cause_gone():
    g, sent = gate()
    g.on_snapshot(snap(0, {"/cmd_vel": ["/evil"]}))
    assert [f.code for f in g.command("unlock", 1)] == ["GATE_UNLOCK_REFUSED"]
    g.on_snapshot(snap(2, {"/cmd_vel": ["/teleop"]}))
    assert g.locked()                                                   # manual: still locked
    assert [f.code for f in g.command("unlock", 3)] == ["GATE_UNLOCKED"]
    sent.clear()
    g.on_message(MessageEvent(4, "/cmd_vel", twist(0.2)))
    assert sent[-1][1]["linear"]["x"] == 0.2


def test_auto_unlock_after_delay():
    g, sent = gate(unlock="auto", auto_unlock_after_s=5)
    g.on_snapshot(snap(0, {"/cmd_vel": ["/evil"]}))
    g.on_snapshot(snap(1, {"/cmd_vel": ["/teleop"]}))
    assert g.on_snapshot(snap(4, {"/cmd_vel": ["/teleop"]})) == []      # not yet
    assert [f.code for f in g.on_snapshot(snap(6, {"/cmd_vel": ["/teleop"]}))] == ["GATE_UNLOCKED"]


def test_bypass_is_critical_and_locks():
    g, sent = gate()
    out = g.on_snapshot(snap(0, {"/cmd_vel_safe": ["/ros2_secmon", "/sneaky"]}))
    assert {f.code for f in out} == {"GATE_BYPASS", "GATE_LOCKED"}
    assert [f.severity for f in out if f.code == "GATE_BYPASS"] == ["critical"]


def test_stop_repeated_while_locked():
    g, sent = gate()
    g.on_snapshot(snap(0, {"/cmd_vel": ["/evil"]}))
    for i in range(1, 21):
        g.on_tick(i * 0.1)
    assert 10 <= sum(1 for x in sent if x[1] == STOP) <= 22             # ~10 Hz


# ---------------- the whole system: what reaches the robot ----------------
def test_ids_only_robot_gets_the_attack():
    src, coord = run("attack_demo", gate_on=False)
    got = src.received_by_robot(coord)
    assert max(speeds(got["/cmd_vel"])) == 3.5
    assert any(2.5 < d["position"][5] for _, d in got["/carebot/joint_command"])


def test_ips_robot_never_gets_the_attack():
    src, coord = run("attack_demo")
    got = src.received_by_robot(coord)
    assert max(speeds(got["/cmd_vel_safe"])) <= 0.5
    assert got["/carebot/joint_command_safe"] == []                     # unsafe gripper command never arrived
    rep = robot_report(got)
    busiest = int([x for x in rep if x.startswith("/cmd_vel_safe")][0].split("busiest second ")[1].split()[0])
    assert busiest <= 61
    during = [d for t, d in got["/cmd_vel_safe"] if 16.0 < t < 45.0]    # locked from the first snapshot (16 s)
    assert during and all(d["linear"]["x"] == 0.0 for d in during)      # only STOP while the intruder is there


def test_ips_operator_unlock_in_scenario():
    src, coord = run("attack_demo")
    codes = [f.code for f in coord.findings]
    assert "GATE_UNLOCK_REFUSED" in codes and "GATE_UNLOCKED" in codes  # refused at 20 s, accepted at 48 s
    assert codes.index("GATE_UNLOCK_REFUSED") < codes.index("GATE_UNLOCKED")
    after = [d for t, d in src.received_by_robot(coord)["/cmd_vel_safe"] if t > 49]
    assert after and any(d["linear"]["x"] != 0.0 for d in after)        # normal driving again


def test_normal_scenario_gate_is_transparent():
    src, coord = run("normal")
    r = coord.gate().routes[0]
    assert r.stats["received"] == r.stats["forwarded"] > 0
    assert r.stats["blocked"] == r.stats["clamped"] == r.stats["dropped_rate"] == 0
    raw = [d for _, d in src.raw["/cmd_vel"]]
    assert [d for _, d in src.delivered["/cmd_vel_safe"]] == raw           # identical messages


def test_bypass_scenario():
    src, coord = run("bypass")
    assert any(f.code == "GATE_BYPASS" and f.severity == "critical" for f in coord.findings)
    assert coord.gate().locked()


def test_cli_no_gate_flag(capsys):
    main(["--scenario", "attack_demo", "--policy", POLICY, "--no-color", "--no-gate"])
    out = capsys.readouterr().out
    assert "IDS only" in out and "GATE (IPS)" not in out
    main(["--scenario", "attack_demo", "--policy", POLICY, "--no-color"])
    out = capsys.readouterr().out
    assert "IDS + IPS gate" in out and "max speed 0.50 m/s" in out


def test_dashboard_unlock_endpoint():
    src, coord = run("attack_demo")
    g = coord.gate()
    g._unlock(g.routes[0], 0, "test")
    g.routes[0].locked_by = "test lock"
    snapshot = src.snapshot(60.0)
    g._snap = snapshot
    d = DashboardAgent(port=0).start()
    d.coord = coord
    data = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{d.port}/api/findings", timeout=5).read())
    assert data["gate"]["enabled"] and data["gate"]["routes"][0]["locked_by"] == "test lock"
    req = urllib.request.Request(f"http://127.0.0.1:{d.port}/api/unlock", method="POST")
    st = json.loads(urllib.request.urlopen(req, timeout=5).read())
    d.shutdown()
    assert st["routes"][0]["locked_by"] == ""
