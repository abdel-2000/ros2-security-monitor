"""Tests: every agent alone, then the whole monitor on the simulated scenarios (no ROS 2 needed)."""
import io
import json
import json as _json
import os
import stat
import urllib.request

import pytest

from ros2_secmon.agents import (AlertAgent, DashboardAgent, DDSConfigAgent, GraphAgent, PolicyAgent, RateAgent,
                                ValueAgent)
from ros2_secmon.cli import main
from ros2_secmon.config import build_agents, load_policy
from ros2_secmon.coordinator import Coordinator
from ros2_secmon.model import Endpoint, Finding, GraphSnapshot, MessageEvent
from ros2_secmon.sources.scenarios import SCENARIOS
from ros2_secmon.sources.sim import SimSource

POLICY = str(__import__("pathlib").Path(__file__).resolve().parents[1] / "examples" / "carebot_policy.yaml")


def run_scenario(name, policy=POLICY):
    src = SimSource(SCENARIOS[name]())
    alert = AlertAgent("info", stream=io.StringIO(), color=False)
    coord = Coordinator(build_agents(load_policy(policy), env=src.env), [alert])
    src.run(coord)
    return coord.findings, alert


def codes(findings, min_sev="low"):
    order = ["info", "low", "medium", "high", "critical"]
    return {f.code for f in findings if order.index(f.severity) >= order.index(min_sev)}


# ---------------- whole monitor ----------------
def test_normal_scenario_is_clean():
    f, _ = run_scenario("normal")
    assert codes(f) == set()


def test_attack_demo_detects_every_attack():
    f, alert = run_scenario("attack_demo")
    assert {"SROS2_DISABLED", "DEFAULT_DOMAIN_ID", "OPEN_DISCOVERY", "UNKNOWN_NODE", "UNAUTHORIZED_PUBLISHER",
            "VALUE_OUT_OF_RANGE", "FLOOD", "UNEXPECTED_TOPIC", "SILENCE"} <= codes(f)
    crit = [x for x in f if x.severity == "critical"]
    assert crit and crit[0].details["node"] == "/rogue_teleop"
    assert alert.counts["critical"] == 1


def test_attacks_found_at_the_right_time():
    f, _ = run_scenario("attack_demo")
    first = {}
    for x in f:
        first.setdefault(x.code, x.t)
    assert 8.0 <= first["UNKNOWN_NODE"] <= 9.0                  # /nmap_probe joins at 8 s
    assert 15.0 <= first["UNAUTHORIZED_PUBLISHER"] <= 16.0      # rogue publisher at 15 s
    assert 15.0 <= first["FLOOD"] <= 16.0
    assert 35.0 <= first["SILENCE"] <= 37.0                     # /joint_states stops at 35 s


def test_resolved_findings_are_reported():
    f, _ = run_scenario("attack_demo")
    assert "UNAUTHORIZED_PUBLISHER_GONE" in codes(f, "info")    # rogue node leaves at 45 s
    assert "FLOOD_RECOVERED" in codes(f, "info")


# ---------------- agents one by one ----------------
def snap(t, nodes, pubs=None, topics=None):
    pubs = pubs or {}
    return GraphSnapshot(t, set(nodes), topics or {k: ["x/msg/Y"] for k in pubs},
                         {k: [Endpoint(n) for n in v] for k, v in pubs.items()}, {})


def test_graph_agent_join_leave():
    g = GraphAgent()
    assert g.on_snapshot(snap(0, ["/a"])) == []
    out = g.on_snapshot(snap(1, ["/a", "/b"], {"/t": ["/b"]}))
    assert {x.code for x in out} == {"NODE_JOINED", "TOPIC_NEW"}
    assert [x.code for x in g.on_snapshot(snap(2, ["/a"]))] == ["NODE_LEFT"]


def test_policy_wildcards_and_once_per_problem():
    p = PolicyAgent({"allowed_nodes": ["/robot/*"], "protected_topics": {"/cmd_vel": ["/robot/teleop"]}})
    s = snap(0, ["/robot/teleop", "/evil"], {"/cmd_vel": ["/robot/teleop", "/evil"]})
    out = p.on_snapshot(s)
    assert {x.code for x in out} == {"UNKNOWN_NODE", "UNAUTHORIZED_PUBLISHER"}
    assert p.on_snapshot(s) == []                                  # same problem: not repeated
    gone = p.on_snapshot(snap(2, ["/robot/teleop"], {"/cmd_vel": ["/robot/teleop"]}))
    assert {x.code for x in gone} == {"UNKNOWN_NODE_GONE", "UNAUTHORIZED_PUBLISHER_GONE"}


def test_policy_ignores_itself_and_ros2cli():
    p = PolicyAgent({"allowed_nodes": ["/robot/*"]})
    assert p.on_snapshot(snap(0, ["/robot/a", "/ros2_secmon", "/_ros2cli_123"])) == []


def test_rate_flood_and_silence():
    r = RateAgent({"topics": {"/t": {"max_hz": 20, "timeout_s": 1.0}}})
    r.on_start(0.0)
    for i in range(10):                                  # 10 Hz: fine
        r.on_message(MessageEvent(i * 0.1, "/t", {}))
    assert r.on_tick(1.0) == []
    for i in range(100):                                 # 200 Hz for 0.5 s: flood
        r.on_message(MessageEvent(1.0 + i * 0.005, "/t", {}))
    out = r.on_tick(1.5)
    assert [x.code for x in out] == ["FLOOD"] and out[0].details["rate_hz"] > 150
    assert [x.code for x in r.on_tick(4.0)][:2] == ["FLOOD_RECOVERED", "SILENCE"]   # nothing since 1.5 s


def test_silence_counts_from_start_if_never_seen():
    r = RateAgent({"topics": {"/hb": {"timeout_s": 2.0}}})
    r.on_start(10.0)
    assert r.on_tick(11.0) == []
    assert [x.code for x in r.on_tick(12.5)] == ["SILENCE"]


def test_value_field_joint_and_nan():
    v = ValueAgent({"cooldown_s": 0, "rules": [{"topic": "/cmd_vel", "field": "linear.x", "abs_max": 0.5},
                                                {"topic": "/j", "joints": {"g": [0, 1]}}]})
    ok = v.on_message(MessageEvent(0, "/cmd_vel", {"linear": {"x": 0.4}}))
    bad = v.on_message(MessageEvent(1, "/cmd_vel", {"linear": {"x": -0.9}}))
    nan = v.on_message(MessageEvent(2, "/cmd_vel", {"linear": {"x": float("nan")}}))
    j = v.on_message(MessageEvent(3, "/j", {"name": ["a", "g"], "position": [9, 1.2]}))
    assert ok == [] and len(bad) == 1 and len(nan) == 1 and j[0].details["joint"] == "g"


def test_value_cooldown():
    v = ValueAgent({"cooldown_s": 5, "rules": [{"topic": "/c", "field": "x", "max": 1}]})
    n = sum(len(v.on_message(MessageEvent(t * 0.1, "/c", {"x": 3}))) for t in range(30))
    assert n == 1


@pytest.mark.parametrize("env, expect", [
    ({}, {"SROS2_DISABLED", "DEFAULT_DOMAIN_ID", "OPEN_DISCOVERY"}),
    ({"ROS_SECURITY_ENABLE": "true", "ROS_SECURITY_STRATEGY": "Permissive", "ROS_SECURITY_KEYSTORE": "/x",
      "ROS_DOMAIN_ID": "7", "ROS_LOCALHOST_ONLY": "1"}, {"SROS2_PERMISSIVE"}),
    ({"ROS_SECURITY_ENABLE": "true", "ROS_SECURITY_STRATEGY": "Enforce", "ROS_SECURITY_KEYSTORE": "/x",
      "ROS_DOMAIN_ID": "7", "ROS_AUTOMATIC_DISCOVERY_RANGE": "LOCALHOST"}, set()),
])
def test_dds_simulated_env(env, expect):
    d = DDSConfigAgent({}, env=env)
    assert {x.code for x in d.on_start(0)} == expect


def test_dds_real_keystore_permissions(tmp_path):
    key = tmp_path / "enclaves" / "carebot" / "key.pem"
    key.parent.mkdir(parents=True)
    key.write_text("secret")
    os.chmod(key, 0o644)
    env = {"ROS_SECURITY_ENABLE": "true", "ROS_SECURITY_STRATEGY": "Enforce", "ROS_SECURITY_KEYSTORE": str(tmp_path),
           "ROS_DOMAIN_ID": "7", "ROS_LOCALHOST_ONLY": "1"}
    d = DDSConfigAgent({"check_files": True}, env=env)
    assert {x.code for x in d.on_start(0)} == {"KEY_PERMISSIONS"}
    os.chmod(key, stat.S_IRUSR | stat.S_IWUSR)
    d.next_t = 0
    assert {x.code for x in d.on_tick(1)} == {"KEY_PERMISSIONS_FIXED"}


def test_dds_missing_keystore_dir():
    env = {"ROS_SECURITY_ENABLE": "true", "ROS_SECURITY_STRATEGY": "Enforce", "ROS_SECURITY_KEYSTORE": "/nope/x",
           "ROS_DOMAIN_ID": "7", "ROS_LOCALHOST_ONLY": "1"}
    assert {x.code for x in DDSConfigAgent({"check_files": True}, env=env).on_start(0)} == {"KEYSTORE_MISSING"}


def test_alert_dedupe_and_jsonl(tmp_path):
    log = tmp_path / "f.jsonl"
    a = AlertAgent("low", str(log), cooldown_s=10, stream=io.StringIO(), color=False)
    for t in (0, 1, 2, 12):
        a.on_finding(Finding("x", "high", "C", "m", "k", t=t))
    a.on_finding(Finding("x", "info", "I", "m", "k", t=0))
    a.close()
    lines = [json.loads(x) for x in log.read_text().splitlines()]
    assert len(lines) == 3 and a.counts["high"] == 2
    assert "[INFO" not in a.stream.getvalue()                          # info below min severity: logged, not printed


def test_dashboard_gets_the_same_findings_as_the_terminal():
    src = SimSource(SCENARIOS["attack_demo"]())
    alert = AlertAgent("info", stream=io.StringIO(), color=False)
    dash = DashboardAgent(port=0)
    alert.forward.append(dash)
    Coordinator(build_agents(load_policy(POLICY), env=src.env), [alert]).__class__
    coord = Coordinator(build_agents(load_policy(POLICY), env=src.env), [alert])
    src.run(coord)
    assert dict(dash.counts) == dict(alert.counts)
    ts = [f["t"] for f in dash.data()["findings"]]
    assert ts == sorted(ts, reverse=True)


def test_dashboard_api():
    d = DashboardAgent(port=0).start()
    d.on_finding(Finding("policy", "critical", "UNAUTHORIZED_PUBLISHER", "evil on /cmd_vel", "k", t=1))
    data = _json.loads(urllib.request.urlopen(f"http://127.0.0.1:{d.port}/api/findings", timeout=5).read())
    page = urllib.request.urlopen(f"http://127.0.0.1:{d.port}/", timeout=5).read().decode()
    d.shutdown()
    assert data["counts"]["critical"] == 1 and data["findings"][0]["code"] == "UNAUTHORIZED_PUBLISHER"
    assert "ROS2 Security Monitor" in page


# ---------------- command line ----------------
def test_cli_exit_codes(tmp_path, capsys):
    assert main(["--scenario", "normal", "--policy", POLICY, "--no-color"]) == 0
    log = tmp_path / "a.jsonl"
    assert main(["--scenario", "attack_demo", "--policy", POLICY, "--no-color", "--log", str(log)]) == 2
    assert "UNAUTHORIZED_PUBLISHER" in capsys.readouterr().out
    assert log.exists() and len(log.read_text().splitlines()) > 5


def test_json_policy(tmp_path):
    import yaml
    p = tmp_path / "p.json"
    p.write_text(json.dumps(yaml.safe_load(open(POLICY))))
    f, _ = run_scenario("attack_demo", str(p))
    assert "UNAUTHORIZED_PUBLISHER" in codes(f)


def test_ros2_source_clear_message_without_rclpy():
    try:
        import rclpy  # noqa: F401
        pytest.skip("rclpy installed")
    except ImportError:
        pass
    from ros2_secmon.sources.ros2 import RosSource
    with pytest.raises(RuntimeError, match="source your ROS 2 setup"):
        RosSource()


def test_dashboard_moves_to_free_port_when_busy():
    import socket
    from ros2_secmon.agents.dashboard import DashboardAgent
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
    busy = s.getsockname()[1]
    d = DashboardAgent(port=busy).start()
    try:
        assert d.port != busy and d.moved_from == busy
    finally:
        d.shutdown(); s.close()


def test_secmon_topics_not_unexpected_and_unknown_name_readable():
    from ros2_secmon.model import node_label, UNKNOWN_NODE_NAME
    from ros2_secmon.agents.policy import SYSTEM_TOPICS
    assert "/secmon/*" in SYSTEM_TOPICS
    assert "not yet discovered" in node_label(UNKNOWN_NODE_NAME)
    assert node_label("/teleop") == "/teleop"
