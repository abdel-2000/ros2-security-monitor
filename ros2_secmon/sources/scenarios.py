"""Ready-made scenarios: a small assistive robot (like SO-101 CareBot) and some attacks."""
from __future__ import annotations

import math

ROBOT_NODES = ["/carebot/orchestrator", "/carebot/motion", "/carebot/execution", "/so101_driver",
               "/robot_state_publisher", "/teleop"]
ROBOT_PUBS = {
    "/cmd_vel": ["/teleop"],
    "/joint_states": ["/so101_driver"],
    "/carebot/joint_command": ["/carebot/execution"],
    "/carebot/heartbeat": ["/carebot/orchestrator"],
    "/tf": ["/robot_state_publisher"],
}
ROBOT_SUBS = {
    "/cmd_vel": ["/so101_driver"],
    "/joint_states": ["/robot_state_publisher", "/carebot/motion"],
    "/carebot/joint_command": ["/so101_driver"],
    "/carebot/heartbeat": ["/carebot/execution"],
}
TYPES = {
    "/cmd_vel": "geometry_msgs/msg/Twist",
    "/joint_states": "sensor_msgs/msg/JointState",
    "/carebot/joint_command": "sensor_msgs/msg/JointState",
    "/carebot/heartbeat": "std_msgs/msg/Header",
    "/tf": "tf2_msgs/msg/TFMessage",
}
SECURE_ENV = {"ROS_DOMAIN_ID": "42", "ROS_SECURITY_ENABLE": "true", "ROS_SECURITY_STRATEGY": "Enforce",
              "ROS_SECURITY_KEYSTORE": "/opt/carebot/keystore", "ROS_AUTOMATIC_DISCOVERY_RANGE": "LOCALHOST"}
JOINTS = ["shoulder_pan", "shoulder_lift", "elbow_flex", "wrist_flex", "wrist_roll", "gripper"]


def twist(vx: float, wz: float = 0.0) -> dict:
    return {"linear": {"x": vx, "y": 0.0, "z": 0.0}, "angular": {"x": 0.0, "y": 0.0, "z": wz}}


def joints(t: float, scale: float = 1.0) -> dict:
    return {"name": JOINTS, "position": [scale * 0.3 * math.sin(0.5 * t + i) for i in range(6)],
            "velocity": [], "effort": []}


def normal_streams() -> list[dict]:
    return [
        {"topic": "/cmd_vel", "publisher": "/teleop", "rate_hz": 10, "value": lambda t: twist(0.1 * math.sin(t))},
        {"topic": "/joint_states", "publisher": "/so101_driver", "rate_hz": 30, "value": lambda t: joints(t)},
        {"topic": "/carebot/heartbeat", "publisher": "/carebot/orchestrator", "rate_hz": 2,
         "value": lambda t: {"stamp": {"sec": int(t)}, "frame_id": "carebot"}},
    ]


def normal(duration: float = 30.0) -> dict:
    """Everything as expected: no findings above 'info' (with the example policy)."""
    return {"duration": duration, "nodes": list(ROBOT_NODES), "publishers": ROBOT_PUBS, "subscribers": ROBOT_SUBS,
            "types": TYPES, "streams": normal_streams(), "events": [], "env": dict(SECURE_ENV),
            "drivers": ["/so101_driver"]}        # nodes that MOVE the robot: with the gate they listen to *_safe


def attack_demo(duration: float = 60.0) -> dict:
    """A demo with one attack after another (good for the dashboard and the README)."""
    s = normal(duration)
    s["env"] = {"ROS_DOMAIN_ID": "0", "ROS_SECURITY_ENABLE": "false"}          # insecure DDS configuration
    s["events"] = [
        (8.0, "add_node", "/nmap_probe"),                                     # unknown node joins the graph
        (15.3, "add_node", "/rogue_teleop"),
        (15.3, "add_pub", "/cmd_vel", "/rogue_teleop"),                       # unauthorized publisher on /cmd_vel
        (25.0, "add_pub", "/debug/exfil", "/nmap_probe", "std_msgs/msg/String"),   # unexpected topic
        (45.0, "remove_node", "/rogue_teleop"),
        (20.0, "unlock"),                       # operator tries to unlock while the rogue node is still there: refused
        (48.0, "unlock"),                       # operator unlocks after the rogue node left: accepted
    ]
    s["streams"] += [
        # flood + dangerous speed from the rogue node (15-30 s)
        {"topic": "/cmd_vel", "publisher": "/rogue_teleop", "rate_hz": 400, "start": 15.3, "stop": 30.0,
         "value": lambda t: twist(3.5, 2.0)},
    ]
    # the driver stops publishing joint states at 35 s (crash / attack on the driver): heartbeat-like silence
    for st in s["streams"]:
        if st["topic"] == "/joint_states":
            st["stop"] = 35.0
        if st["topic"] == "/carebot/heartbeat":
            st["stop"] = 50.0
    # one joint command out of the limits at 40 s
    s["streams"].append({"topic": "/carebot/joint_command", "publisher": "/carebot/execution", "rate_hz": 1,
                         "start": 40.0, "stop": 41.0,
                         "value": lambda t: {"name": JOINTS, "position": [0, 0, 0, 0, 0, 2.6]}})
    return s


def bypass(duration: float = 20.0) -> dict:
    """An attacker publishes DIRECTLY on the safe topic, trying to go around the gate."""
    s = normal(duration)
    s["events"] = [(5.0, "add_node", "/sneaky"), (5.0, "add_pub", "/cmd_vel_safe", "/sneaky", "geometry_msgs/msg/Twist")]
    return s


SCENARIOS = {"normal": normal, "attack_demo": attack_demo, "bypass": bypass}
