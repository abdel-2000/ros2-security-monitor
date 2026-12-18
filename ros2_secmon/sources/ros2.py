"""Real ROS 2 graph via rclpy (Humble, Iron, Jazzy). Imported only when --source ros2 is used.

Read-only: the monitor never publishes on the robot's topics. It only subscribes to the topics
the agents need, and (optionally, --publish-alerts) publishes findings as JSON on /secmon/alerts.
"""
from __future__ import annotations

import json
import time

from ..model import Endpoint, GraphSnapshot, MessageEvent


def _to_plain(x):
    if isinstance(x, dict):
        return {k: _to_plain(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [_to_plain(v) for v in x]
    if hasattr(x, "tolist"):
        return x.tolist()
    return x


def _reliability(qos) -> str:
    try:
        return str(qos.reliability).split(".")[-1].lower()
    except Exception:
        return ""


class RosSource:
    def __init__(self, node_name: str = "ros2_secmon", snapshot_s: float = 1.0, tick_s: float = 0.25,
                 publish_alerts: bool = False):
        try:
            import rclpy  # noqa: F401
        except ImportError as exc:
            raise RuntimeError("rclpy not found: source your ROS 2 setup first, e.g. "
                               "`source /opt/ros/humble/setup.bash`") from exc
        self.node_name, self.snapshot_s, self.tick_s = node_name, snapshot_s, tick_s
        self.publish_alerts = publish_alerts
        self.node = None
        self._subs = {}
        self._pub = None
        self._out = {}                      # gate output publishers: topic -> (publisher, message class)

    @property
    def own_name(self) -> str:
        return "/" + self.node_name

    def snapshot(self) -> GraphSnapshot:
        n = self.node
        nodes = {(ns.rstrip("/") + "/" + name) if ns != "/" else "/" + name
                 for name, ns in n.get_node_names_and_namespaces()}
        topics = dict(n.get_topic_names_and_types())
        pubs, subs = {}, {}
        for topic in topics:
            pubs[topic] = [Endpoint(_fqn(i.node_namespace, i.node_name), _reliability(i.qos_profile))
                           for i in n.get_publishers_info_by_topic(topic)]
            subs[topic] = [Endpoint(_fqn(i.node_namespace, i.node_name), _reliability(i.qos_profile))
                           for i in n.get_subscriptions_info_by_topic(topic)]
        services = dict(n.get_service_names_and_types())
        return GraphSnapshot(time.time(), nodes, {k: list(v) for k, v in topics.items()},
                             {k: v for k, v in pubs.items() if v}, {k: v for k, v in subs.items() if v},
                             {k: list(v) for k, v in services.items()})

    def _ensure_subscriptions(self, coord, snap: GraphSnapshot) -> None:
        from rclpy.qos import qos_profile_sensor_data
        from rosidl_runtime_py.convert import message_to_ordereddict
        from rosidl_runtime_py.utilities import get_message
        for topic in coord.monitored_topics():
            if topic in self._subs or topic not in snap.topics:
                continue
            try:
                cls = get_message(snap.topics[topic][0])
            except Exception:
                continue

            def cb(msg, topic=topic):
                coord.message(MessageEvent(time.time(), topic, _to_plain(message_to_ordereddict(msg)), raw=msg))
            self._subs[topic] = self.node.create_subscription(cls, topic, cb, qos_profile_sensor_data)

    def publish(self, topic: str, data: dict, t: float, raw=None, typ: str = "") -> None:
        """Called by the gate. Forwards the original message when unchanged, else builds it from the dict."""
        pub, cls = self._out[topic]
        if raw is not None and isinstance(raw, cls):
            pub.publish(raw)
            return
        from rosidl_runtime_py.set_message import set_message_fields
        msg = cls()
        set_message_fields(msg, data)
        pub.publish(msg)

    def _wire_gate(self, coord) -> None:
        g = coord.gate()
        if g is None:
            return
        from rclpy.qos import QoSProfile, ReliabilityPolicy
        from rosidl_runtime_py.utilities import get_message
        from std_msgs.msg import Empty
        for out, typ in g.output_types().items():
            cls = get_message(typ)
            self._out[out] = (self.node.create_publisher(cls, out, QoSProfile(depth=10,
                                                         reliability=ReliabilityPolicy.RELIABLE)), cls)
        g.publish = self.publish
        self.node.create_subscription(Empty, "/secmon/unlock", lambda _m: coord.command("unlock", time.time()), 10)
        self.snapshot_s = min(self.snapshot_s, 0.25)       # with the gate: notice an intruder within ~0.25 s

    def run(self, coord, duration: float | None = None, realtime: bool = True) -> None:
        import rclpy
        from rclpy.node import Node
        rclpy.init()
        self.node = Node(self.node_name)
        self._wire_gate(coord)
        if self.publish_alerts:
            from std_msgs.msg import String
            self._pub = self.node.create_publisher(String, "/secmon/alerts", 10)

            class _RosSink:
                def on_finding(_s, f):
                    m = String()
                    m.data = json.dumps(f.to_dict(), default=str)
                    self._pub.publish(m)
            coord.sinks.append(_RosSink())
        t0 = time.time()
        coord.start(t0)
        next_snap = 0.0
        try:
            while rclpy.ok() and (duration is None or time.time() - t0 < duration):
                now = time.time()
                if now >= next_snap:
                    snap = self.snapshot()
                    coord.snapshot(snap)
                    self._ensure_subscriptions(coord, snap)
                    next_snap = now + self.snapshot_s
                rclpy.spin_once(self.node, timeout_sec=self.tick_s)
                coord.tick(time.time())
        except KeyboardInterrupt:
            pass
        finally:
            coord.stop()
            self.node.destroy_node()
            rclpy.try_shutdown() if hasattr(rclpy, "try_shutdown") else rclpy.shutdown()


def _fqn(ns: str, name: str) -> str:
    return ("/" + name) if ns in ("", "/") else ns.rstrip("/") + "/" + name
