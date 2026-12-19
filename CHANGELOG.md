# Changelog

## 0.2.1 — 2026-12-18
- Live test on ROS 2 Humble: attack blocked, unlock refused while attacking, unlock after, clamping of an authorized command.
- Dashboard tries the next free port (8089, 8090…) if the port is busy.
- `/secmon/*` topics are no longer reported as unexpected.
- The DDS placeholder `_NODE_NAMESPACE_UNKNOWN_/_NODE_NAME_UNKNOWN_` is shown as "unknown node: name not yet discovered".

## 0.2.0 — 2026-12-18
- IPS: `GateAgent` between the raw and the safe topics (lock + STOP, rate limit, clamp, drop, bypass detection, manual unlock).

## 0.1.0 — 2026-12-17
- IDS: multi-agent monitor (graph, policy, rate, value, DDS config, alerts, web dashboard).
