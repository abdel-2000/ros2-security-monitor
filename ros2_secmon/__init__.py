"""ROS2 Security Monitor — a multi-agent security monitor for ROS 2 systems.

Each agent does ONE job (graph discovery, policy, message rate, message values,
DDS/SROS2 configuration, alerting, dashboard). A coordinator passes events between
them. Works with a real ROS 2 graph (rclpy, Humble/Jazzy) or with a simulated
graph (attack scenarios), so it can be tested without ROS 2 installed.
"""
__version__ = "0.2.0"
