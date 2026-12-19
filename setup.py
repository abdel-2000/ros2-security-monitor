"""Works both with pip (`pip install .`) and as a ROS 2 ament_python package (`colcon build`)."""
from setuptools import find_packages, setup

package_name = "ros2_secmon"

setup(
    name=package_name,
    version="0.2.1",
    packages=find_packages(exclude=["tests"]),
    package_data={package_name: ["dashboard.html"]},
    data_files=[
        ("share/ament_index/resource_index/packages", ["resource/" + package_name]),
        ("share/" + package_name, ["package.xml"]),
        ("share/" + package_name + "/examples", ["examples/carebot_policy.yaml"]),
    ],
    install_requires=["pyyaml"],
    extras_require={"test": ["pytest"]},
    python_requires=">=3.10",
    zip_safe=True,
    author="Abdellatif",
    description="Multi-agent security monitor for ROS 2 (graph, policy, rate, values, DDS/SROS2) with a live dashboard",
    license="MIT",
    tests_require=["pytest"],
    entry_points={"console_scripts": [
        "ros2-secmon = ros2_secmon.cli:main",
        "secmon = ros2_secmon.cli:main",
    ]},
)
