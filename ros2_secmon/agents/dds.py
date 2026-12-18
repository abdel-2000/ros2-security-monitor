"""DDSConfigAgent — ONE job: check the DDS / SROS2 security configuration of this machine.

Checks (environment variables, keystore files):
  ROS_SECURITY_ENABLE != true                -> high     SROS2_DISABLED
  ROS_SECURITY_STRATEGY != Enforce           -> medium   SROS2_PERMISSIVE
  keystore missing                           -> high     KEYSTORE_MISSING
  private keys readable by group/others      -> high     KEY_PERMISSIONS
  ROS_DOMAIN_ID unset or 0 (default)         -> low      DEFAULT_DOMAIN_ID
  discovery open to the whole network        -> low      OPEN_DISCOVERY   (Humble: ROS_LOCALHOST_ONLY,
                                                                            Jazzy: ROS_AUTOMATIC_DISCOVERY_RANGE)
Runs at start and then every `period_s` (reports only changes).
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

from .base import Agent


class DDSConfigAgent(Agent):
    name = "dds"

    def __init__(self, config=None, env: dict | None = None):
        super().__init__(config)
        self.env = env                                   # None = os.environ (real system)
        self.check_files = bool(self.config.get("check_files", env is None))   # simulated env: no real files to check
        self.period = float(self.config.get("period_s", 30.0))
        self.next_t = None
        self.reported: set[str] = set()

    def _env(self) -> dict:
        return dict(os.environ) if self.env is None else dict(self.env)

    def check(self) -> list[tuple]:
        e = self._env()
        res = []
        enabled = e.get("ROS_SECURITY_ENABLE", "").lower() == "true"
        if not enabled:
            res.append(("high", "SROS2_DISABLED", "SROS2 security is disabled (ROS_SECURITY_ENABLE is not 'true'): "
                        "any machine on the network can join and publish"))
        else:
            if e.get("ROS_SECURITY_STRATEGY", "") != "Enforce":
                res.append(("medium", "SROS2_PERMISSIVE", "ROS_SECURITY_STRATEGY is not 'Enforce': nodes without "
                            "valid credentials are still allowed"))
            ks = e.get("ROS_SECURITY_KEYSTORE", "")
            if not self.check_files:
                if not ks:
                    res.append(("high", "KEYSTORE_MISSING", "ROS_SECURITY_KEYSTORE unset"))
            elif not ks or not Path(ks).is_dir():
                res.append(("high", "KEYSTORE_MISSING", f"SROS2 keystore not found ({ks or 'ROS_SECURITY_KEYSTORE unset'})"))
            else:
                for key in Path(ks).rglob("key.pem"):
                    mode = key.stat().st_mode
                    if mode & (stat.S_IRGRP | stat.S_IROTH):
                        res.append(("high", "KEY_PERMISSIONS", f"private key readable by others: {key} "
                                    f"({stat.filemode(mode)}); use chmod 600"))
        dom = e.get("ROS_DOMAIN_ID", "")
        if dom in ("", "0"):
            res.append(("low", "DEFAULT_DOMAIN_ID", "ROS_DOMAIN_ID is the default (0): every ROS 2 system on the "
                        "network sees this one"))
        rng = e.get("ROS_AUTOMATIC_DISCOVERY_RANGE", "").upper()
        local = e.get("ROS_LOCALHOST_ONLY", "") == "1" or rng in ("LOCALHOST", "OFF")
        if not local:
            res.append(("low", "OPEN_DISCOVERY", "DDS discovery is open to the whole network (set "
                        "ROS_AUTOMATIC_DISCOVERY_RANGE=LOCALHOST on Jazzy or ROS_LOCALHOST_ONLY=1 on Humble "
                        "if the robot does not need the network)"))
        return res

    def _run(self, t):
        out = []
        found = self.check()
        codes = {c for _, c, _ in found}
        for sev, code, msg in found:
            if code not in self.reported:
                out.append(self.finding(sev, code, msg, "dds", t))
        for code in sorted(self.reported - codes):
            out.append(self.finding("info", code + "_FIXED", f"fixed: {code}", "dds", t))
        self.reported = codes
        self.next_t = t + self.period
        return out

    def on_start(self, t):
        return self._run(t)

    def on_tick(self, t):
        return self._run(t) if self.next_t is not None and t >= self.next_t else []
