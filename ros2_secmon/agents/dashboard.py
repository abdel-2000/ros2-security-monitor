"""DashboardAgent — ONE job: show findings live in a web page (standard library only, no extra packages).

Open http://localhost:<port> . The page polls /api/findings every second.
"""
from __future__ import annotations

import json
import threading
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources


class DashboardAgent:
    name = "dashboard"

    def __init__(self, port: int = 8088, host: str = "127.0.0.1", keep: int = 500):
        self.findings = deque(maxlen=keep)
        self.counts: Counter = Counter()
        self.lock = threading.Lock()
        self.host, self.port = host, port
        self.server = None
        self.coord = None                      # set by the CLI: gate status and "unlock"

    def on_finding(self, f) -> None:
        with self.lock:
            self.findings.append(f.to_dict())
            self.counts[f.severity] += 1

    def gate_status(self) -> dict:
        g = self.coord.gate() if self.coord is not None else None
        if g is None:
            return {"enabled": False}
        return {"enabled": True, "unlock": g.unlock_mode,
                "routes": [{"input": r.input, "output": r.output, "locked_by": r.locked_by, "stats": r.stats}
                           for r in g.routes]}

    def data(self) -> dict:
        with self.lock:
            return {"counts": dict(self.counts), "gate": self.gate_status(),
                    "findings": sorted(self.findings, key=lambda f: f["t"], reverse=True)}

    def start(self) -> "DashboardAgent":
        agent = self
        page = resources.files("ros2_secmon").joinpath("dashboard.html").read_bytes()

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                if self.path == "/api/unlock" and agent.coord is not None:
                    import time as _t
                    agent.coord.command("unlock", _t.time())
                    body = json.dumps(agent.gate_status(), default=str).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_error(404)

            def do_GET(self):
                if self.path.startswith("/api/findings"):
                    body, ctype = json.dumps(agent.data(), default=str).encode(), "application/json"
                elif self.path in ("/", "/index.html"):
                    body, ctype = page, "text/html; charset=utf-8"
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        # if the port is busy (e.g. an earlier run is still open), try the next ones
        first, last_err = self.port, None
        for port in ([first] if first == 0 else range(first, first + 11)):
            try:
                self.server = ThreadingHTTPServer((self.host, port), H)
                break
            except OSError as e:
                last_err = e
        else:
            raise OSError(f"dashboard: ports {first}-{first + 10} are all busy ({last_err})")
        self.port = self.server.server_address[1]
        self.moved_from = first if first and self.port != first else None
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def close(self) -> None:
        pass                                   # keep serving until the program exits (so the page stays readable)

    def shutdown(self) -> None:
        if self.server:
            self.server.shutdown()
