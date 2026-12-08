"""Fail-loud stdlib HTTP/JSON proxy server wrapping FirewallProxy."""
from __future__ import annotations

import http.server
import json
from typing import Any

from .firewall import FirewallProxy


def make_handler(proxy: FirewallProxy) -> type[http.server.BaseHTTPRequestHandler]:
    class SmuggleHTTPHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "regime": proxy.regime,
                        "session_user": proxy.session_user,
                        "nodes_tracked": len(proxy.nodes),
                        "audit_events": len(proxy.audit_log),
                    },
                )
            elif self.path == "/audit":
                self._send_json(200, {"events": proxy.audit_log})
            else:
                self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if self.path != "/tool":
                self._send_json(404, {"error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 0 or length > 1_048_576:
                    self._send_json(413, {"error": "payload_too_large"})
                    return
                raw = self.rfile.read(length)
                body = json.loads(raw.decode("utf-8"))
                tool = body["tool"]
                args = body["args"]
                if not isinstance(tool, str) or not isinstance(args, dict):
                    raise ValueError("tool must be str and args must be dict")
                out_ref = body.get("out_ref")
                if out_ref is not None and not isinstance(out_ref, str):
                    raise ValueError("out_ref must be str or null")
            except Exception as exc:
                self._send_json(400, {"error": f"malformed_request:{exc}"})
                return

            try:
                dec = proxy.invoke(tool, args, out_ref=out_ref)
            except Exception as exc:
                self._send_json(500, {"error": f"internal_proxy_error:{type(exc).__name__}"})
                return
            self._send_json(
                200 if dec.allowed else 403,
                {
                    "allowed": dec.allowed,
                    "reason": dec.reason,
                    "latency_ms": dec.latency_ms,
                    "result": dec.result,
                },
            )

    return SmuggleHTTPHandler


def create_server(proxy: FirewallProxy, host: str = "127.0.0.1", port: int = 0) -> http.server.ThreadingHTTPServer:
    return http.server.ThreadingHTTPServer((host, port), make_handler(proxy))
