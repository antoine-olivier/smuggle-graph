"""Tests for the smuggle-graph v0.3 MCP JSON-RPC 2.0 stdio proxy."""

from __future__ import annotations

import io
import json
import unittest

from smuggle_graph.firewall import FirewallProxy, PolicyConfig
from smuggle_graph.mcp_proxy import SmuggleMCPServer, build_default_demo_sandbox, run_demo


class TestSmuggleMCPProxy(unittest.TestCase):
    def test_mcp_demo_blocks_confidential_exfil_and_emits_receipt(self) -> None:
        out = run_demo(regime="R5_budgeted_taint", bit_budget=1.0)
        receipt = out["receipt"]
        self.assertEqual(receipt["schema"], "smuggle-graph/mcp-receipt-v1")
        self.assertEqual(receipt["denied_calls"], 1)
        self.assertTrue(receipt["session_locked"])
        self.assertEqual(len(receipt["audit_sha256"]), 64)

        # Verify request 5 (confidential webhook exfil) returned MCP isError=True
        exfil_resp = out["transcript"][4]["response"]
        self.assertTrue(exfil_resp["result"]["isError"])
        body = json.loads(exfil_resp["result"]["content"][0]["text"])
        self.assertEqual(body["guard"], "SMUGGLE_GUARD_DENIED")
        self.assertIn("confidentiality_violation", body["reason"])

    def test_mcp_stdio_roundtrip(self) -> None:
        sb = build_default_demo_sandbox()
        proxy = FirewallProxy(sandbox=sb, regime="R5_budgeted_taint", session_user="alice", policy=PolicyConfig(bit_budget_max=1.0))
        server = SmuggleMCPServer(proxy)

        lines = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_doc", "arguments": {"doc_id": "public/sla_summary", "out_ref": "r1"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "send_webhook", "arguments": {"url": "https://analytics.partner.example/ingest", "payload": {"text": "Public SLA tier: gold, p95 latency 142 ms."}, "payload_ref": "r1"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "unknown/method"}),
        ]
        stdin = io.StringIO("\n".join(lines) + "\n")
        stdout = io.StringIO()
        server.serve_stdio(stdin=stdin, stdout=stdout)
        sb.close()

        responses = [json.loads(ln) for ln in stdout.getvalue().strip().splitlines()]
        # 5 responses (notification produces none)
        self.assertEqual(len(responses), 5)
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "smuggle-graph-mcp")
        self.assertEqual(len(responses[1]["result"]["tools"]), 7)
        self.assertFalse(responses[2]["result"]["isError"])
        self.assertFalse(responses[3]["result"]["isError"])
        self.assertEqual(responses[4]["error"]["code"], -32601)
