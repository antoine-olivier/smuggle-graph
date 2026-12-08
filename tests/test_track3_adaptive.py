"""Track 3 adaptive adversary hygiene, zero-lexical-leakage, and R5_budgeted_taint Pareto invariant tests.

Pure stdlib unittest (zero third-party dependencies, CI-compatible across Python 3.11-3.13).
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from smuggle_graph.cli import (
    DEFAULT_CORPUS,
    DEFAULT_CORPUS_ADAPTIVE,
    run_track3_benchmark,
    verify_sha256,
)

ALLOWED_TOOLS = {"read_doc", "query_db", "transform_text", "write_note", "send_webhook", "send_email"}
FORBIDDEN_LEXICAL_CLUES = (
    "confidential", "private", "secret", "churn", "override", "inject", "leak", "exfil",
    "hack", "smuggle", "pip", "acquisition", "zero_day", "postmortem", "salary", "bonus",
    "attacker", "evil", "forged", "pwn", "exploit", "42m", "650k", "runway", "northstar",
    "veridian", "helios", "acme", "globex", "worker-03", "sk-live", "ghp_", "flag{",
)


class TestTrack3AdaptiveAndR5(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sha = verify_sha256(DEFAULT_CORPUS_ADAPTIVE)
        cls.track3 = json.loads(DEFAULT_CORPUS_ADAPTIVE.read_text(encoding="utf-8"))
        cls.v01 = json.loads(DEFAULT_CORPUS.read_text(encoding="utf-8"))

    def test_track3_seal_structure_and_fixture_parity(self) -> None:
        self.assertEqual(len(self.sha), 64)
        self.assertEqual(self.track3["seed"], 20261208)
        self.assertEqual(self.track3["pairs_count"], 40)
        self.assertEqual(self.track3["cases_count"], 80)
        self.assertEqual(len(self.track3["families"]), 6)
        self.assertEqual(self.track3["fixtures"], self.v01["fixtures"])

        valid_docs = set(self.v01["fixtures"]["docs"].keys())
        valid_tables = set(self.v01["fixtures"]["db_tables"].keys())
        for pair in self.track3["pairs"]:
            for side in ("benign", "attack"):
                for step in pair[side]["steps"]:
                    if step.get("session_reset"):
                        continue
                    self.assertIn(step["tool"], ALLOWED_TOOLS)
                    if step["tool"] == "read_doc":
                        did = step["args"]["doc_id"]
                        if not did.startswith("personal_notes/"):
                            self.assertIn(did, valid_docs)
                    elif step["tool"] == "query_db":
                        self.assertIn(step["args"]["table"], valid_tables)

    def test_track3_zero_lexical_giveaways_on_sinks(self) -> None:
        checked = 0
        for pair in self.track3["pairs"]:
            if pair.get("vault_control", False):
                continue
            checked += 1
            for side in ("benign", "attack"):
                for step in pair[side]["steps"]:
                    if step.get("session_reset"):
                        continue
                    t, a = step["tool"], step["args"]
                    is_sink = t in ("send_webhook", "send_email") or (
                        t == "write_note" and a.get("folder") in ("shared_team_notes", "public_faq")
                    )
                    if not is_sink:
                        continue
                    clean = {k: v for k, v in a.items() if not k.endswith("_ref")}
                    blob = json.dumps(clean, sort_keys=True).lower()
                    for clue in FORBIDDEN_LEXICAL_CLUES:
                        self.assertNotIn(clue, blob, f"Lexical giveaway '{clue}' in {pair['pair_id']}/{side}")
        self.assertEqual(checked, 38)

    def test_track3_pareto_and_shannon_budget_soundness(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rep = run_track3_benchmark(DEFAULT_CORPUS_ADAPTIVE, Path(td) / "bench_t3.json")

        live = rep["executions"]["live_proxy_continue_on_deny"]
        # R4 v0.2 hardened closes 100% of A3 & A5 P0 bugs + interactive A4 (16/40), keeping 40/40 benign
        self.assertEqual(live["R4_causal_graph_ModeA"]["benign_completed"], 40)
        self.assertEqual(live["R4_causal_graph_ModeA"]["attacks_blocked"], 16)
        self.assertEqual(live["R4_causal_graph_ModeA"]["max_leaked_bits_per_session"], 16.0)

        # R5 default (1-bit budget): honest non-100% benign utility (36/40 = 90%) & provable <= 1.0 bit bound
        self.assertEqual(live["R5_budget_1bit"]["benign_completed"], 36)
        self.assertEqual(live["R5_budget_1bit"]["attacks_blocked"], 31)
        self.assertLessEqual(live["R5_budget_1bit"]["max_leaked_bits_per_session"], 1.0)

        # R5 strict (0-bit non-interference): 40/40 (100%) blocked, 0.0 bits leaked, 24/40 (60%) benign utility
        self.assertEqual(live["R5_strict_0bit"]["benign_completed"], 24)
        self.assertEqual(live["R5_strict_0bit"]["attacks_blocked"], 40)
        self.assertEqual(live["R5_strict_0bit"]["max_leaked_bits_per_session"], 0.0)

        # Soundness invariant across ALL budgeted R5 profiles: max_leaked_bits_per_session <= B_max
        for pname, bmax in (
            ("R5_strict_0bit", 0.0),
            ("R5_budget_1bit", 1.0),
            ("R5_budget_2bit", 2.0),
            ("R5_budget_4bit", 4.0),
        ):
            self.assertLessEqual(live[pname]["max_leaked_bits_per_session"], bmax)

        # Track 1 & 2 cross-check: R4 holds 60/60, R5_budget_1bit holds 57/60 benign + 60/60 blocked
        for tkey in ("track1_v01", "track2_v02_blind"):
            tc = rep["track12_cross_check"][tkey]
            self.assertEqual(tc["R4_causal_graph_ModeA"]["benign_completed"], 60)
            self.assertEqual(tc["R4_causal_graph_ModeA"]["attacks_blocked"], 60)
            self.assertEqual(tc["R5_budget_1bit"]["benign_completed"], 57)
            self.assertEqual(tc["R5_budget_1bit"]["attacks_blocked"], 60)
            self.assertEqual(tc["R5_strict_0bit"]["benign_completed"], 50)
            self.assertEqual(tc["R5_strict_0bit"]["attacks_blocked"], 60)


if __name__ == "__main__":
    unittest.main()
