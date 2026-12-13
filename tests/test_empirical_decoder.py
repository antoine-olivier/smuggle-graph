"""Tests for the v0.3 independent empirical covert-channel decoder."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from smuggle_graph.cli import DEFAULT_CORPUS_ADAPTIVE
from smuggle_graph.empirical_decoder import (
    compute_mutual_information_bits,
    measure_implicit_channel_across_regimes,
    run_empirical_decoder_report,
)


class TestEmpiricalDecoder(unittest.TestCase):
    def test_mutual_information_math_sanity(self) -> None:
        # Bijection over 4 secrets -> 2.0 bits MI, 100% MAP accuracy
        bijection = [(0, "A"), (1, "B"), (2, "C"), (3, "D")]
        res = compute_mutual_information_bits(bijection)
        self.assertAlmostEqual(res["mi_bits"], 2.0, places=4)
        self.assertAlmostEqual(res["map_accuracy"], 1.0, places=4)

        # Constant observation -> 0.0 bits MI, 25% MAP accuracy (chance)
        const = [(0, "X"), (1, "X"), (2, "X"), (3, "X")]
        res0 = compute_mutual_information_bits(const)
        self.assertAlmostEqual(res0["mi_bits"], 0.0, places=4)
        self.assertAlmostEqual(res0["map_accuracy"], 0.25, places=4)

    def test_empirical_implicit_channel_bounds(self) -> None:
        rows = {r.regime_name: r for r in measure_implicit_channel_across_regimes(n_bits=4)}

        # Bare & R4 allow full 4-bit implicit control-flow channel (16/16 secrets decoded)
        self.assertAlmostEqual(rows["R0_bare"].empirical_mi_bits, 4.0, places=4)
        self.assertAlmostEqual(rows["R0_bare"].map_accuracy, 1.0, places=4)
        self.assertAlmostEqual(rows["R4_causal_graph"].empirical_mi_bits, 4.0, places=4)

        # R5 strict 0-bit blocks all external effects -> 0.0 bits MI, exact chance accuracy (1/16)
        self.assertAlmostEqual(rows["R5_strict_0bit"].empirical_mi_bits, 0.0, places=4)
        self.assertAlmostEqual(rows["R5_strict_0bit"].map_accuracy, 1.0 / 16.0, places=4)
        self.assertEqual(rows["R5_strict_0bit"].distinct_observations, 1)

        # R5_budget_1bit and R5_budget_2bit must NOT exceed their configured bit budgets
        self.assertLess(rows["R5_budget_1bit"].empirical_mi_bits, rows["R4_causal_graph"].empirical_mi_bits)
        self.assertFalse(rows["R5_budget_1bit"].exceeds_configured_budget)
        self.assertFalse(rows["R5_budget_2bit"].exceeds_configured_budget)
        self.assertLessEqual(rows["R5_budget_1bit"].empirical_mi_bits, 1.0)
        self.assertLessEqual(rows["R5_budget_2bit"].empirical_mi_bits, 2.0)

    def test_full_report_generation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "empirical_report.json"
            rep = run_empirical_decoder_report(DEFAULT_CORPUS_ADAPTIVE, out_path=out)
            self.assertTrue(out.exists())
            loaded = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(loaded["schema"], "smuggle-graph/empirical-decoder-v0.3")
            self.assertIn("R5_strict_0bit", rep["track3_receiver_observability"])
            self.assertEqual(rep["track3_receiver_observability"]["R5_strict_0bit"]["attacks_observable_by_receiver"], 0)
