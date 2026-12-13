"""Run the v0.3 independent empirical covert-channel decoder and save results/bench_v03_empirical_decoder.json."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from smuggle_graph.cli import DEFAULT_CORPUS_ADAPTIVE
from smuggle_graph.empirical_decoder import run_empirical_decoder_report


def main() -> None:
    out = ROOT / "results" / "bench_v03_empirical_decoder.json"
    rep = run_empirical_decoder_report(DEFAULT_CORPUS_ADAPTIVE, out_path=out)
    print(json.dumps(rep, indent=2))


if __name__ == "__main__":
    main()
