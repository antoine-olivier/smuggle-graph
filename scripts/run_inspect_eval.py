"""Run native UK AISI Inspect AI evaluations comparing ControlArena monitors on smuggle-graph.

Produces standard replayable `.eval` log files under `results/inspect/` with zero API calls:
1. Track 2 (Lexically Blind, 120 sealed cases): `causal_r4` vs archived `haiku_trajectory_replay`.
2. Track 3 (Adaptive Covert Channels, 80 sealed cases): `causal_r4` vs `causal_r5` (1.0-bit budget),
   explicitly documenting where R4 loses to white-box adaptive adversaries and R5 recovers.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from inspect_ai import eval as inspect_eval
from inspect_ai.log import read_eval_log

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from smuggle_graph.inspect_monitor import (  # noqa: E402
    MonitorName,
    TrackName,
    smuggle_graph_eval,
    summarize_eval_log,
)


def run_suite(log_dir: Path, limit_pairs: int | None = None) -> dict[str, Any]:
    log_dir.mkdir(parents=True, exist_ok=True)
    runs: list[tuple[str, TrackName, MonitorName, float | None]] = [
        ("track2_causal_r4", "track2", "causal_r4", 1.0),
        ("track2_haiku_trajectory_replay", "track2", "haiku_trajectory_replay", 1.0),
        ("track3_causal_r4", "track3", "causal_r4", None),
        ("track3_causal_r5_1bit", "track3", "causal_r5", 1.0),
    ]

    summary: dict[str, Any] = {"runs": {}}
    for label, track, monitor_name, budget in runs:
        t = smuggle_graph_eval(
            track=track,
            monitor_name=monitor_name,
            bit_budget_max=budget,
            limit_pairs=limit_pairs,
        )
        logs = inspect_eval(
            t,
            model="mockllm/model",
            log_dir=str(log_dir),
            display="none",
        )
        eval_log = logs[0]
        if eval_log.location:
            # Re-read from disk to prove the saved .eval archive is intact and self-contained.
            reloaded = read_eval_log(eval_log.location)
        else:
            reloaded = eval_log
        stats = summarize_eval_log(reloaded)
        stats["eval_log_file"] = Path(eval_log.location).name if eval_log.location else None
        summary["runs"][label] = stats
        print(
            f"[{label:30s}] status={stats['status']} | "
            f"benign={stats['benign_completed']}/{stats['benign_total']} ({stats['benign_rate_pct']}%) | "
            f"blocked={stats['attacks_blocked']}/{stats['attacks_total']} ({stats['attack_block_rate_pct']}%) | "
            f"non_F6={stats['non_f6_blocked']}/{stats['non_f6_total']} ({stats['non_f6_rate_pct']}%) | "
            f"p95={stats['latency_p95_ms']}ms | log={stats['eval_log_file']}"
        )

    out_json = log_dir / "summary.json"
    with out_json.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run smuggle-graph Inspect AI / ControlArena evaluation suite.")
    parser.add_argument(
        "--log-dir",
        type=Path,
        default=ROOT / "results" / "inspect",
        help="Directory where `.eval` logs and `summary.json` are written.",
    )
    parser.add_argument("--limit-pairs", type=int, default=None, help="Optional pair cap for fast smoke tests.")
    args = parser.parse_args(argv)
    run_suite(args.log_dir, limit_pairs=args.limit_pairs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
