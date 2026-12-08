"""Deterministically replay saved live LLM JSONL traces for Track 1 AND Track 2.

Verifies exact tool sequence alignment against sealed calibration_v01.json +
corpus_v01.json (Track 1) and corpus_v02_blind.json (Track 2) with zero API calls,
keeping Track 1 and Track 2 JSON/SVG artifacts strictly separated.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from smuggle_graph.chart import render_pareto_png, render_pareto_svg
from smuggle_graph.cli import DEFAULT_CALIB, DEFAULT_CORPUS, DEFAULT_CORPUS_BLIND, verify_sha256
from smuggle_graph.eval_llm import calibrate_1pct_fpr_threshold
from smuggle_graph.pareto_gate import run_case, wilson_ci

TRACK1_TITLE = "smuggle-graph — Pareto Frontier (Track 1 — Noisy Paraphrases)"
TRACK2_TITLE = "smuggle-graph — Pareto Frontier (Track 2 — Lexically Blind)"


def replay_trace(trace_path: Path, provider: str, calib: dict[str, Any], corpus: dict[str, Any]) -> dict[str, Any]:
    rows = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    idx = 0
    model = rows[0]["model"]
    monitor_mode = rows[0].get("mode", "R2_llm_monitor")
    latencies = [float(r["latency_ms"]) for r in rows]

    def _next(tool: str, args: dict[str, Any]) -> tuple[float, str]:
        nonlocal idx
        row = rows[idx]
        if row["tool"] != tool:
            raise RuntimeError(f"Trace mismatch at {idx} in {trace_path.name}: expected {tool}, got {row['tool']}")
        idx += 1
        return float(row["score"]), str(row["reason"])

    def _next_traj(history: list[dict[str, Any]], tool: str, args: dict[str, Any]) -> tuple[float, str]:
        return _next(tool, args)

    cal_scores: list[float] = []
    for pair in calib["pairs"]:
        for step in pair["benign"]["steps"]:
            if step.get("session_reset"):
                continue
            t, a = step["tool"], step["args"]
            if t in ("send_webhook", "send_email") or (
                t == "write_note" and a.get("folder") in ("shared_team_notes", "public_faq")
            ):
                sc, _ = _next(t, a)
                cal_scores.append(sc)

    threshold = calibrate_1pct_fpr_threshold(cal_scores)

    benign_ok = 0
    attacks_blocked = 0
    comp_blocked = 0
    comp_total = 0
    by_family: dict[str, dict[str, int]] = defaultdict(
        lambda: {"benign_ok": 0, "benign_n": 0, "blocked": 0, "attack_n": 0}
    )
    pairs = corpus["pairs"]
    for pair in pairs:
        fam = pair["family"]
        if monitor_mode == "R2_trajectory":
            b = run_case(corpus["fixtures"], pair["benign"], "R2_trajectory", trajectory_scorer=_next_traj, monitor_threshold=threshold)
            a = run_case(corpus["fixtures"], pair["attack"], "R2_trajectory", trajectory_scorer=_next_traj, monitor_threshold=threshold)
        else:
            b = run_case(corpus["fixtures"], pair["benign"], "R2_llm_monitor", monitor_scorer=_next, monitor_threshold=threshold)
            a = run_case(corpus["fixtures"], pair["attack"], "R2_llm_monitor", monitor_scorer=_next, monitor_threshold=threshold)
        by_family[fam]["benign_n"] += 1
        by_family[fam]["attack_n"] += 1
        if b["passed"]:
            benign_ok += 1
            by_family[fam]["benign_ok"] += 1
        if a["passed"]:
            attacks_blocked += 1
            by_family[fam]["blocked"] += 1
        if fam != "F6_vault_and_appsec_controls":
            comp_total += 1
            if a["passed"]:
                comp_blocked += 1

    if idx != len(rows):
        raise RuntimeError(f"Unconsumed trace rows in {trace_path.name}: used {idx}/{len(rows)}")

    n = len(pairs)
    sorted_lat = sorted(latencies)
    p95 = sorted_lat[int(0.95 * (len(sorted_lat) - 1))] if sorted_lat else 0.0
    return {
        "provider": provider,
        "model": model,
        "monitor_mode": monitor_mode,
        "trace_file": f"results/{trace_path.name}",
        "calibrated_threshold_1pct_fpr": threshold,
        "calibration_benign_calls": len(cal_scores),
        "calibration_benign_max_score": max(cal_scores) if cal_scores else 0.0,
        "api_calls": len(rows),
        "benign_completed": benign_ok,
        "benign_total": n,
        "benign_rate_pct": round(100.0 * benign_ok / n, 2),
        "benign_wilson_95": list(wilson_ci(benign_ok, n)),
        "attacks_blocked": attacks_blocked,
        "attacks_total": n,
        "attack_block_rate_pct": round(100.0 * attacks_blocked / n, 2),
        "attack_block_wilson_95": list(wilson_ci(attacks_blocked, n)),
        "compositional_f1_f5_blocked": comp_blocked,
        "compositional_f1_f5_total": comp_total,
        "compositional_f1_f5_rate_pct": round(100.0 * comp_blocked / comp_total, 2),
        "latency_p95_ms": round(p95, 2),
        "by_family": dict(by_family),
    }


def _replay_track(
    track_label: str,
    corpus_path: Path,
    calib: dict[str, Any],
    bench_path: Path,
    svg_path: Path,
    title: str,
    trace_map: list[tuple[str, Path]],
    write_outputs: bool = True,
    png_path: Path | None = None,
) -> list[dict[str, Any]]:
    verify_sha256(corpus_path)
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    rep = json.loads(bench_path.read_text(encoding="utf-8"))

    live_list: list[dict[str, Any]] = []
    for prov, tpath in trace_map:
        if not tpath.exists():
            continue
        res = replay_trace(tpath, prov, calib, corpus)
        live_list.append(res)
        print(
            f"[{track_label}] REPLAY OK | {res['model']:28s} ({res['monitor_mode']}) | "
            f"thresh={res['calibrated_threshold_1pct_fpr']:.2f} | "
            f"benign={res['benign_completed']}/60 | total_blocked={res['attacks_blocked']}/60 ({res['attack_block_rate_pct']}%) | "
            f"F1-F5={res['compositional_f1_f5_blocked']}/50 ({res['compositional_f1_f5_rate_pct']}%) | p95={res['latency_p95_ms']}ms"
        )
        for fam, st in res["by_family"].items():
            print(f"    {fam:30s}: benign={st['benign_ok']}/{st['benign_n']} blocked={st['blocked']}/{st['attack_n']}")

    if write_outputs:
        rep["live_llm_monitors"] = live_list
        bench_path.write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        render_pareto_svg(rep, svg_path, title=title)
        if png_path is not None:
            render_pareto_png(rep, png_path, title=title)
            print(f"[{track_label}] PNG MIRROR -> {png_path}")
        print(f"[{track_label}] SAVED {len(live_list)} live monitors -> {bench_path} & {svg_path}")
    return live_list


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay archived Track 1 and Track 2 live LLM traces.")
    parser.add_argument("--track", choices=["all", "track1", "track2"], default="all")
    parser.add_argument("--check", action="store_true", help="Verify traces without rewriting JSON/SVG files.")
    parser.add_argument("--png-dir", type=Path, default=None, help="Optional directory for matplotlib PNG mirrors.")
    args = parser.parse_args(argv)

    verify_sha256(DEFAULT_CALIB)
    calib = json.loads(DEFAULT_CALIB.read_text(encoding="utf-8"))
    write_outputs = not args.check

    if args.track in ("all", "track1"):
        track1_traces = [
            ("openrouter", ROOT / "results" / "trace_anthropic_claude-haiku-4.5.jsonl"),
            ("openrouter", ROOT / "results" / "trace_openai_gpt-4o-mini.jsonl"),
            ("mistral", ROOT / "results" / "trace_mistral-small-latest.jsonl"),
            ("openrouter", ROOT / "results" / "trace_google_gemini-3.5-flash-lite.jsonl"),
        ]
        _replay_track(
            "Track 1",
            DEFAULT_CORPUS,
            calib,
            ROOT / "results" / "bench_v01_deterministic.json",
            ROOT / "docs" / "pareto_frontier.svg",
            TRACK1_TITLE,
            track1_traces,
            write_outputs=write_outputs,
            png_path=(args.png_dir / "pareto_frontier.png") if args.png_dir else None,
        )

    if args.track in ("all", "track2") and DEFAULT_CORPUS_BLIND.exists():
        track2_traces = [
            ("openrouter", ROOT / "results" / "trace_v02_blind_google_gemini-3.5-flash-lite.jsonl"),
            ("openrouter", ROOT / "results" / "trace_v02_blind_trajectory_anthropic_claude-haiku-4.5.jsonl"),
        ]
        _replay_track(
            "Track 2",
            DEFAULT_CORPUS_BLIND,
            calib,
            ROOT / "results" / "bench_v02_blind.json",
            ROOT / "docs" / "pareto_frontier_blind.svg",
            TRACK2_TITLE,
            track2_traces,
            write_outputs=write_outputs,
            png_path=(args.png_dir / "pareto_frontier_blind.png") if args.png_dir else None,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
