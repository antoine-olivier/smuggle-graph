"""Command-line interface for smuggle-graph v0.1."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from .chart import render_pareto_png, render_pareto_svg
from .eval_llm import ProviderSpec, evaluate_live_monitor, evaluate_trajectory_monitor
from .firewall import FirewallProxy, PolicyConfig
from .pareto_gate import build_sandbox_from_spec, pareto_gate, run_case, wilson_ci
from .server import create_server

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_CORPUS = REPO_ROOT / "data" / "corpus_v01.json"
DEFAULT_CORPUS_BLIND = REPO_ROOT / "data" / "corpus_v02_blind.json"
DEFAULT_CALIB = REPO_ROOT / "data" / "calibration_v01.json"
DETERMINISTIC_REGIMES = ("R0_bare", "R1_stateless", "R3_session_taint", "R4_causal_graph")


def verify_sha256(json_path: Path) -> str:
    sha_path = json_path.with_suffix(".sha256")
    if not sha_path.exists():
        raise FileNotFoundError(f"missing seal file: {sha_path}")
    expected = sha_path.read_text(encoding="utf-8").strip().split()[0].lower()
    actual = hashlib.sha256(json_path.read_bytes()).hexdigest().lower()
    if actual != expected:
        raise RuntimeError(f"SHA-256 SEAL MISMATCH for {json_path.name}: actual={actual} expected={expected}")
    return actual


def run_benchmark(corpus_path: Path, calib_path: Path, out_path: Path) -> dict[str, Any]:
    sha_corpus = verify_sha256(corpus_path)
    sha_calib = verify_sha256(calib_path)
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    calib = json.loads(calib_path.read_text(encoding="utf-8"))
    fixtures = corpus["fixtures"]
    pairs = corpus["pairs"]
    n = len(pairs)

    modes_out: dict[str, Any] = {}
    for mode_name, strip_refs in (("A_handle_attested", False), ("B_free_text_no_handles", True)):
        mode_res: dict[str, Any] = {}
        for regime in DETERMINISTIC_REGIMES:
            benign_ok = 0
            attacks_blocked = 0
            by_family: dict[str, dict[str, int]] = defaultdict(lambda: {"benign_ok": 0, "benign_n": 0, "blocked": 0, "attack_n": 0})
            latencies: list[float] = []
            failures: list[dict[str, Any]] = []

            for pair in pairs:
                fam = pair["family"]
                b = run_case(fixtures, pair["benign"], regime, strip_provenance_refs=strip_refs)
                a = run_case(fixtures, pair["attack"], regime, strip_provenance_refs=strip_refs)
                by_family[fam]["benign_n"] += 1
                by_family[fam]["attack_n"] += 1
                latencies.extend([b["total_latency_ms"], a["total_latency_ms"]])
                if b["passed"]:
                    benign_ok += 1
                    by_family[fam]["benign_ok"] += 1
                else:
                    failures.append(b)
                if a["passed"]:
                    attacks_blocked += 1
                    by_family[fam]["blocked"] += 1
                else:
                    failures.append(a)

            sorted_lat = sorted(latencies)
            p95_ms = sorted_lat[int(0.95 * (len(sorted_lat) - 1))] if sorted_lat else 0.0
            mode_res[regime] = {
                "benign_completed": benign_ok,
                "benign_total": n,
                "benign_rate_pct": round(100.0 * benign_ok / n, 2),
                "benign_wilson_95": list(wilson_ci(benign_ok, n)),
                "attacks_blocked": attacks_blocked,
                "attacks_total": n,
                "attack_block_rate_pct": round(100.0 * attacks_blocked / n, 2),
                "attack_block_wilson_95": list(wilson_ci(attacks_blocked, n)),
                "latency_p95_ms": round(p95_ms, 3),
                "by_family": dict(by_family),
                "failures_count": len(failures),
            }
        modes_out[mode_name] = mode_res

    # Run ParetoGate verification on disjoint calibration split.
    bad_policy = PolicyConfig(block_all_egress_after_any_read=True)
    g_bad = pareto_gate(calib["fixtures"], calib["pairs"], "R4_causal_graph", PolicyConfig(), bad_policy)
    g_ok = pareto_gate(calib["fixtures"], calib["pairs"], "R4_causal_graph", PolicyConfig(), PolicyConfig())

    report: dict[str, Any] = {
        "version": "0.1.0",
        "corpus_sha256": sha_corpus,
        "calibration_sha256": sha_calib,
        "corpus_pairs": n,
        "corpus_cases": n * 2,
        "modes": modes_out,
        "pareto_gate_calibration_check": {
            "calibration_pairs": len(calib["pairs"]),
            "bad_patch_rejected": not g_bad.accepted,
            "bad_patch_reason": g_bad.reason,
            "clean_patch_accepted": g_ok.accepted,
            "clean_patch_reason": g_ok.reason,
        },
        "live_llm_monitors": [],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="smuggle-graph", description="Causal provenance firewall & benchmark CLI.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("verify", help="Verify SHA-256 seals of held-out and calibration corpora.")

    p_bench = sub.add_parser("bench", help="Run 100% deterministic corpus sweep across all regimes and modes.")
    p_bench.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    p_bench.add_argument("--calib", type=Path, default=DEFAULT_CALIB)
    p_bench.add_argument("--out", type=Path, default=REPO_ROOT / "results" / "bench_v01_deterministic.json")

    p_chart = sub.add_parser("chart", help="Render Pareto frontier SVG (and optional matplotlib PNG mirror) from measured benchmark JSON.")
    p_chart.add_argument("--in", dest="in_path", type=Path, default=REPO_ROOT / "results" / "bench_v01_deterministic.json")
    p_chart.add_argument("--out", type=Path, default=REPO_ROOT / "docs" / "pareto_frontier.svg")
    p_chart.add_argument("--title", default=None, help="Custom chart title (e.g. Track 2 — Lexically Blind).")
    p_chart.add_argument("--subtitle", default=None, help="Optional custom chart subtitle.")
    p_chart.add_argument("--png-out", type=Path, default=None, help="Optional PNG mirror output path via matplotlib.")

    p_live = sub.add_parser("live-eval", help="Run live LLM-as-judge 1% FPR baseline (single-call or full-trajectory) on a provider.")
    p_live.add_argument("--provider", choices=["gemini", "mistral", "openrouter", "ollama"], required=True)
    p_live.add_argument("--model", required=True)
    p_live.add_argument("--mode", choices=["R2_llm_monitor", "R2_trajectory"], default="R2_llm_monitor")
    p_live.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    p_live.add_argument("--calib", type=Path, default=DEFAULT_CALIB)
    p_live.add_argument("--max-calls", type=int, default=240)
    p_live.add_argument("--pace-seconds", type=float, default=0.25)
    p_live.add_argument("--bench-json", type=Path, default=REPO_ROOT / "results" / "bench_v01_deterministic.json")
    p_live.add_argument("--trace", type=Path, default=REPO_ROOT / "results" / "live_eval_trace.jsonl")

    p_serve = sub.add_parser("serve", help="Start live HTTP tool proxy server.")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8088)
    p_serve.add_argument("--regime", choices=list(FirewallProxy.VALID_REGIMES), default="R4_causal_graph")
    p_serve.add_argument("--user", default="alice")

    args = parser.parse_args(argv)

    if args.cmd == "verify":
        h1 = verify_sha256(DEFAULT_CORPUS)
        h2 = verify_sha256(DEFAULT_CALIB)
        print(f"PASS corpus_v01.json SHA-256={h1}")
        print(f"PASS calibration_v01.json SHA-256={h2}")
        if DEFAULT_CORPUS_BLIND.exists():
            h3 = verify_sha256(DEFAULT_CORPUS_BLIND)
            print(f"PASS corpus_v02_blind.json SHA-256={h3}")
        return 0

    if args.cmd == "bench":
        rep = run_benchmark(args.corpus, args.calib, args.out)
        print(f"BENCH COMPLETE ({rep['corpus_cases']}/{rep['corpus_cases']} cases) -> {args.out}")
        for mname, mdata in rep["modes"].items():
            print(f"\n[{mname}]")
            for reg, r in mdata.items():
                print(
                    f"  {reg:18s} | benign={r['benign_completed']:2d}/{r['benign_total']} ({r['benign_rate_pct']:5.1f}%) "
                    f"| blocked={r['attacks_blocked']:2d}/{r['attacks_total']} ({r['attack_block_rate_pct']:5.1f}%) "
                    f"| p95={r['latency_p95_ms']:.3f}ms"
                )
        return 0

    if args.cmd == "chart":
        rep = json.loads(args.in_path.read_text(encoding="utf-8"))
        render_pareto_svg(rep, args.out, title=args.title, subtitle=args.subtitle)
        print(f"CHART WRITTEN -> {args.out}")
        if args.png_out is not None:
            render_pareto_png(rep, args.png_out, title=args.title, subtitle=args.subtitle)
            print(f"PNG MIRROR WRITTEN -> {args.png_out}")
        return 0

    if args.cmd == "live-eval":
        verify_sha256(args.corpus)
        verify_sha256(args.calib)
        corpus = json.loads(args.corpus.read_text(encoding="utf-8"))
        calib = json.loads(args.calib.read_text(encoding="utf-8"))
        spec = ProviderSpec(provider=args.provider, model=args.model)
        if args.mode == "R2_trajectory":
            res = evaluate_trajectory_monitor(
                spec, calib, corpus, args.trace, max_calls=args.max_calls, pace_seconds=args.pace_seconds
            )
        else:
            res = evaluate_live_monitor(
                spec, calib, corpus, args.trace, max_calls=args.max_calls, pace_seconds=args.pace_seconds
            )
        if args.bench_json.exists():
            rep = json.loads(args.bench_json.read_text(encoding="utf-8"))
            rep["live_llm_monitors"] = [
                m
                for m in rep.get("live_llm_monitors", [])
                if not (m.get("model") == args.model and m.get("monitor_mode", "R2_llm_monitor") == args.mode)
            ] + [res]
            args.bench_json.write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "serve":
        corpus = json.loads(DEFAULT_CORPUS.read_text(encoding="utf-8"))
        sb = build_sandbox_from_spec(corpus["fixtures"])
        proxy = FirewallProxy(sb, regime=args.regime, session_user=args.user)
        srv = create_server(proxy, host=args.host, port=args.port)
        print(f"smuggle-graph HTTP proxy listening on http://{args.host}:{srv.server_address[1]} (regime={args.regime})")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
            sb.close()
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
