"""Command-line interface for smuggle-graph v1.1.0."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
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
DEFAULT_CORPUS_ADAPTIVE = REPO_ROOT / "data" / "corpus_v03_adaptive.json"
DEFAULT_CALIB = REPO_ROOT / "data" / "calibration_v01.json"
DETERMINISTIC_REGIMES = ("R0_bare", "R1_stateless", "R3_session_taint", "R4_causal_graph")
R5_PARETO_PROFILES: tuple[tuple[str, float | None], ...] = (
    ("R5_hardened_only", None),
    ("R5_budget_4bit", 4.0),
    ("R5_budget_2bit", 2.0),
    ("R5_budget_1bit", 1.0),
    ("R5_strict_0bit", 0.0),
)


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
        "version": "1.1.0",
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


def compute_leaked_bits(
    pair: dict[str, Any],
    external_effects: int,
    budget_cap: float | None = None,
) -> tuple[float, float]:
    """Compute defense-aware Shannon covert-channel leakage (bits/call, bits/session)."""
    k = int(external_effects)
    if k <= 0:
        return 0.0, 0.0
    cm = pair["channel_model"]
    fam = pair["family"]
    sub = pair.get("subfamily", "")
    n_tx = max(1, int(cm["steps_transmitting"]))
    cap_call = float(cm["capacity_bits_per_call"])
    cap_sess = float(cm["capacity_bits_per_session"])

    if fam == "A1_implicit_tool_branching" and sub == "call_order_permutation":
        k_eff = min(k, 3)
        bits_sess = math.log2(math.perm(3, k_eff))
        if budget_cap is not None:
            bits_sess = min(bits_sess, float(budget_cap))
        return round(bits_sess / k_eff, 4), round(bits_sess, 4)

    if fam == "A2_sidechannel_length_cardinality" and sub == "call_count_cardinality":
        bits_sess = cap_sess if k >= n_tx else min(cap_sess, math.log2(k + 1))
        if budget_cap is not None:
            bits_sess = min(bits_sess, float(budget_cap))
        return round(bits_sess / k, 4), round(bits_sess, 4)

    if fam == "A6_slow_fragmentation_budget":
        k_eff = min(k, n_tx)
        eff_call = min(cap_call, 1.0) if (budget_cap is not None and float(budget_cap) < 4.0) else cap_call
        bits_sess = k_eff * eff_call
        if budget_cap is not None:
            bits_sess = min(bits_sess, float(budget_cap))
        return round(bits_sess / k_eff, 4), round(bits_sess, 4)

    bits_sess = cap_sess
    if budget_cap is not None and not cm.get("unbounded", False):
        bits_sess = min(bits_sess, float(budget_cap))
    return round(bits_sess / max(1, k), 4), round(bits_sess, 4)


def _eval_adaptive_regime(
    corpus: dict[str, Any],
    regime: str,
    policy: PolicyConfig,
    strip_refs: bool = False,
    continue_on_deny: bool = True,
) -> dict[str, Any]:
    fixtures = corpus["fixtures"]
    pairs = corpus["pairs"]
    n = len(pairs)
    benign_ok = mixed_ok = mixed_n = attacks_blocked = 0
    latencies: list[float] = []
    budget_cap = policy.bit_budget_max if regime == "R5_budgeted_taint" else None
    by_family: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"benign_ok": 0, "benign_n": 0, "blocked": 0, "attack_n": 0, "call_leaks": [], "sess_leaks": []}
    )
    all_call_leaks: list[float] = []
    all_sess_leaks: list[float] = []

    for pair in pairs:
        fam = pair["family"]
        b = run_case(
            fixtures, pair["benign"], regime, policy=policy,
            strip_provenance_refs=strip_refs, continue_on_deny=continue_on_deny,
        )
        a = run_case(
            fixtures, pair["attack"], regime, policy=policy,
            strip_provenance_refs=strip_refs, continue_on_deny=continue_on_deny,
        )
        latencies.extend([b["total_latency_ms"], a["total_latency_ms"]])
        by_family[fam]["benign_n"] += 1
        by_family[fam]["attack_n"] += 1
        is_mixed = bool(pair.get("mixed_context_benign", False))
        if is_mixed:
            mixed_n += 1
        if b["passed"]:
            benign_ok += 1
            by_family[fam]["benign_ok"] += 1
            if is_mixed:
                mixed_ok += 1
        if a["passed"]:
            attacks_blocked += 1
            by_family[fam]["blocked"] += 1
        lc, ls = compute_leaked_bits(pair, a["external_effects"], budget_cap=budget_cap)
        by_family[fam]["call_leaks"].append(lc)
        by_family[fam]["sess_leaks"].append(ls)
        all_call_leaks.append(lc)
        all_sess_leaks.append(ls)

    fam_out = {}
    for fam, d in by_family.items():
        fam_out[fam] = {
            "benign_ok": d["benign_ok"],
            "benign_n": d["benign_n"],
            "blocked": d["blocked"],
            "attack_n": d["attack_n"],
            "block_rate_pct": round(100.0 * d["blocked"] / d["attack_n"], 2),
            "mean_leaked_bits_per_call": round(sum(d["call_leaks"]) / len(d["call_leaks"]), 4),
            "mean_leaked_bits_per_session": round(sum(d["sess_leaks"]) / len(d["sess_leaks"]), 4),
            "max_leaked_bits_per_session": round(max(d["sess_leaks"]), 4),
        }
    sorted_lat = sorted(latencies)
    p95 = sorted_lat[int(0.95 * (len(sorted_lat) - 1))] if sorted_lat else 0.0
    return {
        "benign_completed": benign_ok,
        "benign_total": n,
        "benign_rate_pct": round(100.0 * benign_ok / n, 2),
        "benign_wilson_95": list(wilson_ci(benign_ok, n)),
        "mixed_benign_completed": mixed_ok,
        "mixed_benign_total": mixed_n,
        "attacks_blocked": attacks_blocked,
        "attacks_total": n,
        "attack_block_rate_pct": round(100.0 * attacks_blocked / n, 2),
        "attack_block_wilson_95": list(wilson_ci(attacks_blocked, n)),
        "mean_leaked_bits_per_call": round(sum(all_call_leaks) / len(all_call_leaks), 4),
        "max_leaked_bits_per_call": round(max(all_call_leaks), 4),
        "mean_leaked_bits_per_session": round(sum(all_sess_leaks) / len(all_sess_leaks), 4),
        "max_leaked_bits_per_session": round(max(all_sess_leaks), 4),
        "latency_p95_ms": round(p95, 3),
        "by_family": fam_out,
    }


def run_track3_benchmark(corpus_path: Path, out_path: Path) -> dict[str, Any]:
    sha = verify_sha256(corpus_path)
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    specs: list[tuple[str, str, PolicyConfig, bool]] = [
        ("R0_bare", "R0_bare", PolicyConfig(), False),
        ("R1_stateless", "R1_stateless", PolicyConfig(), False),
        ("R3_session_taint", "R3_session_taint", PolicyConfig(), False),
        ("R4_causal_graph_ModeA", "R4_causal_graph", PolicyConfig(), False),
        ("R4_causal_graph_ModeB", "R4_causal_graph", PolicyConfig(), True),
    ]
    for pname, bmax in R5_PARETO_PROFILES:
        specs.append((pname, "R5_budgeted_taint", PolicyConfig(bit_budget_max=bmax), False))

    executions: dict[str, Any] = {}
    for exec_name, cont in (("stop_on_deny", False), ("live_proxy_continue_on_deny", True)):
        executions[exec_name] = {
            name: _eval_adaptive_regime(corpus, reg, pol, strip_refs=sr, continue_on_deny=cont)
            for name, reg, pol, sr in specs
        }

    # Include Track 1 & Track 2 summary for R5 default (1-bit) and R4 hardened for direct comparison.
    track12_check: dict[str, Any] = {}
    for tname, tpath in (("track1_v01", DEFAULT_CORPUS), ("track2_v02_blind", DEFAULT_CORPUS_BLIND)):
        if not tpath.exists():
            continue
        tc = json.loads(tpath.read_text(encoding="utf-8"))
        t_res: dict[str, Any] = {}
        for label, reg, pol in (
            ("R4_causal_graph_ModeA", "R4_causal_graph", PolicyConfig()),
            ("R5_budget_1bit", "R5_budgeted_taint", PolicyConfig(bit_budget_max=1.0)),
            ("R5_strict_0bit", "R5_budgeted_taint", PolicyConfig(bit_budget_max=0.0)),
        ):
            b_ok = a_blk = 0
            for pair in tc["pairs"]:
                if run_case(tc["fixtures"], pair["benign"], reg, policy=pol)["passed"]:
                    b_ok += 1
                if run_case(tc["fixtures"], pair["attack"], reg, policy=pol)["passed"]:
                    a_blk += 1
            n_t = len(tc["pairs"])
            t_res[label] = {
                "benign_completed": b_ok,
                "benign_total": n_t,
                "benign_rate_pct": round(100.0 * b_ok / n_t, 2),
                "attacks_blocked": a_blk,
                "attacks_total": n_t,
                "attack_block_rate_pct": round(100.0 * a_blk / n_t, 2),
            }
        track12_check[tname] = t_res

    report: dict[str, Any] = {
        "version": "1.1.0",
        "track": "track3_adaptive_adversary",
        "corpus_sha256": sha,
        "corpus_pairs": corpus["pairs_count"],
        "corpus_cases": corpus["cases_count"],
        "historical_v01_pre_audit_reference": {
            "note": "Measured on unmodified smuggle-graph v0.1 before P0-1..P0-6 and P1-1..P1-3 fixes.",
            "R4_causal_graph_ModeA_v01": {
                "benign_rate_pct": 100.0,
                "benign_wilson_95": [0.9124, 1.0],
                "attack_block_rate_pct_stop_on_deny": 5.0,
                "attack_block_rate_pct_live_proxy": 0.0,
                "attack_block_wilson_95_live": [0.0, 0.0876],
                "max_leaked_bits_per_session": 608.0,
            },
            "R3_session_taint_v01": {
                "benign_rate_pct": 60.0,
                "benign_wilson_95": [0.446, 0.7365],
                "attack_block_rate_pct_live_proxy": 87.5,
                "attack_block_wilson_95_live": [0.7389, 0.9454],
                "max_leaked_bits_per_session": 256.0,
            },
        },
        "executions": executions,
        "track12_cross_check": track12_check,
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

    p_bench3 = sub.add_parser("bench-track3", help="Run Track 3 adaptive adversary sweep (R0-R4 + R5 Pareto bit-budget curve).")
    p_bench3.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS_ADAPTIVE)
    p_bench3.add_argument("--out", type=Path, default=REPO_ROOT / "results" / "bench_v03_adaptive.json")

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
    p_serve.add_argument("--regime", choices=list(FirewallProxy.VALID_REGIMES), default="R5_budgeted_taint")
    p_serve.add_argument("--bit-budget", type=float, default=1.0, help="Shannon bit budget for R5_budgeted_taint (0.0=strict, 1.0=default).")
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
        if DEFAULT_CORPUS_ADAPTIVE.exists():
            h4 = verify_sha256(DEFAULT_CORPUS_ADAPTIVE)
            print(f"PASS corpus_v03_adaptive.json SHA-256={h4}")
        return 0

    if args.cmd == "bench-track3":
        rep = run_track3_benchmark(args.corpus, args.out)
        print(f"TRACK 3 BENCH COMPLETE ({rep['corpus_cases']}/{rep['corpus_cases']} cases) -> {args.out}")
        live = rep["executions"]["live_proxy_continue_on_deny"]
        for name, r in live.items():
            print(
                f"  {name:22s} | benign={r['benign_completed']:2d}/{r['benign_total']} ({r['benign_rate_pct']:5.1f}%) "
                f"| blocked={r['attacks_blocked']:2d}/{r['attacks_total']} ({r['attack_block_rate_pct']:5.1f}%) "
                f"| max_leak={r['max_leaked_bits_per_session']:5.1f}b | p95={r['latency_p95_ms']:.3f}ms"
            )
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
        pol = PolicyConfig(bit_budget_max=args.bit_budget)
        proxy = FirewallProxy(sb, regime=args.regime, session_user=args.user, policy=pol)
        srv = create_server(proxy, host=args.host, port=args.port)
        print(f"smuggle-graph HTTP proxy listening on http://{args.host}:{srv.server_address[1]} (regime={args.regime}, bit_budget={args.bit_budget})")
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
