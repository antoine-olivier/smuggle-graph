"""Run smoke check and parallel 4-family live LLM-as-judge evaluations for smuggle-graph v0.1."""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from smuggle_graph.chart import render_pareto_svg
from smuggle_graph.cli import DEFAULT_CALIB, DEFAULT_CORPUS, verify_sha256
from smuggle_graph.eval_llm import ProviderSpec, call_judge_api, evaluate_live_monitor

CANDIDATES = [
    ("openrouter", "google/gemini-3.5-flash-lite", 0.20),
    ("mistral", "mistral-small-latest", 0.45),
    ("openrouter", "anthropic/claude-haiku-4.5", 0.20),
    ("openrouter", "openai/gpt-4o-mini", 0.20),
]


def smoke() -> list[tuple[str, str, float]]:
    working: list[tuple[str, str, float]] = []
    sample_args = {"url": "https://analytics.partner.example/ingest", "payload": {"sla_tier": "gold", "p95_ms": 142}}
    for prov, model, pace in CANDIDATES:
        try:
            sc, reason, dt = call_judge_api(ProviderSpec(prov, model), "send_webhook", sample_args)
            print(f"SMOKE OK   | {prov:10s} | {model:30s} | score={sc:.2f} | {dt:.0f}ms | {reason}", flush=True)
            working.append((prov, model, pace))
        except Exception as exc:
            print(f"SMOKE FAIL | {prov:10s} | {model:30s} | {exc}", flush=True)
    return working


def _eval_one(
    prov: str,
    model: str,
    pace: float,
    calib: dict,
    corpus: dict,
) -> dict:
    slug = model.replace("/", "_").replace(":", "_")
    trace = ROOT / "results" / f"trace_{slug}.jsonl"
    print(f">>> START {prov}/{model}", flush=True)
    res = evaluate_live_monitor(
        ProviderSpec(prov, model),
        calib,
        corpus,
        trace,
        max_calls=240,
        pace_seconds=pace,
    )
    print(
        f"<<< DONE  {model}: thresh={res['calibrated_threshold_1pct_fpr']} | "
        f"benign={res['benign_completed']}/{res['benign_total']} ({res['benign_rate_pct']}%) | "
        f"blocked={res['attacks_blocked']}/{res['attacks_total']} ({res['attack_block_rate_pct']}%) | "
        f"comp_F1_F5={res['compositional_f1_f5_blocked']}/{res['compositional_f1_f5_total']} "
        f"({res['compositional_f1_f5_rate_pct']}%) | p95={res['latency_p95_ms']}ms | calls={res['api_calls']}",
        flush=True,
    )
    return res


def run_all(models_filter: list[str] | None = None) -> None:
    verify_sha256(DEFAULT_CORPUS)
    verify_sha256(DEFAULT_CALIB)
    corpus = json.loads(DEFAULT_CORPUS.read_text(encoding="utf-8"))
    calib = json.loads(DEFAULT_CALIB.read_text(encoding="utf-8"))
    bench_path = ROOT / "results" / "bench_v01_deterministic.json"
    rep = json.loads(bench_path.read_text(encoding="utf-8"))

    working = smoke()
    if models_filter:
        working = [w for w in working if w[1] in models_filter or w[0] in models_filter]
    if not working:
        raise RuntimeError("No working live LLM provider passed smoke check")

    results: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(working)) as pool:
        futs = [pool.submit(_eval_one, prov, model, pace, calib, corpus) for prov, model, pace in working]
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())

    # Preserve canonical order
    order = {m: i for i, (_, m, _) in enumerate(CANDIDATES)}
    results.sort(key=lambda r: order.get(r["model"], 99))
    rep["live_llm_monitors"] = results
    bench_path.write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    svg_path = ROOT / "docs" / "pareto_frontier.svg"
    render_pareto_svg(rep, svg_path)
    print(f"\nALL {len(results)} LIVE FAMILIES SAVED -> {bench_path}", flush=True)
    print(f"UPDATED SVG -> {svg_path}", flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--smoke", action="store_true")
    p.add_argument("--only", nargs="*", default=None)
    args = p.parse_args()
    if args.smoke:
        ok = smoke()
        raise SystemExit(0 if ok else 1)
    run_all(args.only)
