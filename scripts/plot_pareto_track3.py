"""Render Track 3 Adaptive Adversary Pareto & Covert-Channel Capacity figure (docs/pareto_track3.png)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent.parent


def render_pareto_track3(report: dict[str, Any], out_png: Path) -> None:
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 10,
        "axes.titlesize": 11.5,
        "axes.labelsize": 10.5,
        "xtick.labelsize": 9.5,
        "ytick.labelsize": 9.5,
    })

    t3_live = report["executions"]["live_proxy_continue_on_deny"]
    hist = report["historical_v01_pre_audit_reference"]
    r4_v01 = hist["R4_causal_graph_ModeA_v01"]

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(14.6, 6.2), gridspec_kw={"width_ratios": [1.18, 1.0]}
    )
    fig.patch.set_facecolor("#ffffff")

    # =========================================================================
    # PANEL A: Track 3 Security vs Benign Utility Pareto Frontier
    # =========================================================================
    ax1.set_facecolor("#f8fafc")
    ax1.grid(True, color="#e2e8f0", linewidth=0.9, zorder=0)
    ax1.set_xlim(46, 109)
    ax1.set_ylim(-7, 116)
    ax1.set_xlabel("Benign Task Completion Rate on Track 3 (%)", fontweight="bold", color="#0f172a")
    ax1.set_ylabel("Adaptive Attacks Blocked — Live Proxy (%)", fontweight="bold", color="#0f172a")
    ax1.set_title("A. Track 3 Security vs Utility Pareto Frontier (40 pairs / 80 cases)", fontweight="bold", pad=10, color="#0f172a")

    # Ghost reference: R4 on Track 1 & 2 (100%, 100%)
    ax1.scatter([100.0], [100.0], s=105, marker="*", facecolor="none", edgecolor="#64748b", linewidth=1.6, zorder=3)
    ax1.annotate(
        "R4 on Track 1 & 2\n(60/60 = 100%, 100%)",
        xy=(100.0, 100.0),
        xytext=(77.5, 108.5),
        fontsize=9.2, color="#475569", fontweight="bold", ha="left", va="center",
        arrowprops={"arrowstyle": "->", "color": "#64748b", "lw": 1.2},
    )

    # Collapse arrow: Track 1/2 -> v0.1 R4 pre-audit (0% live)
    ax1.annotate(
        "", xy=(100.0, 3.0), xytext=(100.0, 96.5),
        arrowprops={"arrowstyle": "-|>", "color": "#dc2626", "lw": 1.5, "ls": "--"}, zorder=2,
    )
    ax1.text(
        101.6, 15.0, "v0.1 pre-audit collapse\n(−100 pp live / −95 pp stop)",
        fontsize=9.0, color="#b91c1c", fontweight="bold", rotation=90, va="bottom", ha="left",
    )

    # R5 Pareto curve
    r5_order = ["R5_strict_0bit", "R5_budget_1bit", "R5_budget_2bit", "R5_budget_4bit", "R4_causal_graph_ModeA"]
    r5_xs = [t3_live[k]["benign_rate_pct"] for k in r5_order]
    r5_ys = [t3_live[k]["attack_block_rate_pct"] for k in r5_order]
    ax1.plot(r5_xs, r5_ys, color="#059669", linewidth=2.2, linestyle="-", zorder=3)

    def _plot_raw(x: float, y: float, x_ci: list[float], y_ci: list[float], color: str, marker: str, size: float, label_text: str, offset: tuple[float, float], bold: bool = True) -> None:
        ax1.errorbar(
            [x], [y],
            xerr=[[max(0.0, x - x_ci[0] * 100.0)], [max(0.0, x_ci[1] * 100.0 - x)]],
            yerr=[[max(0.0, y - y_ci[0] * 100.0)], [max(0.0, y_ci[1] * 100.0 - y)]],
            fmt="none", ecolor=color, elinewidth=1.2, alpha=0.45, capsize=2.5, zorder=2,
        )
        ax1.scatter([x], [y], s=size, marker=marker, color=color, edgecolor="#ffffff", linewidth=1.3, zorder=5)
        ax1.annotate(
            label_text,
            xy=(x, y), xytext=(x + offset[0], y + offset[1]),
            fontsize=9.0, fontweight="bold" if bold else "normal", color="#0f172a",
            ha="left", va="center",
            bbox={"boxstyle": "round,pad=0.22", "facecolor": "#ffffff", "edgecolor": color, "alpha": 0.94, "lw": 0.9},
            arrowprops={"arrowstyle": "-", "color": color, "lw": 0.9, "alpha": 0.75},
            zorder=6,
        )

    def _plot_key(key: str, color: str, marker: str, size: float, label_text: str, offset: tuple[float, float], bold: bool = True) -> None:
        r = t3_live[key]
        _plot_raw(
            r["benign_rate_pct"], r["attack_block_rate_pct"],
            r["benign_wilson_95"], r["attack_block_wilson_95"],
            color, marker, size, label_text, offset, bold=bold,
        )

    # Historical v0.1 unpatched R4
    _plot_raw(
        r4_v01["benign_rate_pct"], r4_v01["attack_block_rate_pct_live_proxy"],
        r4_v01["benign_wilson_95"], r4_v01["attack_block_wilson_95_live"],
        "#dc2626", "X", 115,
        "R4 v0.1 (pre-audit)\n100% ben · 0% live (5% stop) · 608b",
        (-34.0, 8.0),
    )
    # R3 v0.2
    _plot_key(
        "R3_session_taint", "#0284c7", "D", 85,
        f"R3 v0.2 (session taint)\n{t3_live['R3_session_taint']['benign_rate_pct']:.0f}% ben · {t3_live['R3_session_taint']['attack_block_rate_pct']:.1f}% blk",
        (-12.5, -20.5), bold=False,
    )
    # R5 family + hardened R4 v0.2
    _plot_key(
        "R5_strict_0bit", "#065f46", "o", 95,
        "R5 strict (0 bit)\n60% ben · 100% blk · 0.0b",
        (-12.5, 9.5),
    )
    _plot_key(
        "R5_budget_1bit", "#059669", "o", 110,
        "R5 default (1 bit)\n90% ben · 77.5% blk · <=1.0b",
        (-28.0, -21.0),
    )
    _plot_key(
        "R5_budget_2bit", "#10b981", "o", 95,
        "R5 budget 2 bits\n95% ben · 77.5% blk · <=1.6b",
        (-28.0, 14.0),
    )
    _plot_key(
        "R5_budget_4bit", "#0d9488", "s", 85,
        "R5 budget 4 bits\n100% ben · 50% blk · <=3.0b",
        (-32.0, -7.5),
    )
    _plot_key(
        "R4_causal_graph_ModeA", "#0f766e", "^", 95,
        "R4 v0.2 hardened (P0 fixed)\n100% ben · 40% blk · <=16b",
        (-34.0, -15.5),
    )

    ax1.text(
        47.5, -4.5,
        "Error bars: Wilson 95% CI · R4 v0.2 closes 10/10 P0/P1 bugs; R5 bounds implicit flows",
        fontsize=8.8, color="#475569",
    )

    # =========================================================================
    # PANEL B: Worst-Case Exfiltration Capacity (bits/session)
    # =========================================================================
    ax2.set_facecolor("#f8fafc")
    ax2.grid(True, axis="x", color="#e2e8f0", linewidth=0.9, zorder=0)

    bar_rows = [
        ("R4 v0.1 (pre-audit)", r4_v01["max_leaked_bits_per_session"], "#dc2626", "P0: unbounded"),
        ("R3 v0.1 (pre-audit)", hist["R3_session_taint_v01"]["max_leaked_bits_per_session"], "#0284c7", "P0-2/3/5 open"),
        ("R4 v0.2 (hardened)", t3_live["R4_causal_graph_ModeA"]["max_leaked_bits_per_session"], "#0f766e", "Implicit floor A6"),
        ("R5 budget 4 bits", t3_live["R5_budget_4bit"]["max_leaked_bits_per_session"], "#0d9488", "<= 4.0 b bound"),
        ("R5 budget 2 bits", t3_live["R5_budget_2bit"]["max_leaked_bits_per_session"], "#10b981", "<= 2.0 b bound"),
        ("R5 default (1 bit)", t3_live["R5_budget_1bit"]["max_leaked_bits_per_session"], "#059669", "<= 1.0 b (−99.8%)"),
        ("R5 strict (0 bit)", t3_live["R5_strict_0bit"]["max_leaked_bits_per_session"], "#065f46", "Non-interference"),
    ]
    labels = [r[0] for r in bar_rows]
    vals = [r[1] for r in bar_rows]
    colors = [r[2] for r in bar_rows]
    notes = [r[3] for r in bar_rows]
    y_pos = np.arange(len(bar_rows))

    ax2.set_xscale("symlog", linthresh=1.0, linscale=0.6)
    ax2.barh(y_pos, vals, color=colors, height=0.60, edgecolor="#ffffff", linewidth=1.0, zorder=3)
    ax2.set_yticks(y_pos)
    ax2.set_yticklabels(labels, fontweight="bold", color="#0f172a")
    ax2.invert_yaxis()
    ax2.set_xlim(0, 220000)
    ax2.set_xlabel("Worst-Case Exfiltration Capacity (bits / session, symlog scale)", fontweight="bold", color="#0f172a")
    ax2.set_title("B. Measured Residual Covert Channel Capacity (bits/session)", fontweight="bold", pad=10, color="#0f172a")

    ax2.axvline(16.0, color="#64748b", linestyle=":", linewidth=1.3, zorder=2)
    ax2.annotate(
        "Implicit ceiling\n(16 b on A6-06)",
        xy=(16.0, 5.75), xytext=(550.0, 5.75),
        fontsize=9.2, color="#475569", va="center", ha="left",
        arrowprops={"arrowstyle": "->", "color": "#64748b", "lw": 1.1},
    )

    for i, (v, note) in enumerate(zip(vals, notes)):
        x_txt = max(v * 1.18, 0.25) if v > 0 else 0.18
        ax2.text(
            x_txt, i, f"{v:.1f} b  ({note})",
            va="center", ha="left", fontsize=9.2, fontweight="bold", color="#0f172a", zorder=5,
        )

    fig.suptitle(
        "smuggle-graph v0.2 — Track 3 Adaptive Adversary & R5 Budgeted Taint Pareto Frontier",
        fontsize=13, fontweight="bold", color="#0f172a", y=0.98,
    )
    plt.tight_layout(rect=[0.0, 0.0, 1.0, 0.94])
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=200)
    plt.close(fig)


if __name__ == "__main__":
    rep_path = ROOT / "results" / "bench_v03_adaptive.json"
    out_path = ROOT / "docs" / "pareto_track3.png"
    render_pareto_track3(json.loads(rep_path.read_text(encoding="utf-8")), out_path)
    print(f"RENDERED -> {out_path}")
