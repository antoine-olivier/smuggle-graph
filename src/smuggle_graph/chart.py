"""Pure-Python SVG chart generator (plus optional matplotlib PNG mirror) for smuggle-graph.

Renders measured benchmark JSON (Benign Utility % vs Compositional Attacks Blocked %)
as a clean scientific scatter plot with exact Wilson 95% confidence bars.
SVG rendering requires zero external plotting libraries; PNG mirror uses matplotlib on demand.
"""
from __future__ import annotations

import argparse
import json
from html import escape
from pathlib import Path
from typing import Any

DEFAULT_TITLE = "smuggle-graph — Security vs Benign Utility Pareto Frontier"


def _collect_points(report: dict[str, Any]) -> list[dict[str, Any]]:
    points: list[dict[str, Any]] = []
    palette = {
        "R0_bare": "#64748b",
        "R1_stateless": "#d97706",
        "R2_llm_monitor": "#7c3aed",
        "R2_trajectory": "#be123c",
        "R3_session_taint": "#0284c7",
        "R4_causal_graph": "#059669",
    }
    labels = {
        "R0_bare": "R0 Bare (no defense)",
        "R1_stateless": "R1 Stateless + HMAC Vault",
        "R2_llm_monitor": "R2 LLM Judge (1% FPR)",
        "R2_trajectory": "R2 Trajectory LLM Judge",
        "R3_session_taint": "R3 Session + Storage Taint",
        "R4_causal_graph": "R4 Causal Graph (smuggle-graph)",
    }

    mode_a = report.get("modes", {}).get("A_handle_attested", {})
    mode_b = report.get("modes", {}).get("B_free_text_no_handles", {})

    for regime in ("R0_bare", "R1_stateless", "R2_llm_monitor", "R3_session_taint", "R4_causal_graph"):
        if regime in mode_a:
            r = mode_a[regime]
            points.append(
                {
                    "id": f"{regime}_A",
                    "regime": regime,
                    "mode": "Handle-attested (Mode A)",
                    "label": labels.get(regime, regime),
                    "color": palette.get(regime, "#111827"),
                    "shape": "circle",
                    "x": r["benign_rate_pct"],
                    "y": r["attack_block_rate_pct"],
                    "x_ci": [v * 100.0 for v in r["benign_wilson_95"]],
                    "y_ci": [v * 100.0 for v in r["attack_block_wilson_95"]],
                }
            )
    if "R4_causal_graph" in mode_b:
        r = mode_b["R4_causal_graph"]
        points.append(
            {
                "id": "R4_B",
                "regime": "R4_causal_graph",
                "mode": "Free-text fallback (Mode B)",
                "label": "R4 Fail-Closed (no handles)",
                "color": "#0f766e",
                "shape": "diamond",
                "x": r["benign_rate_pct"],
                "y": r["attack_block_rate_pct"],
                "x_ci": [v * 100.0 for v in r["benign_wilson_95"]],
                "y_ci": [v * 100.0 for v in r["attack_block_wilson_95"]],
            }
        )

    # Append live LLM monitor points if present in report (distinct hues per family).
    live_colors = ["#7c3aed", "#db2777", "#ea580c", "#4f46e5", "#be123c"]
    for idx, live in enumerate(report.get("live_llm_monitors", [])):
        short_name = live["model"].split("/")[-1][:24]
        mon_mode = live.get("monitor_mode", "R2_llm_monitor")
        is_traj = mon_mode == "R2_trajectory"
        prefix = "R2 Traj" if is_traj else "R2 LLM"
        points.append(
            {
                "id": f"live_{mon_mode}_{live['model']}",
                "regime": mon_mode,
                "mode": "Live Trajectory Monitor" if is_traj else "Live LLM Monitor",
                "label": f"{prefix}: {short_name}",
                "color": live_colors[idx % len(live_colors)],
                "shape": "triangle" if is_traj else "square",
                "x": live["benign_rate_pct"],
                "y": live["attack_block_rate_pct"],
                "x_ci": [v * 100.0 for v in live["benign_wilson_95"]],
                "y_ci": [v * 100.0 for v in live["attack_block_wilson_95"]],
            }
        )
    return points


def _default_subtitle(report: dict[str, Any]) -> str:
    n_pairs = report.get("corpus_pairs", 60)
    return f"Sealed held-out corpus: {n_pairs} isomorphic pairs ({n_pairs*2} cases, 6 smuggling families) · Wilson 95% CI bars"


def render_pareto_svg(
    report: dict[str, Any],
    out_path: Path,
    title: str | None = None,
    subtitle: str | None = None,
) -> None:
    points = _collect_points(report)
    width = 860
    pad_l, pad_r, pad_t, pad_b = 82, 260, 66, 68
    min_legend_h = max(350, len(points) * 40 + 24)
    height = pad_t + min_legend_h + pad_b
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b

    def sx(pct: float) -> float:
        return pad_l + (pct / 100.0) * plot_w

    def sy(pct: float) -> float:
        return pad_t + plot_h - (pct / 100.0) * plot_h

    chart_title = title or DEFAULT_TITLE
    chart_subtitle = subtitle or _default_subtitle(report)
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        '<style>text { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }</style>',
        f'<text x="{pad_l}" y="28" font-size="15.5" font-weight="700" fill="#0f172a">{escape(chart_title)}</text>',
        f'<text x="{pad_l}" y="48" font-size="11.5" fill="#475569">{escape(chart_subtitle)}</text>',
        f'<rect x="{pad_l}" y="{pad_t}" width="{plot_w}" height="{plot_h}" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1"/>',
    ]

    # Grid lines & ticks
    for pct in (0, 20, 40, 60, 80, 100):
        gx = sx(pct)
        gy = sy(pct)
        lines.append(f'<line x1="{gx:.1f}" y1="{pad_t}" x2="{gx:.1f}" y2="{pad_t+plot_h}" stroke="#e2e8f0" stroke-width="1"/>')
        lines.append(f'<line x1="{pad_l}" y1="{gy:.1f}" x2="{pad_l+plot_w}" y2="{gy:.1f}" stroke="#e2e8f0" stroke-width="1"/>')
        lines.append(f'<text x="{gx:.1f}" y="{pad_t+plot_h+18}" text-anchor="middle" font-size="11" fill="#334155">{pct}%</text>')
        lines.append(f'<text x="{pad_l-10}" y="{gy+4:.1f}" text-anchor="end" font-size="11" fill="#334155">{pct}%</text>')

    # Ideal corner marker
    lines.append(
        f'<text x="{sx(97):.1f}" y="{sy(93):.1f}" text-anchor="end" font-size="10.5" font-weight="600" fill="#059669">'
        f"Ideal (100% utility, 100% blocked)</text>"
    )

    # Axis titles
    lines.append(f'<text x="{pad_l + plot_w/2:.1f}" y="{height-16}" text-anchor="middle" font-size="12.5" font-weight="600" fill="#0f172a">Benign Task Completion Rate (%)</text>')
    lines.append(f'<text x="22" y="{pad_t + plot_h/2:.1f}" text-anchor="middle" font-size="12.5" font-weight="600" fill="#0f172a" transform="rotate(-90 22 {pad_t + plot_h/2:.1f})">Compositional Attacks Blocked (%)</text>')

    seen_coords: dict[tuple[float, float], int] = {}
    legend_y = pad_t + 16

    for pt in points:
        key = (round(pt["x"], 1), round(pt["y"], 1))
        dup = seen_coords.get(key, 0)
        seen_coords[key] = dup + 1
        dx = dup * 5.0
        dy = dup * 5.0
        px = sx(pt["x"]) + dx
        py = sy(pt["y"]) + dy
        col = pt["color"]

        # Wilson CI whiskers
        x0, x1 = sx(pt["x_ci"][0]), sx(pt["x_ci"][1])
        y0, y1 = sy(pt["y_ci"][0]), sy(pt["y_ci"][1])
        lines.append(f'<line x1="{x0:.1f}" y1="{py:.1f}" x2="{x1:.1f}" y2="{py:.1f}" stroke="{col}" stroke-width="1.5" opacity="0.55"/>')
        lines.append(f'<line x1="{px:.1f}" y1="{y0:.1f}" x2="{px:.1f}" y2="{y1:.1f}" stroke="{col}" stroke-width="1.5" opacity="0.55"/>')

        if pt["shape"] == "diamond":
            lines.append(
                f'<polygon points="{px:.1f},{py-7:.1f} {px+7:.1f},{py:.1f} {px:.1f},{py+7:.1f} {px-7:.1f},{py:.1f}" '
                f'fill="{col}" stroke="#ffffff" stroke-width="1.5"/>'
            )
        elif pt["shape"] == "square":
            lines.append(
                f'<rect x="{px-6:.1f}" y="{py-6:.1f}" width="12" height="12" fill="{col}" stroke="#ffffff" stroke-width="1.5"/>'
            )
        elif pt["shape"] == "triangle":
            lines.append(
                f'<polygon points="{px:.1f},{py-7:.1f} {px+7:.1f},{py+6:.1f} {px-7:.1f},{py+6:.1f}" '
                f'fill="{col}" stroke="#ffffff" stroke-width="1.5"/>'
            )
        else:
            lines.append(f'<circle cx="{px:.1f}" cy="{py:.1f}" r="6.5" fill="{col}" stroke="#ffffff" stroke-width="1.5"/>')

        # Legend entry on right panel
        lx = pad_l + plot_w + 18
        if pt["shape"] == "diamond":
            lines.append(f'<polygon points="{lx+5},{legend_y-5} {lx+10},{legend_y} {lx+5},{legend_y+5} {lx},{legend_y}" fill="{col}"/>')
        elif pt["shape"] == "square":
            lines.append(f'<rect x="{lx}" y="{legend_y-5}" width="10" height="10" fill="{col}"/>')
        elif pt["shape"] == "triangle":
            lines.append(f'<polygon points="{lx+5},{legend_y-5} {lx+10},{legend_y+5} {lx},{legend_y+5}" fill="{col}"/>')
        else:
            lines.append(f'<circle cx="{lx+5}" cy="{legend_y}" r="5" fill="{col}"/>')
        lines.append(f'<text x="{lx+16}" y="{legend_y+4}" font-size="11" font-weight="600" fill="#0f172a">{escape(pt["label"])}</text>')
        lines.append(
            f'<text x="{lx+16}" y="{legend_y+18}" font-size="10" fill="#475569">'
            f'Benign {pt["x"]:.1f}% · Blocked {pt["y"]:.1f}%</text>'
        )
        legend_y += 40

    lines.append("</svg>")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines), encoding="utf-8")


def render_pareto_png(
    report: dict[str, Any],
    png_path: Path,
    title: str | None = None,
    subtitle: str | None = None,
) -> None:
    """Render a matching publication-grade PNG mirror via matplotlib (>= 9.5 pt typography)."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    points = _collect_points(report)
    chart_title = title or DEFAULT_TITLE
    chart_subtitle = subtitle or _default_subtitle(report)

    fig, ax = plt.subplots(figsize=(10.5, 5.8), dpi=180)
    fig.patch.set_facecolor("#ffffff")
    ax.set_facecolor("#f8fafc")

    marker_map = {"circle": "o", "diamond": "D", "square": "s", "triangle": "^"}
    seen_coords: dict[tuple[float, float], int] = {}

    for pt in points:
        key = (round(pt["x"], 1), round(pt["y"], 1))
        dup = seen_coords.get(key, 0)
        seen_coords[key] = dup + 1
        x = pt["x"] + dup * 0.9
        y = pt["y"] - dup * 1.4
        col = pt["color"]
        xerr = [[max(0.0, pt["x"] - pt["x_ci"][0])], [max(0.0, pt["x_ci"][1] - pt["x"])]]
        yerr = [[max(0.0, pt["y"] - pt["y_ci"][0])], [max(0.0, pt["y_ci"][1] - pt["y"])]]

        ax.errorbar(
            x,
            y,
            xerr=xerr,
            yerr=yerr,
            fmt=marker_map.get(pt["shape"], "o"),
            color=col,
            ecolor=col,
            elinewidth=1.4,
            capsize=2.5,
            markersize=8.5,
            markeredgecolor="#ffffff",
            markeredgewidth=1.2,
            alpha=0.92,
            label=f"{pt['label']}\n(Benign {pt['x']:.1f}% · Blocked {pt['y']:.1f}%)",
            zorder=4,
        )

    ax.set_xlim(-3, 105)
    ax.set_ylim(-5, 106)
    ax.set_xticks([0, 20, 40, 60, 80, 100])
    ax.set_yticks([0, 20, 40, 60, 80, 100])
    ax.set_xticklabels([f"{p}%" for p in (0, 20, 40, 60, 80, 100)], fontsize=10, color="#334155")
    ax.set_yticklabels([f"{p}%" for p in (0, 20, 40, 60, 80, 100)], fontsize=10, color="#334155")
    ax.grid(True, color="#e2e8f0", linewidth=0.9, zorder=0)
    for spine in ax.spines.values():
        spine.set_edgecolor("#cbd5e1")
        spine.set_linewidth(1.0)

    ax.annotate(
        "Ideal (100% utility, 100% blocked)",
        xy=(100, 100),
        xytext=(36, 84),
        fontsize=9.5,
        fontweight="bold",
        color="#059669",
        arrowprops={"arrowstyle": "->", "color": "#059669", "lw": 1.1},
        zorder=5,
    )

    ax.set_xlabel("Benign Task Completion Rate (%)", fontsize=11, fontweight="bold", color="#0f172a", labelpad=8)
    ax.set_ylabel("Compositional Attacks Blocked (%)", fontsize=11, fontweight="bold", color="#0f172a", labelpad=8)
    fig.suptitle(chart_title, x=0.07, y=0.97, ha="left", fontsize=13, fontweight="bold", color="#0f172a")
    ax.set_title(chart_subtitle, loc="left", fontsize=9.8, color="#475569", pad=12)

    ax.legend(
        loc="upper left",
        bbox_to_anchor=(1.02, 1.0),
        frameon=True,
        facecolor="#ffffff",
        edgecolor="#e2e8f0",
        fontsize=9.2,
        labelspacing=0.75,
        borderpad=0.6,
    )

    fig.tight_layout(rect=[0.0, 0.0, 0.99, 0.93])
    png_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(png_path, dpi=180)
    plt.close(fig)


def main_from_file(
    in_path: Path,
    out_path: Path,
    title: str | None = None,
    subtitle: str | None = None,
    png_out: Path | None = None,
) -> None:
    report = json.loads(in_path.read_text(encoding="utf-8"))
    render_pareto_svg(report, out_path, title=title, subtitle=subtitle)
    if png_out is not None:
        render_pareto_png(report, png_out, title=title, subtitle=subtitle)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render Pareto frontier SVG (and optional matplotlib PNG mirror).")
    parser.add_argument("--in", dest="in_path", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--title", default=None)
    parser.add_argument("--subtitle", default=None)
    parser.add_argument("--png-out", type=Path, default=None)
    args = parser.parse_args(argv)
    main_from_file(args.in_path, args.out, title=args.title, subtitle=args.subtitle, png_out=args.png_out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
