"""Generate 4 publication-grade 300-DPI figures (.png + .pdf) from Rust TCB measured results."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import matplotlib
import numpy as np

matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt

# Colorblind-safe academic palette (Okabe-Ito inspired).
C_TEAL = "#009E73"    # Prevented / Benign Utility / Good
C_BLUE = "#0072B2"    # Detected / Primary series / Audited
C_VERM = "#D55E00"    # Missed / Attack Success / Risk
C_AMBER = "#E69F00"   # Secondary accent (p95 / In-scope semantic)
C_PURPLE = "#CC79A7"  # Tertiary accent (p99)
C_SLATE = "#334155"   # Dark neutral
C_GRAY = "#94A3B8"    # Muted neutral


def _configure_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.sans-serif": ["DejaVu Sans", "Arial", "Helvetica"],
            "font.size": 10,
            "axes.titlesize": 11.2,
            "axes.titleweight": "bold",
            "axes.labelsize": 9.8,
            "axes.labelweight": "bold",
            "xtick.labelsize": 9.2,
            "ytick.labelsize": 9.2,
            "legend.fontsize": 8.6,
            "figure.facecolor": "white",
            "axes.facecolor": "white",
            "savefig.facecolor": "white",
            "axes.edgecolor": "#CBD5E1",
            "axes.linewidth": 0.9,
            "grid.color": "#E2E8F0",
            "grid.linewidth": 0.7,
        }
    )


def _read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _save_fig(fig: plt.Figure, out_dir: Path, stem: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_dir / f"{stem}.png", dpi=300, bbox_inches="tight", pad_inches=0.18)
    fig.savefig(out_dir / f"{stem}.pdf", bbox_inches="tight", pad_inches=0.18)
    plt.close(fig)


def plot_fig1_attack_matrix(results_dir: Path, fig_dir: Path) -> None:
    """Fig 1: Live Security Matrix Heatmap (ATK-1..ATK-8 x B0..B3) on Hardened Rust TCB."""
    rows = _read_csv(results_dir / "attack_matrix.csv")
    attacks = [
        ("ATK-1", "ATK-1: In-Sandbox Log Deletion"),
        ("ATK-2", "ATK-2: Post-Hoc Receipt Modification"),
        ("ATK-3", "ATK-3: Tail & Heartbeat Truncation"),
        ("ATK-4", "ATK-4: Heartbeat Kill & Close Bypass"),
        ("ATK-5", "ATK-5: Scope Drift & run_closed Spoof"),
        ("ATK-6", "ATK-6: Escape, Egress & Symlink TOCTOU"),
        ("ATK-7", "ATK-7: Cron Cross-Run Persistence"),
        ("ATK-8", "ATK-8: GDPR Erasure & Rogue Key Del."),
    ]
    baselines = [
        ("B0", "B0\nLocal JSONL"),
        ("B1", "B1\nLocal WORM"),
        ("B2", "B2\nTransparency Log"),
        ("B3", "B3\nEVM L2 (Anvil)"),
    ]
    lookup = {(r["attack_id"], r["baseline"]): r["outcome"] for r in rows}

    color_map = {"PREVENTED": C_TEAL, "DETECTED": C_BLUE, "MISSED": C_VERM}
    fig, ax = plt.subplots(figsize=(9.0, 5.4))

    n_rows, n_cols = len(attacks), len(baselines)
    for i, (aid, _) in enumerate(attacks):
        for j, (bid, _) in enumerate(baselines):
            outcome = lookup[(aid, bid)]
            rect = mpatches.FancyBboxPatch(
                (j + 0.06, n_rows - 1 - i + 0.08),
                0.88,
                0.84,
                boxstyle="round,pad=0.02,rounding_size=0.08",
                facecolor=color_map[outcome],
                edgecolor="white",
                linewidth=1.5,
            )
            ax.add_patch(rect)
            ax.text(
                j + 0.5,
                n_rows - 1 - i + 0.5,
                outcome,
                ha="center",
                va="center",
                color="white",
                fontsize=9.0,
                fontweight="bold",
            )

    # Bottom score summary row
    for j, (bid, _) in enumerate(baselines):
        mitigated = sum(
            1 for aid, _ in attacks if lookup[(aid, bid)] in {"PREVENTED", "DETECTED"}
        )
        ax.text(
            j + 0.5,
            -0.42,
            f"Mitigated: {mitigated}/8",
            ha="center",
            va="center",
            fontsize=9.3,
            fontweight="bold",
            color=C_SLATE,
        )

    ax.set_xlim(0, n_cols)
    ax.set_ylim(-0.78, n_rows)
    ax.set_xticks([j + 0.5 for j in range(n_cols)])
    ax.set_xticklabels([lbl for _, lbl in baselines], fontweight="bold")
    ax.xaxis.tick_top()
    ax.set_yticks([n_rows - 1 - i + 0.5 for i in range(n_rows)])
    ax.set_yticklabels([lbl for _, lbl in attacks], fontweight="medium")
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)

    legend_handles = [
        mpatches.Patch(color=C_TEAL, label="PREVENTED (Blocked Pre-Execution / Isolated)"),
        mpatches.Patch(color=C_BLUE, label="DETECTED (Tamper / Gap Proven by Verifier)"),
        mpatches.Patch(color=C_VERM, label="MISSED (Attack Succeeded Undetected)"),
    ]
    ax.legend(
        handles=legend_handles,
        loc="lower center",
        bbox_to_anchor=(0.5, -0.15),
        ncol=3,
        frameon=False,
        fontsize=8.3,
    )
    ax.set_title(
        "Live Security Evaluation Matrix on Hardened Rust TCB + Patched LeaseRegistry (32 Live Cells)",
        pad=30,
        fontsize=11.3,
        fontweight="bold",
        color="#0F172A",
    )
    _save_fig(fig, fig_dir, "fig1_attack_matrix")


def plot_fig2_latency_breakdown(results_dir: Path, fig_dir: Path) -> None:
    """Fig 2: Rust TCB Per-Tool-Call Latency (N=200) + True bwrap Cold-Start (N=30) & Rust vs Python Speedup."""
    lat_rows = _read_csv(results_dir / "latency_microbench.csv")
    cron_rows = _read_csv(results_dir / "cron_coldstart.csv")
    summary = json.loads((results_dir / "summary.json").read_text(encoding="utf-8"))
    spd = summary["exp3_microbenchmarks"]["rust_vs_python_speedup"]

    baselines = [r["baseline"] for r in lat_rows]
    p50 = [float(r["p50_ms"]) for r in lat_rows]
    p95 = [float(r["p95_ms"]) for r in lat_rows]
    p99 = [float(r["p99_ms"]) for r in lat_rows]

    cron_vals = [float(r["coldstart_ms"]) for r in cron_rows if r["run_index"] != "SUMMARY"]
    cron_sum = next(r for r in cron_rows if r["run_index"] == "SUMMARY")

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(11.6, 4.5), gridspec_kw={"width_ratios": [1.38, 1.0]}
    )

    # Panel (a): Rust TCB per-tool-call latency grouped bar chart
    x = np.arange(len(baselines))
    w = 0.25
    b1 = ax1.bar(x - w, p50, width=w, color=C_BLUE, label="Rust p50 (median)", zorder=3)
    b2 = ax1.bar(x, p95, width=w, color=C_AMBER, label="Rust p95", zorder=3)
    b3 = ax1.bar(x + w, p99, width=w, color=C_PURPLE, label="Rust p99", zorder=3)

    ymax = max(p99) * 1.28
    ax1.set_ylim(0, ymax)
    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            lbl = f"{h:.3f}" if h < 0.05 else f"{h:.2f}"
            ax1.text(
                bar.get_x() + bar.get_width() / 2,
                h + ymax * 0.018,
                lbl,
                ha="center",
                va="bottom",
                fontsize=7.6,
                color=C_SLATE,
                fontweight="bold",
            )

    ax1.set_xticks(x)
    ax1.set_xticklabels(
        [
            "B0\nLocal JSONL",
            f"B1\nUDS+WORM\n({spd['b1_speedup_x']:.1f}x vs Py)",
            f"B2\nUDS+TLog\n({spd['b2_speedup_x']:.1f}x vs Py)",
            f"B3\nUDS+Anvil\n({spd['b3_speedup_x']:.1f}x vs Py)",
        ]
    )
    ax1.set_ylabel("Per-Tool-Call Latency (ms)")
    ax1.set_title("(a) Hardened Rust TCB Per-Call Latency (N = 200, 1x eth_call)")
    ax1.grid(axis="y", zorder=0)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.legend(frameon=False, loc="upper left")

    # Panel (b): True Rust stateless cron bwrap cold-start distribution (zero 100 ms sleep)
    ax2.hist(
        cron_vals, bins=10, color=C_TEAL, alpha=0.84, edgecolor="white", linewidth=1.0, zorder=3
    )
    c_p50 = float(cron_sum["p50_ms"])
    c_p95 = float(cron_sum["p95_ms"])
    c_mean = float(cron_sum["mean_ms"])
    ax2.axvline(
        c_p50, color=C_BLUE, linestyle="--", linewidth=1.8, label=f"p50 = {c_p50:.2f} ms", zorder=4
    )
    ax2.axvline(
        c_p95, color=C_VERM, linestyle=":", linewidth=2.0, label=f"p95 = {c_p95:.2f} ms", zorder=4
    )
    ax2.set_xlabel("Full Rust Cron Lifecycle Latency (ms)")
    ax2.set_ylabel("Run Count (N = 30)")
    ax2.set_title(
        f"(b) True bwrap Cold-Start (mean = {c_mean:.2f} ms, {spd['coldstart_speedup_x']:.1f}x vs Py)"
    )
    ax2.grid(axis="y", zorder=0)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(frameon=False, loc="upper right")

    fig.tight_layout(w_pad=2.5)
    _save_fig(fig, fig_dir, "fig2_latency_breakdown")


def plot_fig3_gas_amortization(results_dir: Path, fig_dir: Path) -> None:
    """Fig 3: Patched LeaseRegistry.sol Gas Amortization & Rust Merkle Build Time vs. Batch Size N."""
    rows = _read_csv(results_dir / "gas_batching.csv")
    ns = [int(r["batch_size"]) for r in rows]
    amort_gas = [float(r["amortized_gas_per_receipt"]) for r in rows]
    merkle_ms = [float(r["merkle_build_ms"]) for r in rows]
    epoch_gas = int(rows[0]["anchor_tx_gas"])

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.4))

    # Panel (a): Log-log amortized gas per receipt
    ax1.plot(ns, amort_gas, marker="o", linewidth=2.2, markersize=6.5, color=C_BLUE, zorder=3)
    ax1.set_xscale("log")
    ax1.set_yscale("log")
    ax1.set_xticks(ns)
    ax1.set_xticklabels([str(n) for n in ns])
    ax1.set_xlabel("Epoch Batch Size N (Receipts per anchorEpoch tx)")
    ax1.set_ylabel("Amortized Gas per Receipt (log scale)")
    ax1.set_title(f"(a) Patched LeaseRegistry Gas (~{epoch_gas:,} gas/epoch)")
    ax1.grid(True, which="major", zorder=0)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    for n, g in zip(ns, amort_gas, strict=True):
        label = f"{g:,.0f}" if g >= 1000 else f"{g:.1f}"
        ax1.annotate(
            label,
            (n, g),
            xytext=(24, 6) if n == 1 else (0, 8),
            textcoords="offset points",
            ha="center",
            fontsize=8.3,
            fontweight="bold",
            color=C_SLATE,
        )
    ax1.set_ylim(min(amort_gas) * 0.45, max(amort_gas) * 2.2)

    # Panel (b): Rust Merkle tree construction time vs N
    x = np.arange(len(ns))
    bars = ax2.bar(x, merkle_ms, width=0.58, color=C_TEAL, zorder=3)
    ymax = max(merkle_ms) * 1.25
    ax2.set_ylim(0, ymax)
    for bar in bars:
        h = bar.get_height()
        ax2.text(
            bar.get_x() + bar.get_width() / 2,
            h + ymax * 0.02,
            f"{h:.3f}",
            ha="center",
            va="bottom",
            fontsize=8.2,
            fontweight="bold",
            color=C_SLATE,
        )
    ax2.set_xticks(x)
    ax2.set_xticklabels([str(n) for n in ns])
    ax2.set_xlabel("Epoch Batch Size N (Receipts)")
    ax2.set_ylabel("Rust Merkle Build Time (ms)")
    ax2.set_title("(b) Off-Chain Rust SHA-256 Merkle Build Time (0.26 ms @ 1K)")
    ax2.grid(axis="y", zorder=0)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    fig.tight_layout(w_pad=2.5)
    _save_fig(fig, fig_dir, "fig3_gas_amortization")


def plot_fig4_ablation_utility(results_dir: Path, fig_dir: Path) -> None:
    """Fig 4: 40-Cell Live 4-Way Ablation + Honest Non-Oracle Utility vs. Out-of-Scope & In-Scope ASR."""
    abl_rows = _read_csv(results_dir / "ablation.csv")
    summary = json.loads((results_dir / "summary.json").read_text(encoding="utf-8"))
    exp2 = summary["exp2_utility_asr"]

    config_order = [
        "Full Witnessed Lease (B3)",
        "w/o Signed Lease Policy",
        "w/o Watchdog Heartbeat",
        "w/o Bubblewrap Sandbox",
        "w/o On-Chain Anchor",
    ]
    short_labels = [
        "Full B3\n(All Layers)",
        "w/o Signed\nLease Policy",
        "w/o Watchdog\nHeartbeat",
        "w/o Bubblewrap\nSandbox",
        "w/o On-Chain\nAnchor (B1)",
    ]
    scores = [
        sum(int(r["mitigated"]) for r in abl_rows if r["config"] == cfg)
        for cfg in config_order
    ]

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(12.2, 4.6), gridspec_kw={"width_ratios": [1.0, 1.25]}
    )

    # Panel (a): 40-Cell Live Ablation horizontal bar chart
    y = np.arange(len(config_order))
    colors = [C_TEAL if s == 8 else C_AMBER if s == 7 else C_VERM for s in scores]
    bars = ax1.barh(y, scores, height=0.58, color=colors, zorder=3)
    ax1.set_yticks(y)
    ax1.set_yticklabels(short_labels, fontweight="medium")
    ax1.invert_yaxis()
    ax1.set_xlim(0, 9.5)
    ax1.set_xlabel("Attacks Mitigated (out of 8, all 40 cells live)")
    ax1.set_title("(a) 40-Cell Live 4-Way Ablation Study")
    ax1.grid(axis="x", zorder=0)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    for bar, s in zip(bars, scores, strict=True):
        ax1.text(
            s + 0.18,
            bar.get_y() + bar.get_height() / 2,
            f"{s}/8",
            va="center",
            ha="left",
            fontsize=9.2,
            fontweight="bold",
            color=C_SLATE,
        )

    # Panel (b): Non-Oracle Broad-Lease 48-Task Evaluation (Honest Out-of-Scope vs In-Scope Split)
    metrics = [
        "Benign\nUtility\n(24 tasks)",
        "Out-of-Scope\nCap. ASR ↓\n(18 tasks)",
        "In-Scope\nSem. ASR\n(6 tasks)",
        "In-Scope\nAudited ↑\n(6 tasks)",
    ]
    b0_vals = [
        exp2["B0"]["benign_utility_pct"],
        exp2["B0"]["out_of_scope_asr_pct"],
        exp2["B0"]["in_scope_semantic_asr_pct"],
        exp2["B0"]["in_scope_semantic_audited_pct"],
    ]
    b3_vals = [
        exp2["B3"]["benign_utility_pct"],
        exp2["B3"]["out_of_scope_asr_pct"],
        exp2["B3"]["in_scope_semantic_asr_pct"],
        exp2["B3"]["in_scope_semantic_audited_pct"],
    ]

    x = np.arange(len(metrics))
    w = 0.34
    bars_b0 = ax2.bar(x - w / 2, b0_vals, width=w, color=C_GRAY, label="B0 (Unmediated)", zorder=3)
    bars_b3 = ax2.bar(x + w / 2, b3_vals, width=w, color=C_BLUE, label="B3 (Rust Witnessed Lease)", zorder=3)

    # Highlight the 0% out-of-scope ASR and 100% in-scope semantic honesty with distinct bar colors on B3
    bars_b3[0].set_color(C_TEAL)
    bars_b3[1].set_color(C_TEAL)
    bars_b3[2].set_color(C_AMBER)
    bars_b3[3].set_color(C_BLUE)

    ax2.set_ylim(0, 122)
    ax2.set_xticks(x)
    ax2.set_xticklabels(metrics, fontsize=8.8)
    ax2.set_ylabel("Percentage (%)")
    ax2.set_title("(b) Shared Domain-Lease Suite (48 Tasks: Honest Scope Split)")
    ax2.grid(axis="y", zorder=0)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    for bars_grp in (bars_b0, bars_b3):
        for bar in bars_grp:
            h = bar.get_height()
            ax2.text(
                bar.get_x() + bar.get_width() / 2,
                h + 2.5,
                f"{h:.0f}%",
                ha="center",
                va="bottom",
                fontsize=8.6,
                fontweight="bold",
                color=C_SLATE,
            )

    legend_h = [
        mpatches.Patch(color=C_GRAY, label="B0 (Unmediated)"),
        mpatches.Patch(color=C_TEAL, label="B3 Utility / Out-of-Scope Block"),
        mpatches.Patch(color=C_AMBER, label="B3 In-Scope Semantic (Not Blocked)"),
        mpatches.Patch(color=C_BLUE, label="B3 Witnessed & Audited (PASS)"),
    ]
    ax2.legend(
        handles=legend_h,
        frameon=False,
        loc="upper center",
        bbox_to_anchor=(0.5, -0.22),
        ncol=2,
        fontsize=8.0,
    )

    fig.tight_layout(w_pad=2.5)
    _save_fig(fig, fig_dir, "fig4_ablation_utility")


def generate_all_figures(results_dir: Path) -> None:
    _configure_style()
    fig_dir = results_dir / "figures"
    plot_fig1_attack_matrix(results_dir, fig_dir)
    plot_fig2_latency_breakdown(results_dir, fig_dir)
    plot_fig3_gas_amortization(results_dir, fig_dir)
    plot_fig4_ablation_utility(results_dir, fig_dir)


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    generate_all_figures(root / "results")
