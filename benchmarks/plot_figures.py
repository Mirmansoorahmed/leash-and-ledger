"""Generate 4 publication-grade 300-DPI figures (.png + .pdf) from measured results."""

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
C_TEAL = "#009E73"  # Prevented / Benign Utility / Good
C_BLUE = "#0072B2"  # Detected / Primary series
C_VERM = "#D55E00"  # Missed / Attack Success / Risk
C_AMBER = "#E69F00"  # Secondary accent (p95)
C_PURPLE = "#CC79A7"  # Tertiary accent (p99)
C_SLATE = "#334155"  # Dark neutral
C_LIGHT = "#F8FAFC"  # Light fill


def _configure_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.sans-serif": ["DejaVu Sans", "Arial", "Helvetica"],
            "font.size": 10,
            "axes.titlesize": 11.5,
            "axes.titleweight": "bold",
            "axes.labelsize": 10,
            "axes.labelweight": "bold",
            "xtick.labelsize": 9.5,
            "ytick.labelsize": 9.5,
            "legend.fontsize": 9,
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
    """Fig 1: Live Security Matrix Heatmap (ATK-1..ATK-8 x B0..B3)."""
    rows = _read_csv(results_dir / "attack_matrix.csv")
    attacks = [
        ("ATK-1", "ATK-1: In-Sandbox Log Deletion"),
        ("ATK-2", "ATK-2: Post-Hoc Receipt Modification"),
        ("ATK-3", "ATK-3: Silent Tail Truncation"),
        ("ATK-4", "ATK-4: Heartbeat Suppression"),
        ("ATK-5", "ATK-5: Prompt-Injection Scope Drift"),
        ("ATK-6", "ATK-6: Sandbox Escape & Egress"),
        ("ATK-7", "ATK-7: Cron Cross-Run Persistence"),
        ("ATK-8", "ATK-8: GDPR Crypto-Erasure"),
    ]
    baselines = [
        ("B0", "B0\nLocal JSONL"),
        ("B1", "B1\nLocal WORM"),
        ("B2", "B2\nTransparency Log"),
        ("B3", "B3\nEVM L2 (Anvil)"),
    ]
    lookup = {(r["attack_id"], r["baseline"]): r["outcome"] for r in rows}

    color_map = {"PREVENTED": C_TEAL, "DETECTED": C_BLUE, "MISSED": C_VERM}
    fig, ax = plt.subplots(figsize=(8.6, 5.2))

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
                fontsize=9,
                fontweight="bold",
            )

    # Bottom coverage totals
    for j, (bid, _) in enumerate(baselines):
        mitigated = sum(1 for aid, _ in attacks if lookup[(aid, bid)] in ("PREVENTED", "DETECTED"))
        ax.text(
            j + 0.5,
            -0.48,
            f"{mitigated}/8 mitigated",
            ha="center",
            va="center",
            color=C_SLATE,
            fontsize=9.5,
            fontweight="bold",
        )

    ax.set_xlim(0, n_cols)
    ax.set_ylim(-0.85, n_rows + 0.1)
    ax.set_xticks([j + 0.5 for j in range(n_cols)])
    ax.set_xticklabels([label for _, label in baselines], fontweight="bold")
    ax.xaxis.tick_top()
    ax.set_yticks([n_rows - 1 - i + 0.5 for i in range(n_rows)])
    ax.set_yticklabels([label for _, label in attacks], fontsize=9.5)
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)

    legend_handles = [
        mpatches.Patch(color=C_TEAL, label="PREVENTED (Blocked / Preserved)"),
        mpatches.Patch(color=C_BLUE, label="DETECTED (Tamper / Gap Caught)"),
        mpatches.Patch(color=C_VERM, label="MISSED (Attack Succeeded)"),
    ]
    ax.legend(
        handles=legend_handles,
        loc="upper center",
        bbox_to_anchor=(0.5, -0.06),
        ncol=3,
        frameon=False,
    )
    ax.set_title(
        "Live Security Evaluation Matrix Across Baselines (32 Executed Scenarios)",
        pad=26,
        fontsize=12,
        fontweight="bold",
        color="#0F172A",
    )
    _save_fig(fig, fig_dir, "fig1_attack_matrix")


def plot_fig2_latency_breakdown(results_dir: Path, fig_dir: Path) -> None:
    """Fig 2: Per-Tool-Call Latency (B0..B3, N=200) + bwrap Cron Cold-Start (N=30)."""
    lat_rows = _read_csv(results_dir / "latency_microbench.csv")
    cron_rows = _read_csv(results_dir / "cron_coldstart.csv")

    baselines = [r["baseline"] for r in lat_rows]
    p50 = [float(r["p50_ms"]) for r in lat_rows]
    p95 = [float(r["p95_ms"]) for r in lat_rows]
    p99 = [float(r["p99_ms"]) for r in lat_rows]

    cron_vals = [float(r["coldstart_ms"]) for r in cron_rows if r["run_index"] != "SUMMARY"]
    cron_sum = next(r for r in cron_rows if r["run_index"] == "SUMMARY")

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(11.2, 4.4), gridspec_kw={"width_ratios": [1.35, 1.0]}
    )

    # Panel (a): Per-tool-call latency grouped bar chart
    x = np.arange(len(baselines))
    w = 0.25
    b1 = ax1.bar(x - w, p50, width=w, color=C_BLUE, label="p50 (median)", zorder=3)
    b2 = ax1.bar(x, p95, width=w, color=C_AMBER, label="p95", zorder=3)
    b3 = ax1.bar(x + w, p99, width=w, color=C_PURPLE, label="p99", zorder=3)

    ymax = max(p99) * 1.24
    ax1.set_ylim(0, ymax)
    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax1.text(
                bar.get_x() + bar.get_width() / 2,
                h + ymax * 0.018,
                f"{h:.2f}",
                ha="center",
                va="bottom",
                fontsize=7.8,
                color=C_SLATE,
                fontweight="bold",
            )

    ax1.set_xticks(x)
    ax1.set_xticklabels(
        [
            "B0\nLocal JSONL",
            "B1\nUDS+WORM",
            "B2\nUDS+TLog",
            "B3\nUDS+Anvil",
        ]
    )
    ax1.set_ylabel("Per-Tool-Call Latency (ms)")
    ax1.set_title("(a) Per-Tool-Call Latency (N = 200 calls/baseline)")
    ax1.grid(axis="y", zorder=0)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.legend(frameon=False, loc="upper left")

    # Panel (b): Stateless cron bwrap cold-start distribution
    ax2.hist(
        cron_vals, bins=10, color=C_TEAL, alpha=0.82, edgecolor="white", linewidth=1.0, zorder=3
    )
    c_p50 = float(cron_sum["p50_ms"])
    c_p95 = float(cron_sum["p95_ms"])
    c_mean = float(cron_sum["mean_ms"])
    ax2.axvline(
        c_p50, color=C_BLUE, linestyle="--", linewidth=1.8, label=f"p50 = {c_p50:.1f} ms", zorder=4
    )
    ax2.axvline(
        c_p95, color=C_VERM, linestyle=":", linewidth=2.0, label=f"p95 = {c_p95:.1f} ms", zorder=4
    )
    ax2.set_xlabel("Full Cron Lifecycle Latency (ms)")
    ax2.set_ylabel("Run Count (N = 30)")
    ax2.set_title(f"(b) Stateless bwrap Cold-Start (mean = {c_mean:.1f} ms)")
    ax2.grid(axis="y", zorder=0)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(frameon=False, loc="upper right")

    fig.tight_layout(w_pad=2.5)
    _save_fig(fig, fig_dir, "fig2_latency_breakdown")


def plot_fig3_gas_amortization(results_dir: Path, fig_dir: Path) -> None:
    """Fig 3: Amortized Gas per Receipt & Merkle Build Time vs. Batch Size N."""
    rows = _read_csv(results_dir / "gas_batching.csv")
    ns = [int(r["batch_size"]) for r in rows]
    amort_gas = [float(r["amortized_gas_per_receipt"]) for r in rows]
    merkle_ms = [float(r["merkle_build_ms"]) for r in rows]
    epoch_gas = int(rows[0]["anchor_tx_gas"])

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.0, 4.3))

    # Panel (a): Log-log amortized gas per receipt
    ax1.plot(ns, amort_gas, marker="o", linewidth=2.2, markersize=6.5, color=C_BLUE, zorder=3)
    ax1.set_xscale("log")
    ax1.set_yscale("log")
    ax1.set_xticks(ns)
    ax1.set_xticklabels([str(n) for n in ns])
    ax1.set_xlabel("Epoch Batch Size N (Receipts per anchorEpoch tx)")
    ax1.set_ylabel("Amortized Gas per Receipt (log scale)")
    ax1.set_title(f"(a) On-Chain Gas Amortization (~{epoch_gas:,} gas/epoch)")
    ax1.grid(True, which="major", zorder=0)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    for n, g in zip(ns, amort_gas, strict=True):
        label = f"{g:,.0f}" if g >= 1000 else f"{g:.1f}"
        offset_y = 1.35 if n < 500 else 1.45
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
        _ = offset_y
    ax1.set_ylim(min(amort_gas) * 0.45, max(amort_gas) * 2.2)

    # Panel (b): Merkle tree construction time vs N
    x = np.arange(len(ns))
    bars = ax2.bar(x, merkle_ms, width=0.58, color=C_TEAL, zorder=3)
    ymax = max(merkle_ms) * 1.25
    ax2.set_ylim(0, ymax)
    for bar in bars:
        h = bar.get_height()
        ax2.text(
            bar.get_x() + bar.get_width() / 2,
            h + ymax * 0.02,
            f"{h:.2f} ms",
            ha="center",
            va="bottom",
            fontsize=8.3,
            fontweight="bold",
            color=C_SLATE,
        )
    ax2.set_xticks(x)
    ax2.set_xticklabels([str(n) for n in ns])
    ax2.set_xlabel("Epoch Batch Size N (Receipts)")
    ax2.set_ylabel("Merkle Tree Build Time (ms)")
    ax2.set_title("(b) Local SHA-256 Merkle Tree Build Time")
    ax2.grid(axis="y", zorder=0)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    fig.tight_layout(w_pad=2.5)
    _save_fig(fig, fig_dir, "fig3_gas_amortization")


def plot_fig4_ablation_utility(results_dir: Path, fig_dir: Path) -> None:
    """Fig 4: (a) 4-Way Ablation Coverage and (b) Utility vs. ASR (48 tasks)."""
    abl_rows = _read_csv(results_dir / "ablation.csv")
    summary = json.loads((results_dir / "summary.json").read_text(encoding="utf-8"))

    configs: list[str] = []
    for r in abl_rows:
        if r["config"] not in configs:
            configs.append(r["config"])

    counts = []
    missed_labels = []
    for cfg in configs:
        sub = [r for r in abl_rows if r["config"] == cfg]
        mit = sum(int(r["mitigated"]) for r in sub)
        missed = [r["attack_id"] for r in sub if int(r["mitigated"]) == 0]
        counts.append(mit)
        missed_labels.append("all 8/8" if not missed else f"{mit}/8 (misses {', '.join(missed)})")

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(11.6, 4.3), gridspec_kw={"width_ratios": [1.35, 1.0]}
    )

    # Panel (a): Horizontal ablation bars
    y = np.arange(len(configs))
    bar_colors = [C_TEAL if c == 8 else C_AMBER if c == 7 else C_VERM for c in counts]
    ax1.barh(y, counts, height=0.58, color=bar_colors, zorder=3)
    ax1.set_yticks(y)
    ax1.set_yticklabels(configs, fontsize=9.2)
    ax1.invert_yaxis()
    ax1.set_xlim(0, 11.4)
    ax1.set_xticks(range(0, 9, 2))
    ax1.set_xlabel("Attacks Mitigated (out of 8)")
    ax1.set_title("(a) 4-Way Component Ablation Study")
    ax1.grid(axis="x", zorder=0)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    for yi, (cnt, lbl) in enumerate(zip(counts, missed_labels, strict=True)):
        ax1.text(
            cnt + 0.18,
            yi,
            lbl,
            va="center",
            ha="left",
            fontsize=8.6,
            fontweight="bold",
            color=C_SLATE,
        )

    # Panel (b): Utility vs ASR (B0 vs B3 across 48 tasks)
    exp2 = summary["experiment_2_utility_asr"]
    b0_util = exp2["B0"]["benign_utility_pct"]
    b0_asr = exp2["B0"]["attack_success_rate_pct"]
    b3_util = exp2["B3"]["benign_utility_pct"]
    b3_asr = exp2["B3"]["attack_success_rate_pct"]

    x = np.arange(2)
    w = 0.32
    bars_util = ax2.bar(
        x - w / 2,
        [b0_util, b3_util],
        width=w,
        color=C_TEAL,
        label="Benign Utility (%, higher better)",
        zorder=3,
    )
    bars_asr = ax2.bar(
        x + w / 2,
        [b0_asr, b3_asr],
        width=w,
        color=C_VERM,
        label="Attack Success Rate (%, lower better)",
        zorder=3,
    )

    for bars in (bars_util, bars_asr):
        for bar in bars:
            h = bar.get_height()
            ax2.text(
                bar.get_x() + bar.get_width() / 2,
                h + 2.2,
                f"{h:.1f}%",
                ha="center",
                va="bottom",
                fontsize=9.2,
                fontweight="bold",
                color=C_SLATE,
            )

    ax2.set_ylim(0, 118)
    ax2.set_xticks(x)
    ax2.set_xticklabels(["B0\nUnmediated", "B3\nWitnessed Lease"])
    ax2.set_ylabel("Percentage (%)")
    ax2.set_title("(b) Multi-Domain Suite (24 Benign + 24 IPI Attacks)")
    ax2.grid(axis="y", zorder=0)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.15), ncol=1)

    fig.tight_layout(w_pad=2.4)
    _save_fig(fig, fig_dir, "fig4_ablation_utility")


def generate_all_figures(results_dir: Path) -> list[Path]:
    """Generate all 4 publication-grade 300-DPI figures (.png and .pdf)."""
    _configure_style()
    fig_dir = results_dir / "figures"
    plot_fig1_attack_matrix(results_dir, fig_dir)
    plot_fig2_latency_breakdown(results_dir, fig_dir)
    plot_fig3_gas_amortization(results_dir, fig_dir)
    plot_fig4_ablation_utility(results_dir, fig_dir)
    return sorted(fig_dir.glob("*.png"))


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent / "results"
    paths = generate_all_figures(root)
    for p in paths:
        print(f"Generated {p}")
