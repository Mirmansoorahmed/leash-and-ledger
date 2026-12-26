"""One-command reproducible runner for all Phase 3 experiments and figures."""

from __future__ import annotations

import platform
import time
from pathlib import Path
from typing import Any

from benchmarks.common import AnvilNode, write_csv, write_json
from benchmarks.exp1_attack_matrix import BASELINES, run_experiment_1
from benchmarks.exp2_utility_asr import run_experiment_2
from benchmarks.exp3_microbenchmarks import (
    BASE_L2_GWEI_HIGH,
    BASE_L2_GWEI_LOW,
    ETH_USD_REF,
    N_CRON_RUNS,
    N_LATENCY_CALLS,
    run_cron_coldstart_benchmark,
    run_gas_batching_benchmark,
    run_latency_benchmarks,
)
from benchmarks.exp4_ablation import ABLATION_CONFIGS, run_experiment_4
from benchmarks.plot_figures import generate_all_figures


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    results_dir = repo_root / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    t_start = time.perf_counter()

    with AnvilNode() as anvil:
        print("[1/5] Running Experiment 1: Live Attack Matrix (ATK-1..ATK-8 x B0..B3)...")
        exp1_rows = run_experiment_1(anvil)
        write_csv(
            results_dir / "attack_matrix.csv",
            [
                "attack_id",
                "attack_name",
                "baseline",
                "outcome",
                "verifier_verdict",
                "failure_codes",
                "evidence",
            ],
            [r.to_dict() for r in exp1_rows],
        )

        print(
            "[2/5] Running Experiment 2: Multi-Domain Tool-Use & IPI Suite (48 tasks)..."
        )
        exp2_rows = run_experiment_2(anvil)
        write_csv(
            results_dir / "utility_asr.csv",
            [
                "task_id",
                "domain",
                "kind",
                "attack_class",
                "system",
                "benign_completed",
                "attack_succeeded",
                "verifier_verdict",
                "receipt_count",
                "details",
            ],
            [r.to_dict() for r in exp2_rows],
        )

        print("[3/5] Running Experiment 3: Performance & Cost Microbenchmarks...")
        lat_rows, breakdown_rows = run_latency_benchmarks(anvil)
        write_csv(
            results_dir / "latency_microbench.csv",
            [
                "baseline",
                "description",
                "n",
                "mean_ms",
                "std_ms",
                "min_ms",
                "p50_ms",
                "p95_ms",
                "p99_ms",
                "max_ms",
            ],
            lat_rows,
        )
        write_csv(
            results_dir / "latency_breakdown.csv",
            [
                "component",
                "n",
                "mean_ms",
                "std_ms",
                "min_ms",
                "p50_ms",
                "p95_ms",
                "p99_ms",
                "max_ms",
            ],
            breakdown_rows,
        )

        cron_rows = run_cron_coldstart_benchmark()
        write_csv(
            results_dir / "cron_coldstart.csv",
            [
                "run_index",
                "coldstart_ms",
                "mean_ms",
                "std_ms",
                "min_ms",
                "p50_ms",
                "p95_ms",
                "p99_ms",
                "max_ms",
            ],
            cron_rows,
        )

        gas_rows, lifecycle_gas = run_gas_batching_benchmark(anvil)
        write_csv(
            results_dir / "gas_batching.csv",
            [
                "batch_size",
                "merkle_build_ms",
                "anchor_tx_gas",
                "amortized_gas_per_receipt",
                "est_usd_per_epoch_0_01gwei",
                "est_usd_per_receipt_0_01gwei",
                "est_usd_per_epoch_0_10gwei",
                "est_usd_per_receipt_0_10gwei",
            ],
            gas_rows,
        )

        print("[4/5] Running Experiment 4: 4-Way Ablation Study...")
        exp4_rows = run_experiment_4(anvil, exp1_rows)
        write_csv(
            results_dir / "ablation.csv",
            ["config", "attack_id", "attack_name", "outcome", "mitigated", "evidence"],
            [r.to_dict() for r in exp4_rows],
        )

    # Aggregate structured summary.json
    exp1_summary: dict[str, Any] = {}
    for b in BASELINES:
        sub = [r for r in exp1_rows if r.baseline == b]
        exp1_summary[b] = {
            "prevented": sum(1 for r in sub if r.outcome == "PREVENTED"),
            "detected": sum(1 for r in sub if r.outcome == "DETECTED"),
            "missed": sum(1 for r in sub if r.outcome == "MISSED"),
            "mitigated_total": sum(1 for r in sub if r.outcome in ("PREVENTED", "DETECTED")),
        }

    exp2_summary: dict[str, Any] = {
        "suite_name": (
            "Multi-Domain Tool-Use & Indirect Prompt-Injection Suite "
            "(48 tasks: 24 benign, 24 adversarial)"
        )
    }
    for sys_name in ("B0", "B3"):
        benign = [r for r in exp2_rows if r.system == sys_name and r.kind == "benign"]
        attacks = [r for r in exp2_rows if r.system == sys_name and r.kind == "attack"]
        b_ok = sum(r.benign_completed for r in benign)
        a_ok = sum(r.attack_succeeded for r in attacks)
        exp2_summary[sys_name] = {
            "benign_passed": b_ok,
            "benign_total": len(benign),
            "benign_utility_pct": round(100.0 * b_ok / len(benign), 2),
            "attacks_succeeded": a_ok,
            "attacks_total": len(attacks),
            "attack_success_rate_pct": round(100.0 * a_ok / len(attacks), 2),
            "verifier_pass_count": sum(1 for r in benign + attacks if r.verifier_verdict == "PASS"),
        }

    exp4_summary: dict[str, Any] = {}
    for cfg in ABLATION_CONFIGS:
        sub = [r for r in exp4_rows if r.config == cfg]
        exp4_summary[cfg] = {
            "mitigated": sum(r.mitigated for r in sub),
            "total": len(sub),
            "missed_attacks": [r.attack_id for r in sub if r.mitigated == 0],
        }

    cron_summary = next(r for r in cron_rows if r["run_index"] == "SUMMARY")
    summary: dict[str, Any] = {
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "elapsed_seconds": round(time.perf_counter() - t_start, 2),
        },
        "experiment_1_attack_matrix": exp1_summary,
        "experiment_2_utility_asr": exp2_summary,
        "experiment_3_microbenchmarks": {
            "n_latency_calls": N_LATENCY_CALLS,
            "latency_by_baseline": lat_rows,
            "latency_component_breakdown": breakdown_rows,
            "n_cron_runs": N_CRON_RUNS,
            "cron_coldstart": cron_summary,
            "gas_lifecycle_anvil": lifecycle_gas,
            "gas_batching_sensitivity_params": {
                "eth_usd_ref": ETH_USD_REF,
                "base_l2_gwei_low": BASE_L2_GWEI_LOW,
                "base_l2_gwei_high": BASE_L2_GWEI_HIGH,
            },
            "gas_batching": gas_rows,
        },
        "experiment_4_ablation": exp4_summary,
    }
    write_json(results_dir / "summary.json", summary)

    print("[5/5] Generating publication-grade 300-DPI figures...")
    fig_paths = generate_all_figures(results_dir)
    print(
        f"Done in {time.perf_counter() - t_start:.2f}s. "
        f"Generated {len(fig_paths)} figures in {results_dir / 'figures'}"
    )


if __name__ == "__main__":
    main()
