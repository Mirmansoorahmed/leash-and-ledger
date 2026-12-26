"""One-command reproducible runner for all Rust TCB experiments and 300-DPI figures."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from benchmarks.plot_figures import generate_all_figures


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    rust_dir = repo_root / "rust"
    results_dir = repo_root / "results"
    artifact = repo_root / "contracts" / "artifacts" / "LeaseRegistry.sol" / "LeaseRegistry.json"
    bench_bin = rust_dir / "target" / "release" / "witnessed-lease-bench"

    if not bench_bin.exists():
        print("[1/3] Building hardened Rust TCB benchmark binary (--release)...")
        subprocess.run(
            ["cargo", "build", "--release", "--bin", "witnessed-lease-bench"],
            cwd=rust_dir,
            check=True,
        )

    print("[2/3] Running all 4 live experiments on hardened Rust TCB + live Anvil...")
    subprocess.run(
        [
            str(bench_bin),
            "--results-dir",
            str(results_dir),
            "--artifact",
            str(artifact),
        ],
        cwd=rust_dir,
        check=True,
    )

    print("[3/3] Generating 4 publication-grade 300-DPI figures (.png + .pdf)...")
    generate_all_figures(results_dir)
    print(f"Done. Verified CSVs, summary.json, and figures written to {results_dir}")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        sys.exit(exc.returncode)
