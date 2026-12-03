#!/usr/bin/env python3
"""
Resource benchmark for the MCP defense prototype.

Measures:
  1. Registry.load() execution time.
  2. Python-managed memory allocations (tracemalloc).
  3. Process memory variation (RSS and USS).
  4. Disk footprint of defense-related files.

Run from the project root:
    python benchmark_resources.py

Optional:
    python benchmark_resources.py --trials 10
    python benchmark_resources.py --output resource_results.json

Requirements:
    pip install psutil cryptography rfc8785
"""

import argparse
import gc
import json
import math
import os
import statistics
import subprocess
import sys
import time
import tracemalloc

from pathlib import Path


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent

DEFAULT_REGISTRY = PROJECT_ROOT / "registry.json"
DEFAULT_ADMIN_KEY = PROJECT_ROOT / "keys" / "admin_pub.pem"

# Only these components are counted in the disk footprint.
# Private keys, dependencies and the Python runtime are excluded.
DEFAULT_STORAGE_FILES = [
    PROJECT_ROOT / "defense" / "__init__.py",
    PROJECT_ROOT / "defense" / "crypto.py",
    PROJECT_ROOT / "defense" / "decision.py",
    PROJECT_ROOT / "defense" / "registry.py",
    PROJECT_ROOT / "defense" / "verifier.py",
    DEFAULT_REGISTRY,
    DEFAULT_ADMIN_KEY,
]


# ---------------------------------------------------------
# Utility functions
# ---------------------------------------------------------

def percentile(values, p):
    """Calculate a percentile using linear interpolation."""
    ordered = sorted(values)

    if not ordered:
        return None

    if len(ordered) == 1:
        return ordered[0]

    position = (len(ordered) - 1) * p
    lower = math.floor(position)
    upper = math.ceil(position)

    if lower == upper:
        return ordered[lower]

    fraction = position - lower

    return (
        ordered[lower] * (1 - fraction)
        + ordered[upper] * fraction
    )


def summarize(values):
    """Return descriptive statistics for a list of measurements."""
    return {
        "median": statistics.median(values),
        "mean": statistics.mean(values),
        "p95": percentile(values, 0.95),
        "min": min(values),
        "max": max(values),
    }


def get_process_memory(process):
    """Read RSS and USS from the current process."""
    info = process.memory_full_info()

    return {
        "rss": info.rss,
        "uss": getattr(info, "uss", None),
    }


def bytes_to_kib(value):
    if value is None:
        return None
    return value / 1024


# ---------------------------------------------------------
# Worker: executed in a fresh Python process
# ---------------------------------------------------------

def worker(registry_path, admin_key_path, mode):
    import psutil

    # Import the actual defense implementation.
    from defense.registry import Registry
    from defense.crypto import load_public_pem

    registry_path = Path(registry_path)
    admin_key_path = Path(admin_key_path)

    # Load the administrator public key before measuring.
    # This isolates the cost of loading the trust registry.
    admin_public_key = load_public_pem(
        admin_key_path.read_text(encoding="utf-8")
    )

    process = psutil.Process(os.getpid())

    gc.collect()
    tracemalloc.start()

    # Baseline after imports and administrator key loading.
    memory_before = get_process_memory(process)
    python_before = tracemalloc.get_traced_memory()[0]

    registry = None
    elapsed_ns = None

    if mode == "treatment":
        start = time.perf_counter_ns()

        registry = Registry.load(
            registry_path,
            admin_public_key
        )

        elapsed_ns = time.perf_counter_ns() - start

    elif mode == "control":
        # No registry loading: estimates background memory variation.
        time.sleep(0.01)

    gc.collect()

    memory_after = get_process_memory(process)
    python_after = tracemalloc.get_traced_memory()[0]

    result = {
        "mode": mode,
        "elapsed_ms": (
            elapsed_ns / 1_000_000
            if elapsed_ns is not None
            else None
        ),
        "python_delta_bytes": python_after - python_before,
        "rss_delta_bytes": (
            memory_after["rss"] - memory_before["rss"]
        ),
        "uss_delta_bytes": (
            memory_after["uss"] - memory_before["uss"]
            if memory_after["uss"] is not None
            and memory_before["uss"] is not None
            else None
        ),
        "registry_entries": len(registry) if registry is not None else None,
    }

    print(json.dumps(result))


# ---------------------------------------------------------
# Disk footprint
# ---------------------------------------------------------

def measure_storage(files):
    results = []
    total = 0

    for path in files:
        if not path.exists():
            print(f"WARNING: File not found: {path}")
            continue

        size = path.stat().st_size
        total += size

        results.append({
            "file": str(path.relative_to(PROJECT_ROOT)),
            "bytes": size,
            "kib": round(bytes_to_kib(size), 3),
        })

    return {
        "files": results,
        "total_bytes": total,
        "total_kib": round(bytes_to_kib(total), 3),
    }


# ---------------------------------------------------------
# Fresh-process execution
# ---------------------------------------------------------

def run_worker(registry_path, admin_key_path, mode):
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--worker",
        "--registry", str(registry_path),
        "--admin-key", str(admin_key_path),
        "--mode", mode,
    ]

    completed = subprocess.run(
        command,
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )

    # The worker prints one JSON object.
    return json.loads(completed.stdout.strip())


# ---------------------------------------------------------
# Main benchmark
# ---------------------------------------------------------

def run_benchmark(args):
    registry_path = Path(args.registry).resolve()
    admin_key_path = Path(args.admin_key).resolve()

    if not registry_path.is_file():
        raise FileNotFoundError(
            f"Registry not found: {registry_path}"
        )

    if not admin_key_path.is_file():
        raise FileNotFoundError(
            f"Administrator public key not found: {admin_key_path}"
        )

    print(f"\nResource benchmark: {args.trials} independent processes")
    print("Each process starts with a fresh Python interpreter.\n")

    treatment_results = []
    control_results = []

    for i in range(args.trials):
        print(f"Trial {i + 1}/{args.trials}...", end=" ", flush=True)

        # Alternate order to reduce systematic order effects.
        if i % 2 == 0:
            control = run_worker(
                registry_path, admin_key_path, "control"
            )
            treatment = run_worker(
                registry_path, admin_key_path, "treatment"
            )
        else:
            treatment = run_worker(
                registry_path, admin_key_path, "treatment"
            )
            control = run_worker(
                registry_path, admin_key_path, "control"
            )

        control_results.append(control)
        treatment_results.append(treatment)

        print("done")

    # -----------------------------------------------------
    # Latency
    # -----------------------------------------------------

    load_times = [
        result["elapsed_ms"]
        for result in treatment_results
    ]

    # -----------------------------------------------------
    # Memory
    # -----------------------------------------------------

    memory_metrics = [
        "python_delta_bytes",
        "rss_delta_bytes",
        "uss_delta_bytes",
    ]

    memory_report = {}

    for metric in memory_metrics:
        treatment_values = [
            r[metric] for r in treatment_results
            if r[metric] is not None
        ]

        control_values = [
            r[metric] for r in control_results
            if r[metric] is not None
        ]

        # Paired, control-adjusted difference.
        adjusted_values = [
            treatment_results[i][metric]
            - control_results[i][metric]
            for i in range(args.trials)
            if treatment_results[i][metric] is not None
            and control_results[i][metric] is not None
        ]

        memory_report[metric] = {
            "treatment_delta_bytes": summarize(treatment_values),
            "control_delta_bytes": summarize(control_values),
            "control_adjusted_delta_bytes": summarize(adjusted_values),
            "control_adjusted_median_kib": round(
                bytes_to_kib(statistics.median(adjusted_values)), 3
            ) if adjusted_values else None,
        }

    # -----------------------------------------------------
    # Storage
    # -----------------------------------------------------

    storage_files = [
        Path(p).resolve() for p in args.storage_files
    ]

    storage_report = measure_storage(storage_files)

    # -----------------------------------------------------
    # Final report
    # -----------------------------------------------------

    report = {
        "configuration": {
            "trials": args.trials,
            "registry": str(registry_path),
            "admin_public_key": str(admin_key_path),
            "python_version": sys.version,
            "platform": sys.platform,
        },
        "registry_loading_time_ms": summarize(load_times),
        "memory": memory_report,
        "storage": storage_report,
        "registry_entries": treatment_results[-1]["registry_entries"],
        "raw_trials": {
            "treatment": treatment_results,
            "control": control_results,
        },
    }

    output_path = Path(args.output).resolve()

    output_path.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8",
    )

    # -----------------------------------------------------
    # Console summary
    # -----------------------------------------------------

    print("\n" + "=" * 60)
    print("RESOURCE BENCHMARK RESULTS")
    print("=" * 60)

    print("\nRegistry loading time:")
    for metric, value in summarize(load_times).items():
        print(f"  {metric:>8}: {value:.4f} ms")

    print("\nMemory variation (control-adjusted median):")

    for metric, label in [
        ("python_delta_bytes", "Python allocations"),
        ("rss_delta_bytes", "RSS"),
        ("uss_delta_bytes", "USS"),
    ]:
        value = memory_report[metric]["control_adjusted_median_kib"]

        if value is not None:
            print(f"  {label:>20}: {value:.3f} KiB")
        else:
            print(f"  {label:>20}: unavailable")

    print("\nDisk footprint:")
    print(f"  Total: {storage_report['total_kib']:.3f} KiB")

    for item in storage_report["files"]:
        print(
            f"  {item['file']:<35} "
            f"{item['bytes']:>8} bytes"
        )

    print("\nRegistry entries:", report["registry_entries"])
    print(f"\nFull results saved to: {output_path}")


# ---------------------------------------------------------
# CLI
# ---------------------------------------------------------

def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Benchmark memory, loading time and storage of MCP defense."
    )

    parser.add_argument(
        "--trials",
        type=int,
        default=10,
        help="Number of independent process trials (default: 10).",
    )

    parser.add_argument(
        "--registry",
        default=str(DEFAULT_REGISTRY),
        help="Path to the signed trust registry.",
    )

    parser.add_argument(
        "--admin-key",
        default=str(DEFAULT_ADMIN_KEY),
        help="Path to the administrator public key.",
    )

    parser.add_argument(
        "--output",
        default="resource_results.json",
        help="Output JSON file.",
    )

    parser.add_argument(
        "--storage-files",
        nargs="*",
        default=[str(p) for p in DEFAULT_STORAGE_FILES],
        help="Explicit list of files included in disk footprint.",
    )

    # Internal worker arguments.
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--mode", choices=["control", "treatment"])
    parser.add_argument("--worker-registry", dest="unused_registry")
    parser.add_argument("--worker-admin-key", dest="unused_admin_key")

    return parser.parse_args()


if __name__ == "__main__":
    args = parse_arguments()

    if args.worker:
        # Internal worker mode.
        worker(
            args.registry,
            args.admin_key,
            args.mode,
        )
    else:
        if args.trials < 2:
            raise ValueError("Use at least two trials.")

        run_benchmark(args)