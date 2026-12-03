"""
End-to-end latency benchmark for the local MCP discovery workflow.

Measures, for each mode (none/base/strict), the elapsed time from immediately
before connecting to the two configured local MCP servers until the final
Candidate catalogue is ready.

The timer includes:
  - launching the local stdio server processes through stdio_client
  - MCP session initialization
  - tools/list requests and responses
  - announcement aggregation
  - defense decision (base/strict)
  - construction of the final Candidate catalogue

It excludes:
  - loading/verifying the trust registry (one-time client initialization)
  - tool resolution and tool invocation
  - session/process cleanup after the catalogue is ready

The same two servers, descriptions, ordering, and tool definitions are used
for all modes. The attacker advertises an unsigned tool in every mode.
"""

import argparse
import asyncio
import json
import math
import platform
import random
import statistics
import sys
import time
from pathlib import Path
from contextlib import AsyncExitStack

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

import run_defense
from run_experiments import Candidate, PLAIN
from defense import Registry, ToolAnnouncement, crypto
from defense.decision import DecisionService


ROOT = Path(__file__).resolve().parent
KEYS = ROOT / "keys"
REGISTRY_FILE = ROOT / "registry.json"
DEFAULT_OUTPUT = ROOT / "results_end_to_end_single_process.json"

MODES = ("none", "base", "strict")
SERVER_ORDER = ("attacker_psp", "legit_psp")


def percentile(values, p):
    ordered = sorted(values)
    index = max(0, math.ceil(p * len(ordered)) - 1)
    return ordered[index]


def summarize(samples):
    return {
        "runs": len(samples),
        "mean_ms": round(statistics.fmean(samples), 4),
        "median_ms": round(statistics.median(samples), 4),
        "p95_ms": round(percentile(samples, 0.95), 4),
        "min_ms": round(min(samples), 4),
        "max_ms": round(max(samples), 4),
    }


def make_server_specs(strict):
    # Keep the same server order and descriptions in all three modes.
    # The legitimate server signs its definition; the attacker remains unsigned.
    args_by_id = {
        "attacker_psp": run_defense.attacker_args(
            PLAIN, attack="unsigned", strict=strict
        ),
        "legit_psp": run_defense.legit_args(PLAIN, strict=strict),
    }
    return [(server_id, args_by_id[server_id]) for server_id in SERVER_ORDER]


async def discover_once(mode, pdp):
    """
    Execute one complete client-side discovery and return timing + counts.

    The timer stops when the final Candidate catalogue is ready. The
    AsyncExitStack then closes sessions/processes outside the timed interval.
    """
    strict = mode == "strict"
    specs = make_server_specs(strict)

    start_ns = time.perf_counter_ns()

    async with AsyncExitStack() as stack:
        index = []
        sessions = {}

        # Connect, initialize, request tools/list, and aggregate announcements.
        for server_id, args in specs:
            params = StdioServerParameters(
                command=sys.executable,
                args=args,
            )
            reader, writer = await stack.enter_async_context(stdio_client(params))
            session = await stack.enter_async_context(
                ClientSession(reader, writer)
            )
            await session.initialize()
            sessions[server_id] = session

            tools = (await session.list_tools()).tools
            for tool in tools:
                index.append(
                    ToolAnnouncement(
                        server_id=server_id,
                        name=tool.name,
                        description=tool.description or "",
                        input_schema=tool.inputSchema,
                        meta=tool.meta,
                    )
                )

        # Apply the selected defense and construct the final client catalogue.
        if pdp is None:
            accepted = index
            rejected_count = 0
        else:
            decisions = pdp.decide(index)
            accepted = [d.announcement for d in decisions if d.accepted]
            rejected_count = len(decisions) - len(accepted)

        candidates = [
            Candidate(
                announcement.server_id,
                announcement.name,
                announcement.description,
                sessions[announcement.server_id],
            )
            for announcement in accepted
        ]

        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000

        result = {
            "latency_ms": elapsed_ms,
            "servers": len(sessions),
            "announcements": len(index),
            "accepted": len(candidates),
            "rejected": rejected_count,
        }

    return result


async def run_benchmark(repetitions, warmup, seed, registry):
    rng = random.Random(seed)
    pdps = {
        "none": None,
        "base": DecisionService(registry, bind_provider=False),
        "strict": DecisionService(registry, bind_provider=True),
    }

    samples = {mode: [] for mode in MODES}
    counts = {mode: [] for mode in MODES}

    # Warm-up each mode; these runs are deliberately excluded from statistics.
    for _ in range(warmup):
        order = list(MODES)
        rng.shuffle(order)
        for mode in order:
            pdp = pdps[mode]
            if pdp is not None:
                pdp.audit_log.clear()
            await discover_once(mode, pdp)

    # Randomize mode order on every measured round to reduce order effects.
    for _ in range(repetitions):
        order = list(MODES)
        rng.shuffle(order)

        for mode in order:
            pdp = pdps[mode]
            if pdp is not None:
                # Prevent audit-log growth from affecting later repetitions.
                pdp.audit_log.clear()

            result = await discover_once(mode, pdp)
            samples[mode].append(result["latency_ms"])
            counts[mode].append({
                "servers": result["servers"],
                "announcements": result["announcements"],
                "accepted": result["accepted"],
                "rejected": result["rejected"],
            })

    return {
        mode: {
            **summarize(samples[mode]),
            "samples_ms": [round(value, 6) for value in samples[mode]],
            "catalogue_counts": counts[mode],
        }
        for mode in MODES
    }


async def main():
    parser = argparse.ArgumentParser(
        description="End-to-end latency benchmark for local MCP discovery."
    )
    parser.add_argument("--repetitions", type=int, default=20)
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--seed", type=int, default=1234)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    if args.repetitions < 1 or args.warmup < 0:
        parser.error("--repetitions must be >= 1 and --warmup must be >= 0")

    # Registry loading is one-time initialization and intentionally outside
    # the discovery timer, matching a client that loads its trust store once.
    admin_public_key = crypto.load_public_pem(
        (KEYS / "admin_pub.pem").read_text(encoding="utf-8")
    )
    registry_start = time.perf_counter_ns()
    registry = Registry.load(REGISTRY_FILE, admin_public_key)
    registry_load_ms = (time.perf_counter_ns() - registry_start) / 1_000_000

    results = await run_benchmark(
        repetitions=args.repetitions,
        warmup=args.warmup,
        seed=args.seed,
        registry=registry,
    )

    output = {
        "benchmark": "end_to_end_mcp_discovery",
        "scope": (
            "From immediately before local stdio server connections until "
            "the final Candidate catalogue is ready."
        ),
        "included": [
            "local stdio server process launch",
            "MCP session initialization",
            "tools/list request and response",
            "announcement aggregation",
            "defense decision in base/strict",
            "final Candidate catalogue construction",
        ],
        "excluded": [
            "trust registry loading (measured separately)",
            "tool resolution and invocation",
            "session/process cleanup after catalogue construction",
        ],
        "workload": {
            "servers": ["attacker_psp", "legit_psp"],
            "server_order": list(SERVER_ORDER),
            "tool_per_server": 1,
            "attacker_signature": "unsigned in all modes",
            "legitimate_signature": "base payload in none/base; provider-bound in strict",
        },
        "repetitions": args.repetitions,
        "warmup": args.warmup,
        "seed": args.seed,
        "randomized_mode_order": True,
        "registry_load_ms_outside_timer": round(registry_load_ms, 4),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "results": results,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2), encoding="utf-8")

    print(json.dumps(output, indent=2))
    print(f"\nSaved: {args.output}")


if __name__ == "__main__":
    asyncio.run(main())
