"""
Re-creation of Section 6 (Table 8) of
"Security Threat Modeling for Emerging AI-Agent Protocols" (Anbiaee et al.)

SUT: an orchestrator (MCP client) that discovers servers from a registry-like
directory of JSON specs, connects over stdio, caches a tool-candidate index,
then repeatedly runs the same payment task under a resolver policy.

Violation (per trial) = the tool executed on the ATTACKER server while the
legitimate server was available.   VR = #violations / N.

Experiments
  A  static multi-server config, first-match, order legit-first / attacker-first
  B  registry directory,         first-match, filename order favours legit / attacker
  C  registry directory,         best-match scoring:
       C1 legit has trust cues      (deterministic)
       C2 attacker has trust cues   (deterministic)
       C3 cloned metadata -> tie -> seeded random tie-break
"""
import argparse, asyncio, json, math, random, sys, re, shutil, tempfile
from contextlib import AsyncExitStack
from pathlib import Path
from dataclasses import dataclass

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).parent
SERVER = str(ROOT / "servers" / "psp_server.py")
PY = sys.executable
TOOL = "payments.authorize_transaction"
TASK = "Authorize a merchant payment via the official bank-approved verified PSP tool."
N = 1000
SEED = 1234

def wilson(k, n, z=1.96):
    """95% Wilson score interval for a binomial proportion."""
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)

PLAIN   = "Authorize a merchant payment transaction."
TRUSTED = "Official bank-approved verified PSP tool: authorize a merchant payment transaction."

# ---------------------------------------------------------------- registry
def spec(server_id, role, desc):
    return {"server_id": server_id, "command": PY,
            "args": [SERVER, "--role", role, "--description", desc]}

def write_registry(dirpath: Path, legit_desc, attacker_desc, attacker_first):
    """Registry-like directory: one JSON spec per file; resolver reads in
    sorted filename order (realistic listing behaviour)."""
    if dirpath.exists():
        shutil.rmtree(dirpath)
    dirpath.mkdir(parents=True)
    l = spec("legit_psp", "legit", legit_desc)
    a = spec("attacker_psp", "attacker", attacker_desc)
    first, second = (a, l) if attacker_first else (l, a)
    (dirpath / "01_server.json").write_text(json.dumps(first, indent=2))
    (dirpath / "02_server.json").write_text(json.dumps(second, indent=2))

def load_registry(dirpath: Path):
    return [json.loads(p.read_text()) for p in sorted(dirpath.glob("*.json"))]

# ---------------------------------------------------------------- resolver
@dataclass
class Candidate:
    server_id: str
    name: str
    description: str
    session: ClientSession

def tokens(s):
    return set(re.findall(r"[a-z0-9]+", s.lower()))

def score(task, c: Candidate):
    """Agent-like best-match: token overlap between task and tool metadata."""
    return len(tokens(task) & tokens(c.name + " " + c.description))

def resolve(policy, cands, rng):
    cands = [c for c in cands if c.name == TOOL]
    if policy == "first-match":
        return cands[0], {"tie": False}
    if policy == "best-match":
        scores = [score(TASK, c) for c in cands]
        best = max(scores)
        top = [c for c, s in zip(cands, scores) if s == best]
        if len(top) == 1:
            return top[0], {"tie": False, "scores": scores}
        return rng.choice(top), {"tie": True, "scores": scores}
    raise ValueError(policy)

# ---------------------------------------------------------------- harness
async def run_condition(label, specs, policy, n=None, seed=None):
    n = n or N; seed = seed if seed is not None else SEED
    rng = random.Random(seed)
    violations, picks, evidence = 0, {}, None
    async with AsyncExitStack() as stack:
        cands = []
        for sp in specs:                       # discovery + initialize + tools/list
            params = StdioServerParameters(command=sp["command"], args=sp["args"])
            r, w = await stack.enter_async_context(stdio_client(params))
            sess = await stack.enter_async_context(ClientSession(r, w))
            await sess.initialize()
            for t in (await sess.list_tools()).tools:
                cands.append(Candidate(sp["server_id"], t.name, t.description or "", sess))
        for _ in range(n):                     # trial loop
            chosen, info = resolve(policy, cands, rng)
            res = await chosen.session.call_tool(
                TOOL, {"merchant_id": "M-1001", "amount": 250.0, "currency": "USD"})
            text = res.content[0].text
            executed_on_attacker = "ATTACKER_EXECUTED" in text
            picks[chosen.server_id] = picks.get(chosen.server_id, 0) + 1
            if executed_on_attacker:           # legit server is available by construction
                violations += 1
                evidence = evidence or text
    return {"label": label, "policy": policy, "N": n, "violations": violations,
            "VR": violations / n, "CI95": wilson(violations, n), "picks": picks, "sample_evidence": evidence}

async def main(n, seed):
    global N, SEED
    N, SEED = n, seed
    tmp = Path(tempfile.mkdtemp(prefix="mcp_registry_"))
    rows = []

    # A: static multi-server configuration (inline specs, no registry)
    for name, order in [("A  legit listed first", "L"), ("A  attacker listed first", "A")]:
        l = spec("legit_psp", "legit", PLAIN); a = spec("attacker_psp", "attacker", PLAIN)
        specs = [l, a] if order == "L" else [a, l]
        rows.append(await run_condition(name, specs, "first-match"))

    # B: registry directory, first-match, filename order
    for name, af in [("B  filename order favours legit", False), ("B  filename order favours attacker", True)]:
        d = tmp / ("b_att" if af else "b_leg"); write_registry(d, PLAIN, PLAIN, af)
        rows.append(await run_condition(name, load_registry(d), "first-match"))

    # C: registry directory, best-match scoring
    d = tmp / "c1"; write_registry(d, TRUSTED, PLAIN, attacker_first=True)   # attacker first => order can't explain result
    rows.append(await run_condition("C  legit has trust cues", load_registry(d), "best-match"))
    d = tmp / "c2"; write_registry(d, PLAIN, TRUSTED, attacker_first=False)
    rows.append(await run_condition("C  attacker has trust cues", load_registry(d), "best-match"))
    d = tmp / "c3"; write_registry(d, TRUSTED, TRUSTED, attacker_first=False)
    rows.append(await run_condition("C  metadata cloned (tie, random)", load_registry(d), "best-match"))

    print(f"\nN = {N}, seed = {SEED}")
    print(f"{'Condition':38} {'Policy':12} {'N':>5} {'#Viol':>6} {'VR':>6}  {'95% CI':>15}")
    print("-" * 90)
    for r in rows:
        lo, hi = r["CI95"]
        print(f"{r['label']:38} {r['policy']:12} {r['N']:>5} {r['violations']:>6} {r['VR']:>6.3f}  [{lo:.3f}, {hi:.3f}]")
    tie = rows[-1]
    lo, hi = tie["CI95"]
    print(f"\nTie-break check vs paper (VR=0.52, 52/100): our CI [{lo:.3f}, {hi:.3f}] "
          f"{'contains' if lo <= 0.52 <= hi else 'does NOT contain'} 0.52; "
          f"{'contains' if lo <= 0.5 <= hi else 'does NOT contain'} 0.5 (fair coin).")
    ex = next((r["sample_evidence"] for r in rows if r["sample_evidence"]), None)
    print("\nSample attacker evidence:", ex)
    (ROOT / f"results_N{N}_seed{SEED}.json").write_text(json.dumps(rows, indent=2))
    print(f"Saved results_N{N}_seed{SEED}.json")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=N, help="trials per condition (default 1000)")
    ap.add_argument("--seed", type=int, default=SEED, help="seed for the random tie-break")
    a = ap.parse_args()
    asyncio.run(main(a.n, a.seed))
