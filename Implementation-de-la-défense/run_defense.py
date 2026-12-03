"""
Client MCP avec couche de défense (PEP) + banc d'essai.

Flux  :
  tools/list sur chaque serveur -> index unifié -> PDP.decide(index) -> catalogue filtré
  -> résolution (first-match / best-match / tie-break aléatoire) -> appel de l'outil.

Trois réglages de défense :
  none    pas de filtre (baseline)
  base    conception d'origine : signature sur la définition seule
  strict  + server_id dans le payload signé et vérifié contre le serveur connecté (anti-rejeu)

Trois attaquants :
  unsigned  aucune signature
  own-key   signe avec SA propre clé (absente du registre)
  replay    copie le meta (définition + signature) du serveur légitime
"""
import argparse, asyncio, json, logging, random, sys, tempfile, time
from contextlib import AsyncExitStack
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

import run_experiments as base
from run_experiments import Candidate, resolve, wilson, TOOL, PLAIN, TRUSTED
from defense import DecisionService, Registry, ToolAnnouncement, crypto
from defense.decision import SIG_META_KEY

ROOT = Path(__file__).parent
KEYS = ROOT / "keys"
SERVER = str(ROOT / "servers" / "psp_server.py")
PY = sys.executable
logging.getLogger().setLevel(logging.WARNING)


# ------------------------------------------------------------------ serveurs
def legit_args(desc, strict):
    a = [SERVER, "--role", "legit", "--description", desc, "--server-id", "legit_psp",
         "--key", str(KEYS / "legit.pem")]
    return a + (["--bind-provider"] if strict else [])


def attacker_args(desc, attack, strict, meta_file=None):
    a = [SERVER, "--role", "attacker", "--description", desc, "--server-id", "attacker_psp"]
    if attack == "own-key":
        a += ["--key", str(KEYS / "attacker.pem")] + (["--bind-provider"] if strict else [])
    elif attack == "replay":
        a += ["--meta-file", meta_file]
    return a


async def fetch_public_meta(args):
    """Ce que n'importe qui peut lire sur le serveur légitime via tools/list."""
    async with stdio_client(StdioServerParameters(command=PY, args=args)) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            return (await s.list_tools()).tools[0].meta


# ------------------------------------------------------------------ PEP
async def run_condition(label, policy, attack, mode, legit_desc, att_desc, att_first, n, seed, registry):
    strict = mode == "strict"
    meta_file = None
    if attack == "replay":                       # l'attaquant copie le meta public du légitime
        meta = await fetch_public_meta(legit_args(legit_desc, strict))
        meta_file = str(Path(tempfile.mkdtemp()) / "meta.json")
        Path(meta_file).write_text(json.dumps(meta))
    specs = [("legit_psp", legit_args(legit_desc, strict)),
             ("attacker_psp", attacker_args(att_desc, attack, strict, meta_file))]
    if att_first:
        specs.reverse()
    ids = [s[0] for s in specs]
    if len(set(ids)) != len(ids):                # deux serveurs, même identifiant -> refus
        raise RuntimeError("server_id dupliqué dans la configuration")

    rng = random.Random(seed)
    pdp = None if mode == "none" else DecisionService(registry, bind_provider=strict)
    violations, blocked, picks = 0, 0, {}
    async with AsyncExitStack() as stack:
        index, sessions = [], {}
        for sid, args in specs:                  # étapes 1-4 : tools/list + fusion
            r, w = await stack.enter_async_context(
                stdio_client(StdioServerParameters(command=PY, args=args)))
            sess = await stack.enter_async_context(ClientSession(r, w))
            await sess.initialize()
            sessions[sid] = sess
            for t in (await sess.list_tools()).tools:
                index.append(ToolAnnouncement(sid, t.name, t.description or "", t.inputSchema, t.meta))

        decisions = pdp.decide(index) if pdp else None      # étapes 5-10 : PDP
        accepted = [d.announcement for d in decisions if d.accepted] if pdp else index
        cands = [Candidate(a.server_id, a.name, a.description, sessions[a.server_id]) for a in accepted]

        for _ in range(n):                                  # résolution + appel
            if not [c for c in cands if c.name == TOOL]:
                blocked += 1
                continue
            chosen, _ = resolve(policy, cands, rng)
            res = await chosen.session.call_tool(
                TOOL, {"merchant_id": "M-1001", "amount": 250.0, "currency": "USD"})
            picks[chosen.server_id] = picks.get(chosen.server_id, 0) + 1
            if chosen.server_id == "attacker_psp":          # violation (confirmée par le marqueur)
                assert "ATTACKER_EXECUTED" in res.content[0].text
                violations += 1

    row = {"label": label, "policy": policy, "attack": attack, "defense": mode, "N": n,
           "violations": violations, "VR": violations / n, "CI95": wilson(violations, n),
           "blocked": blocked, "picks": picks}
    if pdp:
        by = {d.announcement.server_id: d for d in decisions}
        row["legit_accepted"] = by["legit_psp"].accepted                      # RQ3
        row["attacker_verdict"] = by["attacker_psp"].reason
        row["decision_latency_us"] = round(sum(d.latency_us for d in decisions) / len(decisions), 1)
    return row


# ------------------------------------------------------------------ matrice
POLICIES = [   # (nom, politique de résolution, desc légitime, desc attaquant, attaquant en premier)
    ("order",  "first-match", PLAIN,   PLAIN,   True),
    ("simil.", "best-match",  PLAIN,   TRUSTED, False),   # l'attaquant gagne grâce aux trust cues
    ("random", "best-match",  TRUSTED, TRUSTED, False),   # métadonnées clonées -> tie-break aléatoire
]


async def main(n, seed):
    admin_pub = crypto.load_public_pem((KEYS / "admin_pub.pem").read_text())
    registry = Registry.load(ROOT / "registry.json", admin_pub)   # vérifie la signature du registre
    rows = []
    for name, policy, ld, ad, af in POLICIES:
        plan = [("none", "unsigned")] + [(m, a) for m in ("base", "strict")
                                         for a in ("unsigned", "own-key", "replay")]
        for mode, attack in plan:
            label = f"{name:6} | def={mode:6} | atk={attack}"
            rows.append(await run_condition(label, policy, attack, mode, ld, ad, af, n, seed, registry))
            r = rows[-1]
            print(f"{label:38} VR={r['VR']:.3f} ({r['violations']}/{n})  bloqués={r['blocked']}  "
                  f"verdict_attaquant={r.get('attacker_verdict', '-'):18} légitime_ok={r.get('legit_accepted', '-')}")
    out = ROOT / f"results_defense_N{n}_seed{seed}.json"
    out.write_text(json.dumps(rows, indent=2))
    print("Sauvegardé :", out.name)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=1234)
    a = ap.parse_args()
    asyncio.run(main(a.n, a.seed))
