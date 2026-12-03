"""Service de décision (PDP) : politique fail-closed + journal d'audit."""
import time
from dataclasses import dataclass, field
from typing import Optional
from .verifier import build_signed_payload, verify_definition

SIG_META_KEY = "io.mcp-defense/signature"   # clé dans le champ `meta` de l'outil

# Codes de motif
OK = "OK"
UNKNOWN_NAME = "UNKNOWN_NAME"
MISSING_SIGNATURE = "MISSING_SIGNATURE"
INVALID_SIGNATURE = "INVALID_SIGNATURE"
PROVIDER_MISMATCH = "PROVIDER_MISMATCH"
TIMEOUT = "TIMEOUT"
ERROR = "ERROR"


@dataclass
class ToolAnnouncement:
    server_id: str          # serveur auquel le client est réellement connecté (config, hors bande)
    name: str
    description: str
    input_schema: dict
    meta: Optional[dict] = None


@dataclass
class Decision:
    announcement: ToolAnnouncement
    accepted: bool
    reason: str
    key_id: Optional[str] = None
    latency_us: float = 0.0
    timestamp: float = field(default_factory=time.time)


class DecisionService:
    def __init__(self, registry, bind_provider=True, timeout_ms=50.0):
        """bind_provider=False : conception de base (signature sur la définition seule).
        bind_provider=True  : le server_id est inclus dans le payload signé ET doit égaler
                              le serveur réellement connecté (empêche le rejeu)."""
        self.registry = registry
        self.bind_provider = bind_provider
        self.timeout_ms = timeout_ms
        self.audit_log: list[dict] = []

    # --- une annonce -------------------------------------------------------
    def _decide_one(self, a: ToolAnnouncement) -> Decision:
        keys = self.registry.lookup(a.name)                           # étape 2
        if not keys:                                                  # étape 3
            return Decision(a, False, UNKNOWN_NAME)
        claim = (a.meta or {}).get(SIG_META_KEY)
        if not isinstance(claim, dict) or not claim.get("sig"):
            return Decision(a, False, MISSING_SIGNATURE)
        provider_id = None
        if self.bind_provider:
            provider_id = claim.get("provider_id")
            if provider_id != a.server_id:                            # rejeu d'un autre fournisseur
                return Decision(a, False, PROVIDER_MISMATCH)
        definition = build_signed_payload(a.name, a.description, a.input_schema, provider_id)
        for entry in keys:                                            # étape 4
            if self.bind_provider and entry["server_id"] != a.server_id:
                continue                                              # clé d'un autre fournisseur
            if verify_definition(definition, claim["sig"], entry["public_key"]):
                return Decision(a, True, OK, key_id=entry["key_id"])  # 4(b)
        return Decision(a, False, INVALID_SIGNATURE)                  # étape 5

    # --- l'index complet (appelé par le PEP) -------------------------------
    def decide(self, index: list) -> list:
        out = []
        for a in index:
            t0 = time.perf_counter()
            try:
                d = self._decide_one(a)
            except Exception:                  # fail-closed : toute erreur interne = rejet
                d = Decision(a, False, ERROR)
            elapsed = time.perf_counter() - t0
            d.latency_us = elapsed * 1e6
            if d.accepted and elapsed * 1000 > self.timeout_ms:
                d.accepted, d.reason = False, TIMEOUT
            out.append(d)
            self.audit_log.append({                                   # étape 6
                "ts": d.timestamp, "tool": a.name, "server_id": a.server_id,
                "accepted": d.accepted, "reason": d.reason, "key_id": d.key_id,
                "latency_us": round(d.latency_us, 1)})
        return out
