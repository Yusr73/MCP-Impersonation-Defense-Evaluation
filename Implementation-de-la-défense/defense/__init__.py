"""Couche de défense côté client contre l'usurpation d'outils MCP.

Modules (cf. conception, section 3) :
  crypto    - canonicalisation JCS + signature/vérification ECDSA P-256
  verifier  - Vérificateur de signatures (sans état)
  registry  - Service de registre signé (nom -> clés autorisées)
  decision  - Service de décision (PDP), fail-closed + journal d'audit
"""
from .decision import DecisionService, ToolAnnouncement, Decision
from .registry import Registry, RegistryError
from .verifier import verify_definition
