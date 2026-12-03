# Défense côté client contre l'usurpation d'outils MCP

    pip install -r requirements.txt
    python setup_keys.py                 # clés + registry.json signé (rôle de l'admin)
    python -m pytest tests               # tests unitaires de la défense
    python run_experiments.py --n 100    # partie 1 : baseline (sans défense)
    python run_defense.py --n 100        # partie 2 : matrice avec/sans défense

- `defense/crypto.py`    JCS (RFC 8785) + ECDSA P-256/SHA-256, signature brute 64 octets
- `defense/verifier.py`  vérificateur sans état
- `defense/registry.py`  registre signé -> hash map
- `defense/decision.py`  PDP fail-closed + journal d'audit
- `run_defense.py`       PEP (filtre entre tools/list et la résolution) + banc d'essai
- Modes : `base` (conception d'origine) et `strict` (server_id lié au payload signé, anti-rejeu)
