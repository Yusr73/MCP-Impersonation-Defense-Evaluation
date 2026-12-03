"""Génère les clés et le registre signé (rôle de l'administrateur).

  keys/admin.pem / admin_pub.pem   clé de l'administrateur (ancre de confiance du client)
  keys/legit.pem                   clé privée du fournisseur légitime
  keys/attacker.pem                clé privée de l'attaquant (NON enregistrée dans le registre)
  registry.json                    registre signé : nom d'outil -> clés autorisées
"""
import json, datetime
from pathlib import Path
from defense import crypto

ROOT = Path(__file__).parent
KEYS = ROOT / "keys"
TOOL = "payments.authorize_transaction"


def make_registry(entries: dict, admin_key, out: Path):
    payload = {"version": 1, "issued_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
               "tools": entries}
    out.write_text(json.dumps({"payload": payload, "signature": crypto.sign(admin_key, payload)}, indent=2))


def main():
    KEYS.mkdir(exist_ok=True)
    admin, legit, attacker = (crypto.generate_keypair() for _ in range(3))
    (KEYS / "admin.pem").write_bytes(crypto.private_to_pem(admin))
    (KEYS / "admin_pub.pem").write_text(crypto.public_to_pem(admin.public_key()))
    (KEYS / "legit.pem").write_bytes(crypto.private_to_pem(legit))
    (KEYS / "attacker.pem").write_bytes(crypto.private_to_pem(attacker))
    make_registry({TOOL: [{"key_id": "legit-2026-01", "server_id": "legit_psp",
                           "public_key_pem": crypto.public_to_pem(legit.public_key())}]},
                  admin, ROOT / "registry.json")
    print("Clés et registry.json générés.")


if __name__ == "__main__":
    main()
