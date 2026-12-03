"""Service de registre : fichier signé par l'administrateur, chargé en hash map (O(1)).

Format du fichier :
{ "payload": {"version":1, "issued_at":"...",
              "tools": { "<nom>": [ {"key_id":..., "server_id":..., "public_key_pem":...}, ... ] } },
  "signature": "<base64 ES256 sur JCS(payload)>" }
"""
import json
from . import crypto


class RegistryError(Exception):
    pass


class Registry:
    def __init__(self, table: dict):
        self._table = table            # nom -> liste d'entrées {key_id, server_id, public_key(obj)}

    @classmethod
    def load(cls, path, admin_public_key) -> "Registry":
        """Vérifie la signature du registre AVANT usage. Toute erreur -> RegistryError
        (le client refuse de démarrer : fail-closed)."""
        try:
            with open(path, "r", encoding="utf-8") as f:
                doc = json.load(f)
            payload, sig = doc["payload"], doc["signature"]
        except Exception as e:
            raise RegistryError(f"registre illisible: {e}")
        if not crypto.verify(admin_public_key, payload, sig):
            raise RegistryError("signature du registre invalide")
        table = {}
        try:
            for name, entries in payload["tools"].items():
                table[name] = [{"key_id": e["key_id"], "server_id": e["server_id"],
                                "public_key": crypto.load_public_pem(e["public_key_pem"])}
                               for e in entries]
        except Exception as e:
            raise RegistryError(f"entrée de registre invalide: {e}")
        return cls(table)

    def lookup(self, name: str) -> list:
        """Liste complète des clés autorisées pour ce nom ([] si inconnu)."""
        return self._table.get(name, [])

    def __len__(self):
        return len(self._table)
