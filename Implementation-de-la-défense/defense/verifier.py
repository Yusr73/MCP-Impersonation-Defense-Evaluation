"""Vérificateur de signatures : sans état, ne contacte ni serveur ni registre."""
from . import crypto


def build_signed_payload(name, description, input_schema, provider_id=None) -> dict:
    """Ce qui est signé. `provider_id` n'est inclus qu'en mode 'liaison au fournisseur'."""
    p = {"name": name, "description": description or "", "inputSchema": input_schema}
    if provider_id is not None:
        p["provider_id"] = provider_id
    return p


def verify_definition(definition: dict, signature: str, public_key) -> bool:
    """Entrées : définition (dict), signature (base64), UNE clé publique. Sortie : bool."""
    if not signature or public_key is None or not isinstance(definition, dict):
        return False
    return crypto.verify(public_key, definition, signature)
