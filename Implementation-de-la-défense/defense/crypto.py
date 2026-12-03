"""Primitives : JCS (RFC 8785), ECDSA P-256 / SHA-256, signature brute r||s (64 octets)."""
import base64
import rfc8785
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)

SIG_ALG = "ES256"          # ECDSA P-256 + SHA-256


def canonical_bytes(obj) -> bytes:
    """Représentation JSON déterministe (même octets quel que soit l'ordre des clés)."""
    return rfc8785.dumps(obj)


def generate_keypair():
    return ec.generate_private_key(ec.SECP256R1())


def private_to_pem(k) -> bytes:
    return k.private_bytes(serialization.Encoding.PEM,
                           serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())


def public_to_pem(pub) -> str:
    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def load_private(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public_pem(pem: str):
    return serialization.load_pem_public_key(pem.encode())


def sign(private_key, obj) -> str:
    """Signe JCS(obj). Retourne r||s en base64 (64 octets bruts)."""
    der = private_key.sign(canonical_bytes(obj), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()


def verify(public_key, obj, sig_b64: str) -> bool:
    """True/False. Toute anomalie (base64, longueur, JCS, clé) -> False (fail-closed)."""
    try:
        raw = base64.b64decode(sig_b64, validate=True)
        if len(raw) != 64:
            return False
        der = encode_dss_signature(int.from_bytes(raw[:32], "big"),
                                   int.from_bytes(raw[32:], "big"))
        public_key.verify(der, canonical_bytes(obj), ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False
