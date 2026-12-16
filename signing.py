"""Ed25519 entitlement signatures shared by the verifier and local clients."""
import base64
import json
import time
from typing import Dict, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def generate_keypair() -> Tuple[str, str]:
    private = Ed25519PrivateKey.generate()
    private_raw = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                         serialization.NoEncryption())
    public_raw = private.public_key().public_bytes(serialization.Encoding.Raw,
                                                   serialization.PublicFormat.Raw)
    return _b64(private_raw), _b64(public_raw)


def sign_entitlement(account: Dict, private_key: str, ttl_seconds: int = 60,
                     now: Optional[float] = None) -> str:
    issued = int(time.time() if now is None else now)
    claims = {
        "sub": account["id"],
        "username": account["username"],
        "is_admin": account["is_admin"],
        "allowed_targets": account["allowed_targets"],
        "exp": issued + ttl_seconds,
        "iat": issued,
        "iss": "vulnscope-verification",
    }
    payload = _b64(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    key = Ed25519PrivateKey.from_private_bytes(_unb64(private_key))
    return payload + "." + _b64(key.sign(payload.encode("ascii")))


def verify_entitlement(token: str, public_key: str, now: Optional[float] = None) -> Optional[Dict]:
    try:
        payload, signature = token.split(".", 1)
        key = Ed25519PublicKey.from_public_bytes(_unb64(public_key))
        key.verify(_unb64(signature), payload.encode("ascii"))
        claims = json.loads(_unb64(payload).decode("utf-8"))
        current = time.time() if now is None else now
        if claims.get("iss") != "vulnscope-verification" or claims.get("exp", 0) <= current:
            return None
        if not isinstance(claims.get("sub"), int) or not isinstance(claims.get("allowed_targets"), list):
            return None
        if not isinstance(claims.get("is_admin"), bool) or not isinstance(claims.get("username"), str):
            return None
        return claims
    except (InvalidSignature, ValueError, TypeError, UnicodeError, json.JSONDecodeError):
        return None