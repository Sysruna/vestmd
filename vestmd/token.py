# SPDX-License-Identifier: Apache-2.0
"""Ed25519 Flat JWT (typ: 'vest+jwt') + RFC 9449 DPoP (cnf.jkt) verifier/signer + v2 Biscuit plugin interface."""
from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
from abc import ABC, abstractmethod
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vestmd.jcs import canonicalize_jcs


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + pad)


def ed25519_public_jwk(pub: Ed25519PublicKey) -> dict[str, str]:
    raw = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"crv": "Ed25519", "kty": "OKP", "x": b64u_encode(raw)}


def jwk_thumbprint_rfc7638(jwk: dict[str, str]) -> str:
    """RFC 7638 SHA-256 JWK thumbprint (used for DPoP cnf.jkt)."""
    canonical = canonicalize_jcs({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]})
    return b64u_encode(hashlib.sha256(canonical.encode("utf-8")).digest())


class TokenCodec(ABC):
    """Abstract token codec allowing v1 Ed25519 JWT and future v2 Eclipse Biscuit offline mesh plugins."""

    @abstractmethod
    def sign(self, claims: dict[str, Any], typ: str = "vest+jwt") -> str:
        ...

    @abstractmethod
    def verify(self, token: str, expected_typ: str = "vest+jwt") -> dict[str, Any]:
        ...


class Ed25519JwtCodec(TokenCodec):
    def __init__(self, private_key: Ed25519PrivateKey | None = None, kid: str = "vestmd-v1-key-1") -> None:
        self.private_key = private_key or Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key()
        self.kid = kid

    def jwks(self) -> dict[str, Any]:
        jwk = ed25519_public_jwk(self.public_key)
        jwk["kid"] = self.kid
        jwk["alg"] = "EdDSA"
        jwk["use"] = "sig"
        return {"keys": [jwk]}

    def sign(self, claims: dict[str, Any], typ: str = "vest+jwt") -> str:
        header = {"alg": "EdDSA", "typ": typ, "kid": self.kid}
        signing_input = f"{b64u_encode(json.dumps(header, separators=(',', ':')).encode())}.{b64u_encode(json.dumps(claims, separators=(',', ':')).encode())}"
        sig = self.private_key.sign(signing_input.encode("ascii"))
        return f"{signing_input}.{b64u_encode(sig)}"

    def verify(self, token: str, expected_typ: str = "vest+jwt") -> dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("Malformed JWT")
        header = json.loads(b64u_decode(parts[0]).decode("utf-8"))
        if header.get("alg") != "EdDSA" or header.get("typ") != expected_typ:
            raise ValueError(f"Invalid JWT header alg/typ: {header}")
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        self.public_key.verify(b64u_decode(parts[2]), signing_input)
        claims = json.loads(b64u_decode(parts[1]).decode("utf-8"))
        now = int(time.time())
        if int(claims.get("exp", 0)) <= now:
            raise ValueError("Token expired")
        return claims


def create_dpop_proof(
    holder_priv: Ed25519PrivateKey,
    htm: str,
    htu: str,
    access_token: str,
    jti: str | None = None,
    iat: int | None = None,
) -> str:
    """Helper for agents/tests to generate a valid RFC 9449 DPoP Proof JWT."""
    jwk = ed25519_public_jwk(holder_priv.public_key())
    header = {"alg": "EdDSA", "typ": "dpop+jwt", "jwk": jwk}
    ath = b64u_encode(hashlib.sha256(access_token.encode("ascii")).digest())
    payload = {
        "jti": jti or str(uuid.uuid4()),
        "htm": htm.upper(),
        "htu": htu,
        "iat": iat or int(time.time()),
        "ath": ath,
    }
    signing_input = f"{b64u_encode(json.dumps(header, separators=(',', ':')).encode())}.{b64u_encode(json.dumps(payload, separators=(',', ':')).encode())}"
    sig = holder_priv.sign(signing_input.encode("ascii"))
    return f"{signing_input}.{b64u_encode(sig)}"


def verify_dpop_proof(
    dpop_proof: str,
    expected_jkt: str,
    expected_htm: str,
    expected_htu: str,
    access_token: str,
    max_age_sec: int = 60,
) -> dict[str, Any]:
    """Verify RFC 9449 DPoP proof signature, cnf.jkt binding, htm, htu, ath, and freshness."""
    parts = dpop_proof.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed DPoP proof")
    header = json.loads(b64u_decode(parts[0]).decode("utf-8"))
    if header.get("typ") != "dpop+jwt" or header.get("alg") != "EdDSA":
        raise ValueError("Invalid DPoP header")
    jwk = header.get("jwk")
    if not isinstance(jwk, dict) or jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise ValueError("Unsupported DPoP JWK")
    if jwk_thumbprint_rfc7638(jwk) != expected_jkt:
        raise ValueError("DPoP key thumbprint mismatch (cnf.jkt)")

    pub = Ed25519PublicKey.from_public_bytes(b64u_decode(jwk["x"]))
    pub.verify(b64u_decode(parts[2]), f"{parts[0]}.{parts[1]}".encode("ascii"))

    claims = json.loads(b64u_decode(parts[1]).decode("utf-8"))
    if claims.get("htm", "").upper() != expected_htm.upper():
        raise ValueError("DPoP htm mismatch")
    if claims.get("htu") != expected_htu:
        raise ValueError("DPoP htu mismatch")
    expected_ath = b64u_encode(hashlib.sha256(access_token.encode("ascii")).digest())
    if claims.get("ath") != expected_ath:
        raise ValueError("DPoP ath (access token hash) mismatch")
    now = int(time.time())
    if abs(now - int(claims.get("iat", 0))) > max_age_sec:
        raise ValueError("DPoP proof expired or clock skew too large")
    return claims
