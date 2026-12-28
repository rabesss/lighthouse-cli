"""Format-aware helpers for manipulating sealed test artifacts.

The reference CLI uses a Fernet envelope (``credential_store.py``); the native
fixture uses PBKDF2-HMAC-SHA256 + AES-256-GCM (``blood/lh/store.blood``).
These helpers are test-only: they read and rewrite fixtures to set up stale
metadata or rewind a TOTP reservation so tests do not sleep into the next
30-second window.  They never weaken CLI-side assertions and never print
secrets.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import time
from pathlib import Path
from typing import Any, Callable

from .harness import REF_DEPS

NATIVE_ITERATIONS = 600_000
NATIVE_AAD = "lh-v1|session|{origin}"


def _ensure_crypto_path() -> None:
    if str(REF_DEPS) not in sys.path:
        sys.path.insert(0, str(REF_DEPS))


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


# ---------------------------------------------------------------------------
# Native AES-256-GCM session envelope
# ---------------------------------------------------------------------------

def native_derive_key(passphrase: str, salt: bytes, iterations: int = NATIVE_ITERATIONS) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, dklen=32)


def native_envelope_fields(doc: dict[str, Any]) -> tuple[bytes, bytes, int, str, bytes]:
    """Return ``(salt, nonce, iterations, origin, ciphertext)`` without requiring reference names."""
    salt_b64 = doc.get("salt")
    if not isinstance(salt_b64, str):
        salt_b64 = doc.get("kdf_salt")
    nonce_b64 = doc.get("nonce")
    iterations = doc.get("iterations", doc.get("kdf_iterations"))
    origin = doc.get("origin")
    ciphertext_b64 = doc.get("ciphertext")
    if (
        not isinstance(salt_b64, str)
        or not isinstance(nonce_b64, str)
        or not isinstance(iterations, int)
        or isinstance(iterations, bool)
        or not isinstance(origin, str)
        or not isinstance(ciphertext_b64, str)
    ):
        raise AssertionError("native session envelope is missing crypto fields")
    return (
        _b64d(salt_b64),
        _b64d(nonce_b64),
        iterations,
        origin,
        _b64d(ciphertext_b64),
    )


def native_encrypt_document(
    doc: dict[str, Any],
    passphrase: str,
    *,
    plaintext: dict[str, Any],
    new_nonce: bool = True,
) -> dict[str, Any]:
    _ensure_crypto_path()
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    salt, nonce, iterations, origin, _ = native_envelope_fields(doc)
    if new_nonce:
        nonce = os.urandom(12)
    key = native_derive_key(passphrase, salt, iterations)
    encoded = json.dumps(plaintext, separators=(",", ":")).encode("utf-8")
    sealed = AESGCM(key).encrypt(nonce, encoded, NATIVE_AAD.format(origin=origin).encode("utf-8"))
    updated = dict(doc)
    updated["nonce"] = _b64e(nonce)
    updated["ciphertext"] = _b64e(sealed)
    return updated


def native_decrypt_document(doc: dict[str, Any], passphrase: str) -> dict[str, Any]:
    _ensure_crypto_path()
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    salt, nonce, iterations, origin, sealed = native_envelope_fields(doc)
    key = native_derive_key(passphrase, salt, iterations)
    plain = AESGCM(key).decrypt(nonce, sealed, NATIVE_AAD.format(origin=origin).encode("utf-8"))
    value = json.loads(plain.decode("utf-8"))
    if not isinstance(value, dict):
        raise AssertionError("native session plaintext is not a JSON object")
    return value


def native_write_session_envelope(
    path: Path,
    *,
    origin: str,
    cookies: dict[str, str],
    passphrase: str,
    extracted_at_unix: int | None = None,
) -> None:
    _ensure_crypto_path()
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = native_derive_key(passphrase, salt, NATIVE_ITERATIONS)
    secret = {
        "origin": origin,
        "cookies": {
            "d2lSameSiteCanaryA": cookies["d2lSameSiteCanaryA"],
            "d2lSameSiteCanaryB": cookies["d2lSameSiteCanaryB"],
            "d2lSecureSessionVal": cookies["d2lSecureSessionVal"],
            "d2lSessionVal": cookies["d2lSessionVal"],
        },
        "extracted_at_unix": int(time.time()) if extracted_at_unix is None else int(extracted_at_unix),
    }
    plaintext = json.dumps(secret, separators=(",", ":")).encode("utf-8")
    sealed = AESGCM(key).encrypt(nonce, plaintext, NATIVE_AAD.format(origin=origin).encode("utf-8"))
    envelope = {
        "version": 1,
        "purpose": "session",
        "origin": origin,
        "key_source": "passphrase",
        "kdf": "pbkdf2-sha256",
        "iterations": NATIVE_ITERATIONS,
        "salt": _b64e(salt),
        "nonce": _b64e(nonce),
        "ciphertext": _b64e(sealed),
    }
    path.write_text(json.dumps(envelope), encoding="utf-8")
    path.chmod(0o600)


def native_rewrite_session(path: Path, passphrase: str, **changes: Any) -> None:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise AssertionError("native session envelope is not a JSON object")
    plaintext = native_decrypt_document(doc, passphrase)
    plaintext.update(changes)
    updated = native_encrypt_document(doc, passphrase, plaintext=plaintext)
    path.write_text(json.dumps(updated), encoding="utf-8")
    path.chmod(0o600)


def native_decrypt_artifact(path: Path, passphrase: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Decrypt any native ``seal_blob`` artifact using its recorded purpose/origin."""
    _ensure_crypto_path()
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise AssertionError("native artifact envelope is not an object")
    if (
        doc.get("version") != 1
        or not isinstance(doc.get("purpose"), str)
        or not doc["purpose"]
        or doc.get("key_source") != "passphrase"
        or doc.get("kdf") != "pbkdf2-sha256"
        or doc.get("iterations") != NATIVE_ITERATIONS
        or not isinstance(doc.get("origin"), str)
        or not doc["origin"]
    ):
        raise AssertionError("native artifact envelope metadata mismatch")
    salt = _b64d(doc.get("salt")) if isinstance(doc.get("salt"), str) else b""
    nonce = _b64d(doc.get("nonce")) if isinstance(doc.get("nonce"), str) else b""
    sealed = _b64d(doc.get("ciphertext")) if isinstance(doc.get("ciphertext"), str) else b""
    if len(salt) != 16 or len(nonce) != 12 or len(sealed) < 16:
        raise AssertionError("native artifact crypto fields have unexpected sizes")
    key = native_derive_key(passphrase, salt, NATIVE_ITERATIONS)
    aad = f"lh-v1|{doc['purpose']}|{doc['origin']}".encode("utf-8")
    plain = AESGCM(key).decrypt(nonce, sealed, aad)
    parsed = json.loads(plain.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise AssertionError("native artifact plaintext is not a JSON object")
    return doc, parsed


def native_rewrite_artifact(
    path: Path,
    passphrase: str,
    mutator: Callable[[dict[str, Any]], None],
) -> None:
    """Rewrite a native ``seal_blob`` artifact with a fresh nonce."""
    _ensure_crypto_path()
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    doc, payload = native_decrypt_artifact(path, passphrase)
    mutator(payload)
    salt = _b64d(doc["salt"])
    nonce = os.urandom(12)
    key = native_derive_key(passphrase, salt, NATIVE_ITERATIONS)
    aad = f"lh-v1|{doc['purpose']}|{doc['origin']}".encode("utf-8")
    plain = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    updated = dict(doc)
    updated["nonce"] = _b64e(nonce)
    updated["ciphertext"] = _b64e(AESGCM(key).encrypt(nonce, plain, aad))
    path.write_text(json.dumps(updated), encoding="utf-8")
    path.chmod(0o600)


def native_decrypt_keyring_artifact(
    path: Path, key_bytes: bytes
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Decrypt a native secret-service-sealed artifact using the raw 32-byte key."""
    _ensure_crypto_path()
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise AssertionError("native keyring artifact envelope is not an object")
    if (
        doc.get("version") != 1
        or not isinstance(doc.get("purpose"), str)
        or not doc["purpose"]
        or doc.get("key_source") != "keyring"
        or doc.get("kdf") != "secret-service"
        or doc.get("iterations") != 0
        or doc.get("salt") not in ("", None)
        or not isinstance(doc.get("origin"), str)
        or not doc["origin"]
    ):
        raise AssertionError("native keyring artifact envelope metadata mismatch")
    if len(key_bytes) != 32:
        raise AssertionError("native keyring key has unexpected length")
    nonce = _b64d(doc.get("nonce")) if isinstance(doc.get("nonce"), str) else b""
    sealed = _b64d(doc.get("ciphertext")) if isinstance(doc.get("ciphertext"), str) else b""
    if len(nonce) != 12 or len(sealed) < 16:
        raise AssertionError("native keyring artifact crypto field sizes are wrong")
    aad = f"lh-v1|{doc['purpose']}|{doc['origin']}".encode("utf-8")
    plain = AESGCM(key_bytes).decrypt(nonce, sealed, aad)
    parsed = json.loads(plain.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise AssertionError("native keyring artifact plaintext is not an object")
    return doc, parsed


def reference_decrypt_keyring_artifact(
    path: Path, key_text: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Decrypt a reference keyring-sealed artifact using its Fernet key text."""
    _ensure_crypto_path()
    from cryptography.fernet import Fernet

    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise AssertionError("reference keyring artifact envelope is not an object")
    if (
        doc.get("v") != 2
        or doc.get("key_source") != "keyring"
        or "kdf_salt" in doc
        or "kdf_iterations" in doc
    ):
        raise AssertionError("reference keyring artifact envelope metadata mismatch")
    ciphertext = doc.get("ciphertext")
    if not isinstance(ciphertext, str):
        raise AssertionError("reference keyring artifact lacks ciphertext")
    raw = Fernet(key_text.encode("ascii")).decrypt(ciphertext.encode("ascii"))
    secret = json.loads(raw.decode("utf-8"))
    if not isinstance(secret, dict):
        raise AssertionError("reference keyring artifact plaintext is not an object")
    metadata = {
        key_name: value
        for key_name, value in doc.items()
        if key_name not in {"v", "key_source", "ciphertext"}
    }
    return metadata, secret


# ---------------------------------------------------------------------------
# Reference Fernet artifacts (credentials / authenticator / cookies)
# ---------------------------------------------------------------------------

def _reference_envelope_key(doc: dict[str, Any], passphrase: str) -> bytes:
    _ensure_crypto_path()
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    if doc.get("key_source") != "passphrase":
        raise AssertionError("reference artifact is not passphrase-sealed")
    salt_b64 = doc.get("kdf_salt")
    iterations = doc.get("kdf_iterations")
    if not isinstance(salt_b64, str) or not isinstance(iterations, int):
        raise AssertionError("reference artifact lacks KDF metadata")
    salt = _b64d(salt_b64)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


def reference_decrypt_artifact(path: Path, passphrase: str) -> tuple[dict[str, Any], dict[str, Any]]:
    _ensure_crypto_path()
    from cryptography.fernet import Fernet

    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise AssertionError("reference artifact envelope is not an object")
    key = _reference_envelope_key(doc, passphrase)
    ciphertext = doc.get("ciphertext")
    if not isinstance(ciphertext, str):
        raise AssertionError("reference artifact lacks ciphertext")
    raw = Fernet(key).decrypt(ciphertext.encode("ascii"))
    secret = json.loads(raw.decode("utf-8"))
    if not isinstance(secret, dict):
        raise AssertionError("reference artifact secret is not an object")
    metadata = {
        key_name: value
        for key_name, value in doc.items()
        if key_name not in {"v", "key_source", "kdf_salt", "kdf_iterations", "ciphertext"}
    }
    return metadata, secret


def reference_rewrite_secret(
    path: Path,
    passphrase: str,
    mutator: Callable[[dict[str, Any]], None],
) -> None:
    _ensure_crypto_path()
    from cryptography.fernet import Fernet

    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise AssertionError("reference artifact envelope is not an object")
    key = _reference_envelope_key(doc, passphrase)
    fernet = Fernet(key)
    metadata, secret = reference_decrypt_artifact(path, passphrase)
    mutator(secret)
    plaintext = json.dumps(secret, separators=(",", ":"), allow_nan=False).encode("utf-8")
    doc = {**metadata, **{k: v for k, v in doc.items() if k in {"v", "key_source", "kdf_salt", "kdf_iterations"}}}
    doc["ciphertext"] = fernet.encrypt(plaintext).decode("ascii")
    path.write_text(json.dumps(doc), encoding="utf-8")
    path.chmod(0o600)


def reference_rewind_authenticator_step(path: Path, passphrase: str) -> None:
    """Rewind the sealed TOTP reservation one step so the next code is usable now.

    ``auth totp-setup`` deliberately reserves the current time step; a test
    that immediately redeems the stored authenticator would otherwise wait up
    to one 30-second window.  Rewinding simulates a later window without
    changing the secret or the metadata contract.
    """
    current_step = int(time.time() // 30)

    def mutate(secret: dict[str, Any]) -> None:
        if not isinstance(secret.get("last_step"), int):
            raise AssertionError("stored authenticator lacks integer last_step")
        secret["last_step"] = max(0, current_step - 1)

    reference_rewrite_secret(path, passphrase, mutate)


# ---------------------------------------------------------------------------
# RFC 6238 code helper (test-side verification of generated codes)
# ---------------------------------------------------------------------------

def rfc6238_code(secret_base32: str, for_time: float, *, digits: int = 6, period: int = 30) -> str:
    normalized = secret_base32.strip().replace(" ", "").upper()
    key = base64.b32decode(normalized + "=" * (-len(normalized) % 8))
    counter = int(for_time // period)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (
        ((digest[offset] & 0x7F) << 24)
        | ((digest[offset + 1] & 0xFF) << 16)
        | ((digest[offset + 2] & 0xFF) << 8)
        | (digest[offset + 3] & 0xFF)
    )
    return str(value % (10**digits)).zfill(digits)


def matches_rfc6238_window(secret_base32: str, code: str, now: float) -> bool:
    if not isinstance(code, str) or len(code) != 6 or not code.isdigit():
        return False
    candidates = {
        rfc6238_code(secret_base32, now + delta)
        for delta in (-30, 0, 30, 60)
    }
    return code in candidates
