"""HPKE base mode (RFC 9180) with the ML-KEM-768 KEM of draft-ietf-hpke-pq.

Only the parts CSVS needs: the key schedule from a KEM shared secret, single-shot
seal/open at sequence number 0 with associated data, and the secret-export interface.
In the key schedule the KEM shared secret is the HMAC key of LabeledExtract("secret").
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .encoding import be16

KEM_ID, KDF_ID, AEAD_ID = 0x0041, 0x0001, 0x0002     # ML-KEM-768, HKDF-SHA256, AES-256-GCM
SUITE_ID = b"HPKE" + be16(KEM_ID) + be16(KDF_ID) + be16(AEAD_ID)
NK, NN, NH = 32, 12, 32


def _extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or b"\x00" * NH, ikm, hashlib.sha256).digest()


def _expand(prk: bytes, info: bytes, n: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]


def labeled_extract(salt: bytes, lab: bytes, ikm: bytes) -> bytes:
    return _extract(salt, b"HPKE-v1" + SUITE_ID + lab + ikm)


def labeled_expand(prk: bytes, lab: bytes, info: bytes, n: int) -> bytes:
    return _expand(prk, be16(n) + b"HPKE-v1" + SUITE_ID + lab + info, n)


@dataclass(frozen=True)
class Context:
    key: bytes
    base_nonce: bytes
    exporter_secret: bytes

    def seal(self, aad: bytes, pt: bytes) -> bytes:
        return AESGCM(self.key).encrypt(self.base_nonce, pt, aad)

    def open(self, aad: bytes, ct: bytes) -> bytes | None:
        try:
            return AESGCM(self.key).decrypt(self.base_nonce, ct, aad)
        except InvalidTag:
            return None

    def export(self, exporter_context: bytes, n: int) -> bytes:
        return labeled_expand(self.exporter_secret, b"sec", exporter_context, n)


def key_schedule(shared_secret: bytes, info: bytes) -> Context:
    """RFC 9180 Section 5.1, mode_base, empty PSK."""
    psk_id_hash = labeled_extract(b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(b"", b"info_hash", info)
    ksc = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(shared_secret, b"secret", b"")
    return Context(
        key=labeled_expand(secret, b"key", ksc, NK),
        base_nonce=labeled_expand(secret, b"base_nonce", ksc, NN),
        exporter_secret=labeled_expand(secret, b"exp", ksc, NH),
    )
