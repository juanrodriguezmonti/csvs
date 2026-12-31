"""Canonical encoding, domain separation, and hashing (paper Section 5.1)."""
from __future__ import annotations

import hashlib
import hmac
import struct

VERSION = b"CSVS-v6"
SUITE = 1


class DecodeError(ValueError):
    """Raised when a byte string is not a valid strict encoding."""


def be16(v: int) -> bytes:
    return struct.pack(">H", v)


def be32(v: int) -> bytes:
    return struct.pack(">I", v)


def be64(v: int) -> bytes:
    return struct.pack(">Q", v)


def int_be(b: bytes) -> int:
    return int.from_bytes(b, "big")


def u64(b: bytes) -> int:
    """Decode a BE64 field. The width is part of the encoding: a longer one would parse here and
    then fail to re-encode, in the middle of a check that must not fail."""
    if len(b) != 8:
        raise DecodeError("not a 64-bit integer")
    return int_be(b)


def lp(x: bytes) -> bytes:
    if len(x) >= 2**32:
        raise ValueError("field too long")
    return be32(len(x)) + bytes(x)


def enc(*fields: bytes) -> bytes:
    """enc(x1..xn) = <x1> || ... || <xn>, each field length-prefixed with BE32."""
    return b"".join(lp(f) for f in fields)


def dec(data: bytes, n: int | None = None) -> list[bytes]:
    """Strict inverse of enc. If n is given, exactly n fields are required."""
    out, i = [], 0
    data = bytes(data)
    while i < len(data):
        if i + 4 > len(data):
            raise DecodeError("truncated length prefix")
        ln = int_be(data[i:i + 4])
        i += 4
        if i + ln > len(data):
            raise DecodeError("truncated field")
        out.append(data[i:i + ln])
        i += ln
    if n is not None and len(out) != n:
        raise DecodeError(f"expected {n} fields, got {len(out)}")
    return out


def label(name: str) -> bytes:
    """A label written `name` in the paper denotes the ASCII string CSVS-v6/name."""
    return VERSION + b"/" + name.encode("ascii")


LABELS = (
    "fingerprint", "genesis", "payload", "commit-key", "commit-leaf", "commit-root",
    "kem-ct", "hpke-info", "transcript-core", "transcript", "key-confirm",
    "ciphertext", "artifact", "receipt", "statement", "dispute", "refute", "extend",
    "checkpoint", "served-manifest", "log-entry", "record-config", "record-entry", "cosignature",
)


def H(name: str, *fields: bytes) -> bytes:
    """H(d, x1..xn) = SHA3-256(enc(d, x1..xn))."""
    return hashlib.sha3_256(enc(label(name), *fields)).digest()


def MAC(key: bytes, name: str, *fields: bytes) -> bytes:
    """MAC_k(d, ...) = HMAC-SHA3-256(k, enc(d, ...)); all keys are exactly 32 bytes."""
    if len(key) != 32:
        raise ValueError("HMAC keys are 32 bytes")
    return hmac.new(key, enc(label(name), *fields), hashlib.sha3_256).digest()


def sha3(x: bytes) -> bytes:
    return hashlib.sha3_256(x).digest()


# File containers: every file csvs-seal writes is enc(label("file/<kind>"), fields...).
def pack_file(kind: str, *fields: bytes) -> bytes:
    return enc(label("file/" + kind), *fields)


def unpack_file(data: bytes, kind: str | None = None) -> tuple[str, list[bytes]]:
    fields = dec(data)
    if not fields or not fields[0].startswith(VERSION + b"/file/"):
        raise DecodeError("not a csvs-seal file")
    k = fields[0][len(VERSION + b"/file/"):].decode()
    if kind is not None and k != kind:
        raise DecodeError(f"expected a {kind} file, got {k}")
    return k, fields[1:]
