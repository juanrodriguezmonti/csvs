"""Key material, fingerprints, manifests and pins (paper Sections 4.4 and 5.1)."""
from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from .encoding import H, be64, dec, enc, int_be, pack_file, unpack_file, label, DecodeError

SIG_LEN = 3309          # ML-DSA-65 signature
VK_LEN = 1952           # ML-DSA-65 verification key
EK_LEN = 1184           # ML-KEM-768 encapsulation key
CT_LEN = 1088           # ML-KEM-768 ciphertext


def sign(sk: mldsa.MLDSA65PrivateKey, msg: bytes, ctx_label: str) -> bytes:
    """ML-DSA-65 signature with a FIPS 204 context string equal to the label."""
    return sk.sign(msg, label(ctx_label))


def verify(vk: bytes, sig: bytes, msg: bytes, ctx_label: str) -> bool:
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(vk).verify(sig, msg, label(ctx_label))
        return True
    except Exception:
        return False


DAY = 86400


@dataclass(frozen=True)
class Policy:
    """The deadlines and the public record a program commits to. It is part of the authority's
    public key and therefore of the pinned fingerprint: changing it changes the pin."""
    min_embargo: int         # W_min: least time between filing and the publication deadline
    service: int             # W_srv: time to complain about, or cure, a missing artifact
    filing: int              # W_file: most time between the timestamp and the filing
    record: bytes            # H(record-config, ...) of the public record

    def __post_init__(self):
        if len(self.record) != 32 or min(self.min_embargo, self.service, self.filing) <= 0:
            raise ValueError("bad policy")
        # one service window to complain, one to cure, and one left for the authority to open:
        # with less, a platform could cure at the last moment and get an honest authority blamed
        if self.min_embargo < 3 * self.service:
            raise ValueError("W_min must be at least 3 W_srv")

    def encode(self) -> bytes:
        return enc(be64(self.min_embargo), be64(self.service), be64(self.filing), self.record)

    @classmethod
    def decode(cls, data: bytes) -> "Policy":
        a, b, c, rec = dec(data, 4)
        if any(len(x) != 8 for x in (a, b, c)):
            raise DecodeError("bad policy field width")
        try:
            return cls(int_be(a), int_be(b), int_be(c), rec)
        except ValueError as e:
            raise DecodeError(str(e)) from None


@dataclass
class AuthorityKey:
    kem_seed: bytes          # 64 bytes, d || z
    sig_seed: bytes          # 32 bytes
    policy: Policy

    @classmethod
    def generate(cls, policy: Policy) -> "AuthorityKey":
        return cls(os.urandom(64), os.urandom(32), policy)

    @property
    def kem(self) -> mlkem.MLKEM768PrivateKey:
        return mlkem.MLKEM768PrivateKey.from_seed_bytes(self.kem_seed)

    @property
    def sig(self) -> mldsa.MLDSA65PrivateKey:
        return mldsa.MLDSA65PrivateKey.from_seed_bytes(self.sig_seed)

    def public(self) -> "AuthorityPublic":
        return AuthorityPublic(self.kem.public_key().public_bytes_raw(),
                               self.sig.public_key().public_bytes_raw(), self.policy)

    def to_file(self) -> bytes:
        return pack_file("authority-key", self.kem_seed, self.sig_seed, self.policy.encode())

    @classmethod
    def from_file(cls, data: bytes) -> "AuthorityKey":
        _, (a, b, p) = unpack_file(data, "authority-key")
        return cls(a, b, Policy.decode(p))


@dataclass(frozen=True)
class AuthorityPublic:
    ek: bytes
    vk: bytes
    policy: Policy

    def fingerprint(self) -> bytes:
        return H("fingerprint", b"authority", self.ek, self.vk, self.policy.encode())

    def encode(self) -> bytes:
        return enc(self.ek, self.vk, self.policy.encode())

    @classmethod
    def decode(cls, data: bytes) -> "AuthorityPublic":
        ek, vk, p = dec(data, 3)
        if len(ek) != EK_LEN or len(vk) != VK_LEN:
            raise DecodeError("bad authority public key")
        return cls(ek, vk, Policy.decode(p))


@dataclass
class SigningKey:
    """A submitter, infrastructure or witness ML-DSA-65 key."""
    seed: bytes
    role: str                # "submitter", "infrastructure" or "witness"

    @classmethod
    def generate(cls, role: str) -> "SigningKey":
        return cls(os.urandom(32), role)

    @property
    def sk(self) -> mldsa.MLDSA65PrivateKey:
        return mldsa.MLDSA65PrivateKey.from_seed_bytes(self.seed)

    @property
    def vk(self) -> bytes:
        return self.sk.public_key().public_bytes_raw()

    def to_file(self) -> bytes:
        return pack_file(self.role + "-key", self.seed)

    @classmethod
    def from_file(cls, data: bytes) -> "SigningKey":
        kind, (seed,) = unpack_file(data)
        if kind not in ("submitter-key", "infrastructure-key", "witness-key"):
            raise DecodeError("not a signing key")
        return cls(seed, kind[: -len("-key")])


def submitter_fingerprint(vk_sub: bytes) -> bytes:
    return H("fingerprint", b"submitter", vk_sub)


def infrastructure_fingerprint(vk_inf: bytes) -> bytes:
    return H("fingerprint", b"infrastructure", vk_inf)


# A manifest is the authority's self-signed statement of its current public key for a
# program. The pin (fp*) is distributed out of band; the manifest alone proves nothing.
def make_manifest(auth: AuthorityKey, program: str) -> bytes:
    pub = auth.public()
    body = enc(b"MANIFEST", program.encode(), pub.encode())
    return pack_file("manifest", body, sign(auth.sig, body, "statement"))


def read_manifest(data: bytes) -> tuple[str, AuthorityPublic]:
    _, (body, sig) = unpack_file(data, "manifest")
    tag, program, pub_enc = dec(body, 3)
    pub = AuthorityPublic.decode(pub_enc)
    if tag != b"MANIFEST" or not verify(pub.vk, sig, body, "statement"):
        raise DecodeError("manifest signature invalid")
    return program.decode(), pub


def pin_file(fp: bytes) -> bytes:
    return pack_file("pin", fp)


def read_pin(data: bytes) -> bytes:
    _, (fp,) = unpack_file(data, "pin")
    return fp
