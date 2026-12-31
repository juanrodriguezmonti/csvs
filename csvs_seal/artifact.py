"""Artifact generation, ingestion, decryption and verification (paper Sections 5.3-5.6)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field, replace

from . import commit as cm
from . import hpke, mlkem_py
from .encoding import (H, VERSION, SUITE, be16, be64, dec, enc, int_be, label,
                       pack_file, unpack_file, DecodeError)
from .keys import (AuthorityKey, AuthorityPublic, SigningKey, CT_LEN, SIG_LEN, VK_LEN,
                   sign, verify, submitter_fingerprint)

ERRORS = ("KEY_CONFIRM", "AEAD", "PAD", "COMMIT")
INGEST_ERRORS = ("PARSE", "FP_SUB", "FP_AUTH", "CONTEXT", "SIZE", "KEM_CT", "SIGNATURE")
HPKE_INFO = enc(label("hpke-info"))
NEVER = 2**64 - 1             # tau_pub = infinity


def size_class(n: int) -> int:
    """Smallest size class >= n: multiples of 4 KiB up to 100 KiB, then of 16 KiB."""
    if n <= 100 * 1024:
        return max(4096, 4096 * -(-n // 4096))
    return 16384 * -(-n // 16384)


def is_size_class(b: int) -> bool:
    if 0 < b <= 100 * 1024:
        return b % 4096 == 0
    return b > 100 * 1024 and b % 16384 == 0


def genesis(ctx: bytes, fp_sub: bytes) -> bytes:
    """H_chain,0 = H(genesis, ctx, fp(pk_sub)): one chain per submitter key and context."""
    return H("genesis", ctx, fp_sub)


@dataclass
class ChainState:
    ctx: bytes
    index: int          # index the next artifact will carry (starts at 1)
    prev: bytes         # H_chain,index-1

    @classmethod
    def start(cls, ctx: bytes, vk_sub: bytes) -> "ChainState":
        return cls(ctx, 1, genesis(ctx, submitter_fingerprint(vk_sub)))

    def encode(self) -> bytes:
        return pack_file("chain-state", self.ctx, be64(self.index), self.prev)

    @classmethod
    def decode(cls, data: bytes) -> "ChainState":
        _, (ctx, i, prev) = unpack_file(data, "chain-state")
        return cls(ctx, int_be(i), prev)


@dataclass(frozen=True)
class Transcript:
    ctx: bytes
    fp_sub: bytes
    fp_auth: bytes
    h_commit: bytes
    h_ct: bytes
    tau_pub: int             # requested publication date, Unix seconds; NEVER for none
    index: int
    prev: bytes
    kc: bytes
    version: bytes = VERSION
    suite: int = SUITE

    def core_fields(self) -> list[bytes]:
        return [self.version, be16(self.suite), self.ctx, self.fp_sub, self.fp_auth,
                self.h_commit, self.h_ct, be64(self.tau_pub), be64(self.index), self.prev]

    def fields(self) -> list[bytes]:
        return self.core_fields() + [self.kc]

    def core_hash(self) -> bytes:
        return H("transcript-core", *self.core_fields())

    def hash(self) -> bytes:
        return H("transcript", *self.fields())

    def encode(self) -> bytes:
        return enc(*self.fields())

    @classmethod
    def decode(cls, data: bytes) -> "Transcript":
        f = dec(data, 11)
        version, suite, ctx, fp_sub, fp_auth, h_commit, h_ct, tau, idx, prev, kc = f
        if len(suite) != 2 or len(tau) != 8 or len(idx) != 8 or any(len(x) != 32 for x in
                                                    (fp_sub, fp_auth, h_commit, h_ct, prev, kc)):
            raise DecodeError("bad transcript field width")
        return cls(ctx, fp_sub, fp_auth, h_commit, h_ct, int_be(tau), int_be(idx), prev, kc,
                   version, int_be(suite))


@dataclass(frozen=True)
class Artifact:
    T: Transcript
    ct: bytes
    C: bytes
    sig: bytes

    def digest(self) -> bytes:
        """H_art = H(artifact, H_tr, H(ciphertext, C))."""
        return H("artifact", self.T.hash(), H("ciphertext", self.C))

    def encode(self) -> bytes:
        return enc(label("artifact"), self.T.encode(), self.ct, self.C, self.sig)

    @classmethod
    def decode(cls, data: bytes) -> "Artifact":
        lab, t, ct, c, sig = dec(data, 5)
        if lab != label("artifact"):
            raise DecodeError("not an artifact")
        if len(ct) != CT_LEN or len(sig) != SIG_LEN or len(c) < 16:
            raise DecodeError("bad artifact component length")
        return cls(Transcript.decode(t), ct, c, sig)


@dataclass
class Bundle:
    """The submitter's private record of a sealed artifact: payload, salt, and coins."""
    h_art: bytes
    ctx: bytes
    fields: list
    r: bytes
    m: bytes | None

    def encode(self) -> bytes:
        flat = enc(*[x for f in self.fields for x in f])
        return pack_file("bundle", self.h_art, self.ctx, flat, self.r, self.m or b"")

    @classmethod
    def decode(cls, data: bytes) -> "Bundle":
        _, (h, ctx, flat, r, m) = unpack_file(data, "bundle")
        xs = dec(flat)
        return cls(h, ctx, [(xs[i], xs[i + 1]) for i in range(0, len(xs), 2)], r, m or None)


def key_confirmation(ctx_hpke: hpke.Context, core_hash: bytes) -> bytes:
    return ctx_hpke.export(enc(label("key-confirm"), core_hash), 32)


def seal(fields: list, sub: SigningKey, auth: AuthorityPublic, state: ChainState, *,
         tau_pub: int = NEVER, retain_coins: bool = True, r: bytes | None = None, m: bytes | None = None
         ) -> tuple[Artifact, Bundle, ChainState]:
    """Submit (Section 5.3). With retain_coins the deterministic encapsulation is used, so the
    submitter can refute a false KEY_CONFIRM rejection; otherwise the native randomized one."""
    fields = [(bytes(n), bytes(v)) for n, v in fields]
    r = r if r is not None else os.urandom(32)
    h_commit = cm.commit(r, fields)
    if retain_coins:
        m = m if m is not None else os.urandom(32)
        ss, ct = mlkem_py.encaps_internal(auth.ek, m)
    else:
        from cryptography.hazmat.primitives.asymmetric import mlkem
        ss, ct = mlkem.MLKEM768PublicKey.from_public_bytes(auth.ek).encapsulate()
        m = None
    ctx_hpke = hpke.key_schedule(ss, HPKE_INFO)
    T = Transcript(state.ctx, submitter_fingerprint(sub.vk), auth.fingerprint(), h_commit,
                   H("kem-ct", ct), tau_pub, state.index, state.prev, b"\x00" * 32)
    T = replace(T, kc=key_confirmation(ctx_hpke, T.core_hash()))
    p_hat = cm.encode_payload(fields)
    M = r + be64(len(p_hat)) + p_hat
    M_pad = M + b"\x00" * (size_class(len(M)) - len(M))
    C = ctx_hpke.seal(T.hash(), M_pad)
    art = Artifact(T, ct, C, b"")
    art = replace(art, sig=sign(sub.sk, art.digest(), "artifact"))
    return art, Bundle(art.digest(), state.ctx, fields, r, m), ChainState(state.ctx, state.index + 1, T.hash())


def ingest(data: bytes | Artifact, vk_sub: bytes, fp_auth_pinned: bytes,
           expected_ctx: bytes | None = None) -> tuple[Artifact | None, str | None]:
    """The public checks of Section 5.4. Returns (artifact, None) or (artifact-or-None, error)."""
    try:
        art = data if isinstance(data, Artifact) else Artifact.decode(data)
        if art.T.version != VERSION or art.T.suite != SUITE or len(vk_sub) != VK_LEN:
            raise DecodeError("version, suite or key")
    except (DecodeError, ValueError):
        return None, "PARSE"
    T = art.T
    if submitter_fingerprint(vk_sub) != T.fp_sub:
        return art, "FP_SUB"
    if T.fp_auth != fp_auth_pinned:
        return art, "FP_AUTH"
    if expected_ctx is not None and T.ctx != expected_ctx:
        return art, "CONTEXT"
    if not is_size_class(len(art.C) - 16):
        return art, "SIZE"
    if H("kem-ct", art.ct) != T.h_ct:
        return art, "KEM_CT"
    if not verify(vk_sub, art.sig, art.digest(), "artifact"):
        return art, "SIGNATURE"
    return art, None


@dataclass
class RevealResult:
    error: str | None
    fields: list | None = None
    r: bytes | None = None
    shared_secret: bytes | None = None    # release material (never part of an OPEN)
    p_hat: bytes | None = None


def open_with_secret(art: Artifact, ss: bytes) -> RevealResult:
    """Steps 2-6 of Section 5.5 from a given KEM shared secret (the judge's replay too)."""
    ctx_hpke = hpke.key_schedule(ss, HPKE_INFO)
    if key_confirmation(ctx_hpke, art.T.core_hash()) != art.T.kc:
        return RevealResult("KEY_CONFIRM")
    M = ctx_hpke.open(art.T.hash(), art.C)
    if M is None:
        return RevealResult("AEAD", shared_secret=ss)
    try:
        if len(M) < 40:
            raise DecodeError("short")
        r, plen = M[:32], int_be(M[32:40])
        if 40 + plen > len(M) or any(M[40 + plen:]):
            raise DecodeError("padding")
        p_hat = M[40:40 + plen]
        fields = cm.decode_payload(p_hat)
    except (DecodeError, ValueError):
        return RevealResult("PAD", shared_secret=ss)
    if cm.commit(r, fields) != art.T.h_commit:
        return RevealResult("COMMIT", shared_secret=ss)
    return RevealResult(None, fields, r, ss, p_hat)


def reveal(art: Artifact, auth: AuthorityKey) -> RevealResult:
    """Authority decryption. Decapsulation uses implicit rejection and never raises."""
    ss = auth.kem.decapsulate(art.ct)
    return open_with_secret(art, ss)


def verify_opening(art: Artifact, fields: list, r: bytes) -> bool:
    """Does (P, r) reproduce the artifact's commitment?"""
    try:
        return cm.commit(r, fields) == art.T.h_commit
    except ValueError:
        return False


def verify_full(data: bytes | Artifact, vk_sub: bytes, fp_star: bytes, *,
                expected_ctx: bytes | None = None, opening: tuple[list, bytes] | None = None,
                partial: cm.PartialOpening | None = None,
                expected_prev: bytes | None = None) -> tuple[bool, str]:
    """Third-party verification (Section 5.6): public checks, then the opening, then the link."""
    art, err = ingest(data, vk_sub, fp_star, expected_ctx)
    if err:
        return False, "public check failed: " + err
    if opening is not None and not verify_opening(art, *opening):
        return False, "opening does not reproduce the commitment"
    if partial is not None and not cm.verify_partial(art.T.h_commit, partial):
        return False, "partial opening does not verify"
    if expected_prev is not None and art.T.prev != expected_prev:
        return False, "chain link does not match the previous head"
    return True, "ok"


def coins_matching(art: Artifact, ek: bytes, m: bytes) -> tuple[bool, bytes | None]:
    """Re-run encapsulation from released coins: (ct reproduced?, shared secret)."""
    ss, ct = mlkem_py.encaps_internal(ek, m)
    return ct == art.ct, ss
