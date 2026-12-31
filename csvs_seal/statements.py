"""Signed statements: authority statements, release material, dispute notices, refutations,
extensions, receipts and checkpoints (paper Sections 5.5 and 6.4)."""
from __future__ import annotations

from dataclasses import dataclass, replace

from . import commit as cm
from .encoding import be64, dec, enc, int_be, pack_file, u64, unpack_file, DecodeError
from .keys import AuthorityKey, SigningKey, sign, verify

KINDS = ("OPEN", "OPEN-PARTIAL", "REJECT", "DUPLICATE", "RELEASE", "MISSING")


@dataclass(frozen=True)
class Statement:
    kind: str
    h_art: bytes
    body: tuple
    sig: bytes

    def message(self) -> bytes:
        return enc(self.kind.encode(), self.h_art, *self.body)

    def encode(self) -> bytes:
        return pack_file("statement", self.message(), self.sig)

    @classmethod
    def decode(cls, data: bytes) -> "Statement":
        _, (msg, sig) = unpack_file(data, "statement")
        f = dec(msg)
        if len(f) < 2 or f[0].decode() not in KINDS:
            raise DecodeError("unknown statement")
        return cls(f[0].decode(), f[1], tuple(f[2:]), sig)

    def verify(self, vk_auth: bytes) -> bool:
        return verify(vk_auth, self.sig, self.message(), "statement")

    # convenience views
    def opening(self) -> tuple[list, bytes]:
        p_hat, r = self.body
        return cm.decode_payload(p_hat), r

    def partial(self) -> cm.PartialOpening:
        return cm.PartialOpening.decode(self.body[0])

    @property
    def error(self) -> str:
        """The error type of a REJECT. The authority signed it whatever it says, so a malformed one
        is an unknown type for the judge to blame, not an exception."""
        return self.body[0].decode(errors="replace") if len(self.body) == 1 else "MALFORMED"


def make_statement(auth: AuthorityKey, kind: str, h_art: bytes, *body: bytes) -> Statement:
    if kind not in KINDS:
        raise ValueError(kind)
    msg = enc(kind.encode(), h_art, *body)
    return Statement(kind, h_art, tuple(body), sign(auth.sig, msg, "statement"))


def stmt_open(auth: AuthorityKey, h_art: bytes, fields: list, r: bytes) -> Statement:
    return make_statement(auth, "OPEN", h_art, cm.encode_payload(fields), r)


def stmt_open_partial(auth: AuthorityKey, h_art: bytes, po: cm.PartialOpening) -> Statement:
    return make_statement(auth, "OPEN-PARTIAL", h_art, po.encode())


def stmt_reject(auth: AuthorityKey, h_art: bytes, error: str) -> Statement:
    return make_statement(auth, "REJECT", h_art, error.encode())


def stmt_duplicate(auth: AuthorityKey, h_art: bytes, h_prior: bytes) -> Statement:
    """Says something about the content of two artifacts, so it is published only once both are
    open. Earlier, a platform that submits a guess under its own key would learn from the answer
    what a sealed report is about."""
    return make_statement(auth, "DUPLICATE", h_art, h_prior)


def stmt_release(auth: AuthorityKey, h_art: bytes, shared_secret: bytes) -> Statement:
    """Release material for REJECT(AEAD|PAD|COMMIT). It decrypts the artifact, so it is
    published only at the publication event or given privately to an arbiter."""
    return make_statement(auth, "RELEASE", h_art, shared_secret)


def stmt_missing(auth: AuthorityKey, h_art: bytes) -> Statement:
    """The infrastructure receipted H_art but has not served an artifact that passes Ingest."""
    return make_statement(auth, "MISSING", h_art)


# --- submitter side -------------------------------------------------------------------

def make_dispute(sub: SigningKey, h_art: bytes) -> bytes:
    msg = enc(b"DISPUTE", h_art)
    return pack_file("dispute", msg, sign(sub.sk, msg, "dispute"))


def read_dispute(data: bytes, vk_sub: bytes) -> bytes | None:
    _, (msg, sig) = unpack_file(data, "dispute")
    tag, h_art = dec(msg, 2)
    if tag != b"DISPUTE" or not verify(vk_sub, sig, msg, "dispute"):
        return None
    return h_art


def make_refutation(sub: SigningKey, h_art: bytes, m: bytes) -> bytes:
    """The encapsulation coins, signed. The signature is what lets the judge hold the submitter
    to them: coins that anyone could hand in would let anyone frame an honest submitter."""
    msg = enc(b"REFUTE", h_art, m)
    return pack_file("refutation", msg, sign(sub.sk, msg, "refute"))


def read_refutation(data: bytes, vk_sub: bytes) -> tuple[bytes, bytes] | None:
    _, (msg, sig) = unpack_file(data, "refutation")
    tag, h_art, m = dec(msg, 3)
    if tag != b"REFUTE" or len(m) != 32 or not verify(vk_sub, sig, msg, "refute"):
        return None
    return h_art, m


# --- both sides -------------------------------------------------------------------------

def _extension(h_art: bytes, tau: int) -> bytes:
    return enc(b"EXTEND", h_art, be64(tau))


def sign_extension(key: SigningKey | AuthorityKey, h_art: bytes, tau: int) -> bytes:
    sk = key.sig if isinstance(key, AuthorityKey) else key.sk
    return sign(sk, _extension(h_art, tau), "extend")


def make_extension(h_art: bytes, tau: int, sig_sub: bytes, sig_auth: bytes) -> bytes:
    return pack_file("extension", _extension(h_art, tau), sig_sub, sig_auth)


def read_extension(data: bytes, vk_sub: bytes, vk_auth: bytes) -> tuple[bytes, int] | None:
    """An extension counts only with both signatures: neither side can move the date alone."""
    _, (msg, s1, s2) = unpack_file(data, "extension")
    tag, h_art, tau = dec(msg, 3)
    if (tag != b"EXTEND" or len(tau) != 8 or not verify(vk_sub, s1, msg, "extend")
            or not verify(vk_auth, s2, msg, "extend")):
        return None
    return h_art, int_be(tau)


# --- infrastructure side --------------------------------------------------------------

@dataclass(frozen=True)
class Checkpoint:
    size: int
    root: bytes
    sig: bytes

    def message(self) -> bytes:
        return enc(b"CHECKPOINT", be64(self.size), self.root)

    def encode(self) -> bytes:
        return pack_file("checkpoint", self.message(), self.sig)

    @classmethod
    def decode(cls, data: bytes) -> "Checkpoint":
        _, (msg, sig) = unpack_file(data, "checkpoint")
        tag, size, root = dec(msg, 3)
        if tag != b"CHECKPOINT":
            raise DecodeError("not a checkpoint")
        return cls(u64(size), root, sig)

    def verify(self, vk_inf: bytes) -> bool:
        return verify(vk_inf, self.sig, self.message(), "checkpoint")


def make_checkpoint(inf: SigningKey, size: int, root: bytes) -> Checkpoint:
    msg = enc(b"CHECKPOINT", be64(size), root)
    return Checkpoint(size, root, sign(inf.sk, msg, "checkpoint"))


@dataclass(frozen=True)
class Receipt:
    program: str                        # a label for the platform's log; nobody decides by it
    fp_auth: bytes
    ctx: bytes
    h_art: bytes
    index: int
    size: int
    root: bytes
    sig: bytes

    def message(self) -> bytes:
        return enc(b"RECEIPT", self.program.encode(), self.fp_auth, self.ctx, self.h_art,
                   be64(self.index), be64(self.size), self.root)

    def encode(self) -> bytes:
        return pack_file("receipt", self.message(), self.sig)

    @classmethod
    def decode(cls, data: bytes) -> "Receipt":
        _, (msg, sig) = unpack_file(data, "receipt")
        tag, program, fp, ctx, h, idx, size, root = dec(msg, 8)
        if tag != b"RECEIPT":
            raise DecodeError("not a receipt")
        return cls(program.decode(), fp, ctx, h, u64(idx), u64(size), root, sig)

    def verify(self, vk_inf: bytes) -> bool:
        return verify(vk_inf, self.sig, self.message(), "receipt")

    def files(self, h_art: bytes, fp_auth: bytes, ctx: bytes, vk_inf: bytes) -> bool:
        """Does this receipt file h_art with this authority? The submitter, the authority and the
        judge all ask exactly this. If the judge counted a receipt that the authority could not
        recognise as its own, a platform could get an honest authority blamed for silence."""
        return (self.h_art == h_art and self.fp_auth == fp_auth and self.ctx == ctx
                and self.verify(vk_inf))


def make_receipt(inf: SigningKey, program: str, fp_auth: bytes, ctx: bytes, h_art: bytes,
                 index: int, size: int, root: bytes) -> Receipt:
    rc = Receipt(program, fp_auth, ctx, h_art, index, size, root, b"")
    return replace(rc, sig=sign(inf.sk, rc.message(), "receipt"))


def make_served_manifest(inf: SigningKey, program: str, manifest: bytes) -> bytes:
    """The platform's signed claim about which authority key it served (Proposition 1)."""
    msg = enc(b"SERVED", program.encode(), manifest)
    return pack_file("served-manifest", msg, sign(inf.sk, msg, "served-manifest"))


def read_served_manifest(data: bytes, vk_inf: bytes) -> tuple[str, bytes] | None:
    _, (msg, sig) = unpack_file(data, "served-manifest")
    tag, program, manifest = dec(msg, 3)
    if tag != b"SERVED" or not verify(vk_inf, sig, msg, "served-manifest"):
        return None
    return program.decode(), manifest
