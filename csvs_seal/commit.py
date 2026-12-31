"""Blinded field-level commitments with full and partial openings (paper Section 5.2)."""
from __future__ import annotations

from dataclasses import dataclass

from .encoding import MAC, be32, dec, enc, int_be, label, DecodeError
from . import merkle

Field = tuple[bytes, bytes]


def encode_payload(fields: list[Field]) -> bytes:
    """P^ = enc(payload, BE32(k), name_1, v_1, ..., name_k, v_k)."""
    check_fields(fields)
    flat = [x for f in fields for x in f]
    return enc(label("payload"), be32(len(fields)), *flat)


def decode_payload(p_hat: bytes) -> list[Field]:
    parts = dec(p_hat)
    if len(parts) < 2 or parts[0] != label("payload") or len(parts[1]) != 4:
        raise DecodeError("not an encoded payload")
    k = int_be(parts[1])
    if len(parts) != 2 + 2 * k:
        raise DecodeError("field count mismatch")
    fields = [(parts[2 + 2 * j], parts[3 + 2 * j]) for j in range(k)]
    check_fields(fields)
    return fields


def check_fields(fields: list[Field]) -> None:
    if not fields:
        raise ValueError("a payload has at least one field")
    names = [n for n, _ in fields]
    if len(set(names)) != len(names):
        raise ValueError("field names must be distinct")


def _keys(r: bytes, k: int) -> list[bytes]:
    return [MAC(r, "commit-key", be32(j)) for j in range(k + 1)]


def _leaves(rj: list[bytes], fields: list[Field]) -> list[bytes]:
    return [MAC(rj[j], "commit-leaf", be32(j), *fields[j - 1]) for j in range(1, len(fields) + 1)]


def commit(r: bytes, fields: list[Field]) -> bytes:
    check_fields(fields)
    k = len(fields)
    rj = _keys(r, k)
    root = merkle.mth(_leaves(rj, fields))
    return MAC(rj[0], "commit-root", be32(k), root)


@dataclass
class PartialOpening:
    r0: bytes
    k: int
    root: bytes
    opened: list[tuple[int, bytes, bytes, bytes, list[bytes]]]   # (j, r_j, name, value, audit path)

    def encode(self) -> bytes:
        items = [enc(be32(j), rj, n, v, enc(*path)) for j, rj, n, v, path in self.opened]
        return enc(self.r0, be32(self.k), self.root, enc(*items))

    @classmethod
    def decode(cls, data: bytes) -> "PartialOpening":
        r0, k, root, items = dec(data, 4)
        opened = []
        for it in dec(items):
            j, rj, n, v, path = dec(it, 5)
            opened.append((int_be(j), rj, n, v, dec(path)))
        return cls(r0, int_be(k), root, opened)

    def fields(self) -> list[Field]:
        return [(n, v) for _, _, n, v, _ in self.opened]


def partial_open(r: bytes, fields: list[Field], names: list[bytes]) -> PartialOpening:
    k = len(fields)
    rj = _keys(r, k)
    leaves = _leaves(rj, fields)
    root = merkle.mth(leaves)
    want = set(names)
    opened = []
    for j in range(1, k + 1):
        n, v = fields[j - 1]
        if n in want:
            opened.append((j, rj[j], n, v, merkle.inclusion_proof(j - 1, leaves)))
    if {o[2] for o in opened} != want:
        raise KeyError("unknown field name in partial opening")
    return PartialOpening(rj[0], k, root, opened)


def verify_partial(h_commit: bytes, po: PartialOpening) -> bool:
    if MAC(po.r0, "commit-root", be32(po.k), po.root) != h_commit:
        return False
    for j, rj, n, v, path in po.opened:
        if not 1 <= j <= po.k:
            return False
        leaf = MAC(rj, "commit-leaf", be32(j), n, v)
        if not merkle.verify_inclusion(j - 1, po.k, leaf, path, po.root):
            return False
    return True
