"""The public record: an append-only log whose heads are cosigned by independent witnesses
(paper Section 7.2).

The operator of the record is not trusted for integrity. A head counts only with cosignatures
from a quorum of pinned witnesses, and a witness cosigns only a head that extends the last one
it cosigned, together with its own clock reading. Filings, statements, disputes, refutations and
extensions are published here by the party that makes them, so the platform cannot drop them.
"""
from __future__ import annotations

import threading
import time
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import merkle
from .encoding import (H, DecodeError, be32, be64, dec, enc, int_be, label, pack_file, unpack_file)
from .keys import VK_LEN, SigningKey, sign, verify

KINDS = ("RECEIPT", "ARTIFACT", "STATEMENT", "DISPUTE", "REFUTATION", "EXTENSION")


class RecordError(Exception):
    pass


@dataclass(frozen=True)
class RecordConfig:
    """Identity of a record: its origin, the witness keys, and the quorum. Its digest is in the
    authority's policy, hence under the pin."""
    origin: str
    quorum: int
    witnesses: tuple

    def __post_init__(self):
        n = len(self.witnesses)
        if len(set(self.witnesses)) != n or any(len(v) != VK_LEN for v in self.witnesses):
            raise ValueError("bad witness keys")
        if not n / 2 < self.quorum <= n:
            raise ValueError("two quorums must intersect: quorum > n/2")

    def digest(self) -> bytes:
        return H("record-config", self.origin.encode(), be32(self.quorum), *self.witnesses)

    def encode(self) -> bytes:
        return pack_file("record-config", self.origin.encode(), be32(self.quorum), *self.witnesses)

    @classmethod
    def decode(cls, data: bytes) -> "RecordConfig":
        _, f = unpack_file(data, "record-config")
        if len(f) < 3:
            raise DecodeError("bad record config")
        return cls(f[0].decode(), int_be(f[1]), tuple(f[2:]))


@dataclass(frozen=True)
class Entry:
    kind: str
    h_art: bytes
    body: bytes

    def encode(self) -> bytes:
        return enc(label("record-entry"), self.kind.encode(), self.h_art, self.body)

    @classmethod
    def decode(cls, data: bytes) -> "Entry":
        lab, kind, h, body = dec(data, 4)
        if lab != label("record-entry") or kind.decode() not in KINDS or len(h) != 32:
            raise DecodeError("not a record entry")
        return cls(kind.decode(), h, body)


def cosign_message(origin: str, size: int, root: bytes, t: int) -> bytes:
    return enc(b"COSIGN", origin.encode(), be64(size), root, be64(t))


@dataclass(frozen=True)
class Head:
    size: int
    root: bytes
    cosigs: tuple            # (vk, time, signature)

    def encode(self) -> bytes:
        return pack_file("record-head", be64(self.size), self.root,
                         *[enc(vk, be64(t), s) for vk, t, s in self.cosigs])

    @classmethod
    def decode(cls, data: bytes) -> "Head":
        _, f = unpack_file(data, "record-head")
        cs = []
        for c in f[2:]:
            vk, t, s = dec(c, 3)
            cs.append((vk, int_be(t), s))
        return cls(int_be(f[0]), f[1], tuple(cs))

    def times(self, cfg: RecordConfig) -> list[int] | None:
        """Times of the valid cosignatures, sorted; None without a quorum."""
        ts = {vk: t for vk, t, s in self.cosigs if vk in cfg.witnesses
              and verify(vk, s, cosign_message(cfg.origin, self.size, self.root, t), "cosignature")}
        return sorted(ts.values()) if len(ts) >= cfg.quorum else None


class Witness:
    """Cosigns a head only if it extends the last head it cosigned. Its clock never runs back."""

    def __init__(self, key: SigningKey, origin: str, clock=time.time, state: str | None = None):
        self.key, self.origin, self.clock = key, origin, clock
        self.size, self.root, self.last = 0, merkle.mth([]), 0
        self.path = Path(state) if state else None
        self.lock = threading.Lock()
        if self.path and self.path.exists():
            a, self.root, c = dec(self.path.read_bytes(), 3)
            self.size, self.last = int_be(a), int_be(c)

    @property
    def vk(self) -> bytes:
        return self.key.vk

    def cosign(self, old_size: int, size: int, root: bytes, proof: list) -> tuple:
        with self.lock:
            if old_size != self.size:
                raise RecordError(f"last cosigned size is {self.size}")
            if self.size == 0:
                ok = size > 0 or root == self.root
            else:
                ok = merkle.verify_consistency(self.size, size, self.root, root, proof)
            if not ok:
                raise RecordError("head does not extend the last cosigned head")
            t = max(int(self.clock()), self.last)
            self.size, self.root, self.last = size, root, t
            if self.path:                                   # persist before releasing a signature
                tmp = self.path.with_suffix(".tmp")
                tmp.write_bytes(enc(be64(size), root, be64(t)))
                tmp.replace(self.path)
            return self.vk, t, sign(self.key.sk, cosign_message(self.origin, size, root, t), "cosignature")


class PublicRecord:
    """The operator. `witnesses` are Witness objects or WitnessClients."""

    def __init__(self, cfg: RecordConfig, witnesses: list, state: str | None = None):
        self.cfg, self.witnesses = cfg, witnesses
        self.entries: list[bytes] = []
        self.heads: list[Head] = []
        self.lock = threading.RLock()
        self.path = Path(state) if state else None
        if self.path and self.path.exists():
            a, b = dec(self.path.read_bytes(), 2)
            self.entries, self.heads = dec(a), [Head.decode(x) for x in dec(b)]

    def refresh(self) -> Head:
        """Ask every witness to cosign the current head; needs a quorum."""
        with self.lock:
            size, root, cs = len(self.entries), merkle.mth(self.entries), []
            for w in self.witnesses:
                try:
                    old = w.size
                    proof = merkle.consistency_proof(old, self.entries) if 0 < old < size else []
                    cs.append(w.cosign(old, size, root, proof))
                except Exception:                           # noqa: BLE001  a witness may be down
                    continue
            head = Head(size, root, tuple(cs))
            if head.times(self.cfg) is None:
                raise RecordError("no quorum of witnesses")
            self.heads.append(head)
            self._save()
            return head

    def post(self, entry: Entry) -> tuple[int, Head]:
        data = entry.encode()
        Entry.decode(data)
        with self.lock:
            if data in self.entries:
                i = self.entries.index(data)
                covered = [h for h in self.heads if h.size > i]
                return i, covered[-1] if covered else self.refresh()
            self.entries.append(data)
            self._save()                                    # before any witness signs a head over it
            return len(self.entries) - 1, self.refresh()

    def _save(self) -> None:
        if self.path:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_bytes(enc(enc(*self.entries), enc(*[h.encode() for h in self.heads])))
            tmp.replace(self.path)

    def view(self) -> "RecordView":
        with self.lock:
            return RecordView(self.cfg, list(self.entries), list(self.heads))


class RecordView:
    """What a verifier concludes from entries and heads, given only the pinned config.

    More heads only sharpen the answers: a party that relies on an entry keeps the head it got
    when it posted. Heads without a quorum, or that do not match the entries, are discarded.
    """

    def __init__(self, cfg: RecordConfig, entries: list, heads: list):
        self.cfg = cfg
        # (size, lo, hi). Every q cosignatures of a head form a quorum head. lo is the best
        # "all times at least" among them and hi the best "all times at most", so a corrupt
        # witness with a wild clock cannot move a date while q honest ones cosign.
        self.good: list[tuple[int, int, int]] = []
        roots: dict[int, bytes] = {}
        for h in heads:
            ts = h.times(cfg)
            if ts is None or h.size > len(entries):
                continue
            if roots.setdefault(h.size, merkle.mth(entries[:h.size])) == h.root:
                self.good.append((h.size, ts[-cfg.quorum], ts[cfg.quorum - 1]))
        size = max((s for s, _, _ in self.good), default=0)
        self.items: list[Entry | None] = []
        for e in entries[:size]:                            # only what a quorum has cosigned
            try:
                self.items.append(Entry.decode(e))
            except (DecodeError, ValueError):
                self.items.append(None)

    @property
    def now(self) -> int:
        """The record's own clock: a quorum that cosigned a full head had reached this time."""
        size = len(self.items)
        return max((lo for s, lo, _ in self.good if s == size), default=0)

    def find(self, kind: str, h_art: bytes) -> list[tuple[int, bytes]]:
        return [(i, e.body) for i, e in enumerate(self.items)
                if e is not None and e.kind == kind and e.h_art == h_art]

    def time(self, i: int) -> int:
        """An upper bound on when entry i was in the record."""
        return min(hi for s, _, hi in self.good if s > i)

    def late(self, i: int, deadline: int) -> bool:
        """Proven late: some quorum head from `deadline` or after does not contain entry i."""
        return any(lo >= deadline and s <= i for s, lo, _ in self.good)


# --- HTTP: the record, its witnesses, and clients -------------------------------------------

def _serve(handler, host: str, port: int) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((host, port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class _Base(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code: int, body: bytes = b""):
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> bytes:
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))


def serve_witness(w: Witness, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    class Handler(_Base):
        def do_GET(self):
            self._send(200, enc(w.vk, be64(w.size)))

        def do_POST(self):
            try:
                old, size, root, proof = dec(self._body(), 4)
                vk, t, s = w.cosign(int_be(old), int_be(size), root, dec(proof))
                self._send(200, enc(vk, be64(t), s))
            except Exception as e:                          # noqa: BLE001
                self._send(409, str(e).encode())
    return _serve(Handler, host, port)


def serve_record(rec: PublicRecord, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    class Handler(_Base):
        def do_GET(self):
            if self.path == "/view":
                with rec.lock:
                    return self._send(200, enc(enc(*rec.entries), enc(*[h.encode() for h in rec.heads])))
            self._send(404)

        def do_POST(self):
            try:
                if self.path == "/entries":
                    i, head = rec.post(Entry.decode(self._body()))
                    return self._send(200, enc(be64(i), head.encode()))
                if self.path == "/refresh":
                    return self._send(200, rec.refresh().encode())
                self._send(404)
            except Exception as e:                          # noqa: BLE001
                self._send(400, str(e).encode())
    return _serve(Handler, host, port)


def _http(url: str, data: bytes | None = None, timeout: float = 30) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, data=data), timeout=timeout) as r:
        return r.read()


class WitnessClient:
    def __init__(self, url: str):
        self.url = url

    @property
    def size(self) -> int:
        return int_be(dec(_http(self.url), 2)[1])

    def cosign(self, old: int, size: int, root: bytes, proof: list) -> tuple:
        vk, t, s = dec(_http(self.url, enc(be64(old), be64(size), root, enc(*proof))), 3)
        return vk, int_be(t), s


class RecordClient:
    """Same interface as PublicRecord, over HTTP; the config is pinned, never fetched."""

    def __init__(self, url: str, cfg: RecordConfig):
        self.url, self.cfg = url.rstrip("/"), cfg

    def post(self, entry: Entry) -> tuple[int, Head]:
        i, head = dec(_http(self.url + "/entries", entry.encode()), 2)
        return int_be(i), Head.decode(head)

    def refresh(self) -> Head:
        return Head.decode(_http(self.url + "/refresh", b""))

    def view(self) -> RecordView:
        ents, heads = dec(_http(self.url + "/view"), 2)
        return RecordView(self.cfg, dec(ents), [Head.decode(h) for h in dec(heads)])
