"""The blind platform (infrastructure), its HTTP front end and client, and the monitor.

The platform stores opaque artifacts, runs the public Ingest checks, appends H_art to an
RFC 9162 log, and signs receipts and checkpoints. It never holds a decryption key. The
monitor trusts nothing the platform says beyond what it can recompute.
"""
from __future__ import annotations

import json
import os
import threading
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import merkle
from .artifact import ingest
from .encoding import dec, enc, label
from .keys import SigningKey, read_manifest, read_pin
from .statements import (Checkpoint, Receipt, Statement, make_checkpoint, make_receipt,
                         make_served_manifest, read_served_manifest)


class PlatformError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def log_leaf(program: str, h_art: bytes) -> bytes:
    return enc(label("log-entry"), program.encode(), h_art)


@dataclass
class Program:
    name: str
    manifest: bytes
    ctx: bytes

    @property
    def fp_auth(self) -> bytes:
        return read_manifest(self.manifest)[1].fingerprint()


class BlindPlatform:
    def __init__(self, inf: SigningKey, state_dir: str | os.PathLike | None = None):
        self.inf = inf
        self.programs: dict[str, Program] = {}
        self.leaves: list[bytes] = []
        self.entries_list: list[tuple[str, bytes]] = []          # (program, h_art) per log index
        self.artifacts: dict[bytes, tuple[bytes, bytes, bytes]] = {}   # h -> (artifact, vk_sub, receipt)
        self.statements: dict[bytes, list[bytes]] = {}
        self.lock = threading.Lock()
        self.dir = Path(state_dir) if state_dir else None
        if self.dir:
            self._load()

    @property
    def vk(self) -> bytes:
        return self.inf.vk

    # -- programs --------------------------------------------------------------------
    def register_program(self, name: str, manifest: bytes, ctx: bytes) -> None:
        read_manifest(manifest)
        self.programs[name] = Program(name, manifest, ctx)
        self._save_programs()

    def served_manifest(self, program: str) -> bytes:
        return make_served_manifest(self.inf, program, self.programs[program].manifest)

    # -- log ---------------------------------------------------------------------------
    def root(self, size: int | None = None) -> bytes:
        size = len(self.leaves) if size is None else size
        return merkle.mth(self.leaves[:size])

    def checkpoint(self, size: int | None = None) -> Checkpoint:
        size = len(self.leaves) if size is None else size
        if not 0 <= size <= len(self.leaves):
            raise PlatformError("BAD_SIZE")
        return make_checkpoint(self.inf, size, self.root(size))

    def inclusion(self, index: int, size: int) -> list[bytes]:
        return merkle.inclusion_proof(index, self.leaves[:size])

    def consistency(self, first: int, second: int) -> list[bytes]:
        if first == second:
            return []
        return merkle.consistency_proof(first, self.leaves[:second])

    # -- intake ------------------------------------------------------------------------
    def submit(self, program: str, artifact: bytes, vk_sub: bytes) -> dict:
        prog = self.programs.get(program)
        if prog is None:
            raise PlatformError("UNKNOWN_PROGRAM")
        art, err = ingest(artifact, vk_sub, prog.fp_auth, prog.ctx)
        if err:
            raise PlatformError(err)
        h = art.digest()
        with self.lock:
            if h in self.artifacts:
                rc = Receipt.decode(self.artifacts[h][2])
            else:
                self.entries_list.append((program, h))
                self.leaves.append(log_leaf(program, h))
                size = len(self.leaves)
                rc = make_receipt(self.inf, program, prog.fp_auth, prog.ctx, h, size - 1, size, self.root(size))
                self.artifacts[h] = (artifact, vk_sub, rc.encode())
                self._save_artifact(h)
        return {"receipt": rc.encode(), "checkpoint": self.checkpoint(rc.size).encode(),
                "proof": self.inclusion(rc.index, rc.size)}

    def entries(self, start: int, end: int) -> list[tuple[str, bytes]]:
        return list(self.entries_list[start:end])

    def get_artifact(self, h: bytes) -> tuple[bytes, bytes, bytes]:
        if h not in self.artifacts:
            raise PlatformError("NOT_FOUND")
        return self.artifacts[h]

    def post_statement(self, program: str, stmt: bytes) -> None:
        s = Statement.decode(stmt)
        _, pub = read_manifest(self.programs[program].manifest)
        if not s.verify(pub.vk):
            raise PlatformError("BAD_STATEMENT")
        self.statements.setdefault(s.h_art, []).append(stmt)
        self._save_artifact(s.h_art)

    def get_statements(self, h: bytes) -> list[bytes]:
        return list(self.statements.get(h, []))

    # -- persistence (plain files; the platform's honesty is never assumed) ------------
    def _save_programs(self) -> None:
        if not self.dir:
            return
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "programs.bin").write_bytes(enc(*[enc(p.name.encode(), p.manifest, p.ctx)
                                                      for p in self.programs.values()]))

    def _save_artifact(self, h: bytes) -> None:
        if not self.dir:
            return
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "log.bin").write_bytes(enc(*[enc(p.encode(), x) for p, x in self.entries_list]))
        if h in self.artifacts:
            a, vk, rc = self.artifacts[h]
            (self.dir / f"{h.hex()}.entry").write_bytes(enc(a, vk, rc, enc(*self.statements.get(h, []))))

    def _load(self) -> None:
        if (self.dir / "programs.bin").exists():
            for item in dec((self.dir / "programs.bin").read_bytes()):
                n, m, c = dec(item, 3)
                self.programs[n.decode()] = Program(n.decode(), m, c)
        if (self.dir / "log.bin").exists():
            for item in dec((self.dir / "log.bin").read_bytes()):
                p, h = dec(item, 2)
                self.entries_list.append((p.decode(), h))
                self.leaves.append(log_leaf(p.decode(), h))
                f = self.dir / f"{h.hex()}.entry"
                if f.exists():
                    a, vk, rc, st = dec(f.read_bytes(), 4)
                    self.artifacts[h] = (a, vk, rc)
                    self.statements[h] = dec(st)


# --- HTTP front end ---------------------------------------------------------------------

def make_handler(platform: BlindPlatform):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):            # quiet
            pass

        def _send(self, code: int, body: bytes = b"", ctype: str = "application/octet-stream"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _err(self, e: Exception):
            code = e.code if isinstance(e, PlatformError) else "BAD_REQUEST"
            self._send(404 if code in ("NOT_FOUND", "UNKNOWN_PROGRAM") else 400,
                       json.dumps({"error": code}).encode(), "application/json")

        def do_GET(self):
            u = urllib.parse.urlparse(self.path)
            q = dict(urllib.parse.parse_qsl(u.query))
            parts = u.path.strip("/").split("/")
            try:
                if len(parts) == 3 and parts[0] == "programs" and parts[2] == "manifest":
                    return self._send(200, platform.served_manifest(parts[1]))
                if len(parts) == 2 and parts[0] == "artifacts":
                    return self._send(200, enc(*platform.get_artifact(bytes.fromhex(parts[1]))))
                if len(parts) == 2 and parts[0] == "statements":
                    return self._send(200, enc(*platform.get_statements(bytes.fromhex(parts[1]))))
                if parts == ["checkpoint"]:
                    size = int(q["size"]) if "size" in q else None
                    return self._send(200, platform.checkpoint(size).encode())
                if parts == ["inclusion"]:
                    return self._send(200, enc(*platform.inclusion(int(q["index"]), int(q["size"]))))
                if parts == ["entries"]:
                    ents = platform.entries(int(q["start"]), int(q["end"]))
                    return self._send(200, enc(*[enc(p.encode(), h) for p, h in ents]))
                if parts == ["consistency"]:
                    return self._send(200, enc(*platform.consistency(int(q["first"]), int(q["second"]))))
                self._send(404, b'{"error":"NO_ROUTE"}', "application/json")
            except Exception as e:     # noqa: BLE001
                self._err(e)

        def do_POST(self):
            parts = urllib.parse.urlparse(self.path).path.strip("/").split("/")
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            try:
                if len(parts) == 3 and parts[0] == "programs" and parts[2] == "submit":
                    artifact, vk_sub = dec(body, 2)
                    out = platform.submit(parts[1], artifact, vk_sub)
                    return self._send(200, enc(out["receipt"], out["checkpoint"], enc(*out["proof"])))
                if len(parts) == 3 and parts[0] == "programs" and parts[2] == "statement":
                    platform.post_statement(parts[1], body)
                    return self._send(204)
                self._send(404, b'{"error":"NO_ROUTE"}', "application/json")
            except Exception as e:     # noqa: BLE001
                self._err(e)
    return Handler


def serve(platform: BlindPlatform, host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((host, port), make_handler(platform))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class PlatformClient:
    """Speaks the HTTP API; returns the same shapes as BlindPlatform's methods."""

    def __init__(self, url: str, timeout: float = 30):
        self.url = url.rstrip("/")
        self.timeout = timeout

    def _req(self, method: str, path: str, body: bytes | None = None) -> bytes:
        req = urllib.request.Request(self.url + path, data=body, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            try:
                code = json.loads(e.read())["error"]
            except Exception:
                code = f"HTTP_{e.code}"
            raise PlatformError(code) from None

    def served_manifest(self, program: str) -> bytes:
        return self._req("GET", f"/programs/{program}/manifest")

    def submit(self, program: str, artifact: bytes, vk_sub: bytes) -> dict:
        rc, cp, proof = dec(self._req("POST", f"/programs/{program}/submit", enc(artifact, vk_sub)), 3)
        return {"receipt": rc, "checkpoint": cp, "proof": dec(proof)}

    def post_statement(self, program: str, stmt: bytes) -> None:
        self._req("POST", f"/programs/{program}/statement", stmt)

    def get_artifact(self, h: bytes) -> tuple[bytes, bytes, bytes]:
        a, vk, rc = dec(self._req("GET", f"/artifacts/{h.hex()}"), 3)
        return a, vk, rc

    def get_statements(self, h: bytes) -> list[bytes]:
        return dec(self._req("GET", f"/statements/{h.hex()}"))

    def entries(self, start: int, end: int) -> list[tuple[str, bytes]]:
        out = dec(self._req("GET", f"/entries?start={start}&end={end}"))
        return [(p.decode(), h) for p, h in (dec(x, 2) for x in out)]

    def checkpoint(self, size: int | None = None) -> Checkpoint:
        return Checkpoint.decode(self._req("GET", "/checkpoint" + (f"?size={size}" if size is not None else "")))

    def inclusion(self, index: int, size: int) -> list[bytes]:
        return dec(self._req("GET", f"/inclusion?index={index}&size={size}"))

    def consistency(self, first: int, second: int) -> list[bytes]:
        return dec(self._req("GET", f"/consistency?first={first}&second={second}"))


# --- monitor ------------------------------------------------------------------------------

@dataclass
class Finding:
    what: str
    party: str           # who the evidence names
    detail: str


@dataclass
class Monitor:
    vk_inf: bytes
    fp_pin: bytes
    program: str
    heads: list = field(default_factory=list)          # observed Checkpoints
    findings: list = field(default_factory=list)

    def _flag(self, what: str, detail: str) -> Finding:
        f = Finding(what, "inf", detail)
        self.findings.append(f)
        return f

    def check_manifest(self, platform) -> Finding | None:
        sm = platform.served_manifest(self.program)
        got = read_served_manifest(sm, self.vk_inf)
        if got is None:
            return self._flag("manifest", "served manifest is not signed by the pinned platform key")
        _, manifest = got
        _, pub = read_manifest(manifest)
        if pub.fingerprint() != self.fp_pin:
            return self._flag("key substitution", "the platform signed a manifest whose key does "
                              "not match the pinned fingerprint")
        return None

    def observe(self, platform) -> Finding | None:
        cp = platform.checkpoint()
        if not cp.verify(self.vk_inf):
            return self._flag("checkpoint", "checkpoint not signed by the pinned key")
        for prev in self.heads:
            if prev.size <= cp.size:
                proof = platform.consistency(prev.size, cp.size) if prev.size else []
                ok = prev.size == 0 or merkle.verify_consistency(prev.size, cp.size, prev.root,
                                                                 cp.root, proof)
                if not ok:
                    return self._flag("log rewritten", f"signed heads of size {prev.size} and "
                                      f"{cp.size} are inconsistent")
            else:
                return self._flag("log shrank", f"signed head of size {cp.size} after {prev.size}")
        self.heads.append(cp)
        return None

    def check_receipt(self, platform, receipt: bytes, vk_sub: bytes, ctx: bytes) -> Finding | None:
        rc = Receipt.decode(receipt)
        if not rc.verify(self.vk_inf):
            return None                                     # not evidence against anyone
        cp = platform.checkpoint()
        if cp.size < rc.size:
            return self._flag("log shrank", "current head is smaller than a receipted size")
        proof = platform.consistency(rc.size, cp.size)
        if not merkle.verify_consistency(rc.size, cp.size, rc.root, cp.root, proof):
            return self._flag("log rewritten", "receipted head is not a prefix of the current log")
        incl = platform.inclusion(rc.index, cp.size)
        if not merkle.verify_inclusion(rc.index, cp.size, log_leaf(rc.program, rc.h_art), incl, cp.root):
            return self._flag("entry moved or removed", f"receipted entry {rc.index} is not in the log")
        try:
            art, vk, _ = platform.get_artifact(rc.h_art)
        except PlatformError:
            return self._flag("artifact withheld", "receipted artifact not served")
        a, err = ingest(art, vk_sub, self.fp_pin, ctx)
        if err or a.digest() != rc.h_art:
            return self._flag("artifact corrupted", f"served artifact fails Ingest ({err or 'digest'})")
        return None

    def check_forks(self, platform, ctx: bytes) -> Finding | None:
        """Two artifacts by one submitter at one chain index: the submitter signed a fork."""
        seen: dict[tuple, bytes] = {}
        for _, h in platform.entries(0, platform.checkpoint().size):
            try:
                a, vk, _ = platform.get_artifact(h)
            except PlatformError:
                continue
            art, err = ingest(a, vk, self.fp_pin, ctx)
            if err:
                continue
            k = (art.T.fp_sub, art.T.index)
            if seen.setdefault(k, art.digest()) != art.digest():
                f = Finding("chain fork", "sub", f"two signed artifacts at index {art.T.index}")
                self.findings.append(f)
                return f
        return None

    def audit(self, platform, ctx: bytes) -> list[Finding]:
        """Recompute the log from served entries; every entry must be an artifact that passes
        Ingest, because an honest platform logs nothing else."""
        out = []
        cp = platform.checkpoint()
        if not cp.verify(self.vk_inf):
            return [self._flag("checkpoint", "checkpoint not signed by the pinned key")]
        ents = platform.entries(0, cp.size)
        if merkle.mth([log_leaf(p, h) for p, h in ents]) != cp.root:
            out.append(self._flag("entries inconsistent", "served entries do not hash to the signed head"))
        for p, h in ents:
            try:
                a, vk, _ = platform.get_artifact(h)
            except PlatformError:
                out.append(self._flag("artifact withheld", f"logged entry {h.hex()[:16]} not served"))
                continue
            art, err = ingest(a, vk, self.fp_pin, ctx)
            if err or art.digest() != h:
                out.append(self._flag("invalid entry", f"logged entry {h.hex()[:16]} fails Ingest ({err or 'digest'})"))
        return out
