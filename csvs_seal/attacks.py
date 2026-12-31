"""Adversarial harness (paper Section 8.5). Every outcome is computed by the monitor or the
judge, never asserted; run_all() fails if any attack is not caught as the paper claims."""
from __future__ import annotations

import os
from dataclasses import dataclass, replace

from cryptography.hazmat.primitives.asymmetric import mlkem

from . import commit as cm
from . import hpke, mlkem_py
from . import judge as J
from . import statements as st
from .artifact import (Artifact, ChainState, HPKE_INFO, Transcript, key_confirmation,
                       open_with_secret, reveal, seal, size_class)
from .encoding import H, be64
from .keys import (DAY, AuthorityKey, Policy, SigningKey, make_manifest, sign, submitter_fingerprint)
from .platform import BlindPlatform, Monitor, log_leaf, PlatformError
from . import merkle, roles
from .record import Entry, PublicRecord, RecordConfig, RecordError, Witness

NAMES = {frozenset(): "---", frozenset({"inf"}): "infrastructure", frozenset({"auth"}): "authority",
         frozenset({"sub"}): "submitter", frozenset({"sub", "auth"}): "submitter or authority",
         frozenset({"auth", "inf"}): "authority or infrastructure"}
REPORT = [(b"title", b"IDOR in /api/invoices"), (b"asset", b"api.acme.example"),
          (b"weakness", b"CWE-639"), (b"details", b"GET /api/invoices/<id> returns any tenant's invoice." * 40)]


class EvilPlatform(BlindPlatform):
    """A platform that deviates; each method is one deviation of Section 4.1."""

    def serve_substituted_key(self, program: str, evil_manifest: bytes) -> None:
        self.programs[program].manifest = evil_manifest

    def corrupt(self, h: bytes, part: str) -> None:
        a, vk, rc = self.artifacts[h]
        art = Artifact.decode(a)
        if part == "C":
            art = replace(art, C=art.C[:100] + bytes([art.C[100] ^ 1]) + art.C[101:])
        else:
            art = replace(art, ct=art.ct[:100] + bytes([art.ct[100] ^ 1]) + art.ct[101:])
        self.artifacts[h] = (art.encode(), vk, rc)

    def insert_unchecked(self, program: str, artifact: bytes, vk_sub: bytes) -> bytes:
        """Log an artifact without running Ingest."""
        h = Artifact.decode(artifact).digest()
        self.entries_list.append((program, h))
        self.leaves.append(log_leaf(program, h))
        self.artifacts[h] = (artifact, vk_sub, b"")
        return h

    def suppress_and_reroot(self, h: bytes) -> None:
        i = [x for _, x in self.entries_list].index(h)
        del self.entries_list[i]
        del self.leaves[i]
        del self.artifacts[h]

    def reorder(self, i: int, j: int) -> None:
        for lst in (self.entries_list, self.leaves):
            lst[i], lst[j] = lst[j], lst[i]


class Clock:
    """Simulated time, so that embargoes of 90 days run in milliseconds."""

    def __init__(self, t: int = 1798761600):                 # 2027-01-01T00:00:00Z
        self.t = t

    def __call__(self) -> int:
        return self.t

    def advance(self, seconds: int) -> None:
        self.t += seconds


W_MIN, W_SRV, W_FILE = 30 * DAY, 3 * DAY, 1 * DAY


def make_record(clock, n: int = 4, quorum: int = 3, origin: str = "record.example/csvs"):
    ws = [Witness(SigningKey.generate("witness"), origin, clock) for _ in range(n)]
    cfg = RecordConfig(origin, quorum, tuple(w.vk for w in ws))
    return PublicRecord(cfg, ws)


class World:
    def __init__(self, platform_cls=BlindPlatform, ctx: bytes = b"bugbounty/acme-api", w_min: int = W_MIN):
        self.clock = Clock()
        self.record = make_record(self.clock)
        self.auth = AuthorityKey.generate(Policy(w_min, W_SRV, W_FILE, self.record.cfg.digest()))
        self.pub = self.auth.public()
        self.sub = SigningKey.generate("submitter")
        self.inf = SigningKey.generate("infrastructure")
        self.ctx = ctx
        self.plat = platform_cls(self.inf)
        self.plat.register_program("acme", make_manifest(self.auth, "acme"), ctx)
        self.monitor = Monitor(self.inf.vk, self.pub.fingerprint(), "acme")
        self.state = ChainState.start(ctx, self.sub.vk)
        self.tau = self.clock() + 90 * DAY

    def seal(self, fields=REPORT, retain_coins=True, tau=None):
        art, bundle, self.state = seal(fields, self.sub, self.pub, self.state,
                                       tau_pub=tau or self.tau, retain_coins=retain_coins)
        return art, bundle

    def submit(self, fields=REPORT, retain_coins=True, tau=None):
        """Seal, submit, and file the receipt in the public record."""
        art, bundle = self.seal(fields, retain_coins, tau)
        return art, bundle, self.send(art)

    def send(self, art, key=None):
        out = self.plat.submit("acme", art.encode(), (key or self.sub).vk)
        roles.file_receipt(self.record, out["receipt"])
        return out

    def post(self, *stmts) -> None:
        for s in stmts:
            self.record.post(Entry("STATEMENT", s.h_art, s.encode()))

    def tick(self, seconds: int) -> None:
        self.clock.advance(seconds)
        self.record.refresh()

    def past_publication(self) -> None:
        self.tick(max(0, self.tau - self.clock()) + 1)

    def watch(self) -> dict:
        """One pass of an honest authority; posts its MISSING complaints."""
        have, complaints = roles.authority_watch(self.record.view(), self.auth, self.inf.vk, self.ctx,
                                                 "acme", self.plat.get_artifact)
        for e in complaints:
            self.record.post(e)
        return have

    def judge(self, h: bytes, private=()):
        try:
            presented = self.plat.get_artifact(h)[:2]
        except PlatformError:
            presented = None
        return J.judge(J.Evidence(h, self.record.view(), self.inf.vk, self.pub.fingerprint(), self.pub,
                                  self.ctx, presented, tuple(private)))


def forge_seal(w: World, *, h_commit: bytes | None = None, kc: bytes | None = None,
               key: SigningKey | None = None, ct_ss: tuple | None = None, c: bytes | None = None):
    """Build an artifact with chosen defects, signed by `key` (default: the submitter)."""
    key = key or w.sub
    r, m = os.urandom(32), os.urandom(32)
    ss, ct = ct_ss or mlkem_py.encaps_internal(w.pub.ek, m)
    ctx_h = hpke.key_schedule(ss, HPKE_INFO)
    T = Transcript(w.ctx, submitter_fingerprint(key.vk), w.pub.fingerprint(),
                   h_commit or cm.commit(r, REPORT), H("kem-ct", ct), w.tau, w.state.index, w.state.prev,
                   b"\x00" * 32)
    T = replace(T, kc=kc or key_confirmation(ctx_h, T.core_hash()))
    p_hat = cm.encode_payload(REPORT)
    M = r + be64(len(p_hat)) + p_hat
    M = M + b"\x00" * (size_class(len(M)) - len(M))
    C = c if c is not None else ctx_h.seal(T.hash(), M)
    art = Artifact(T, ct, C, b"")
    return replace(art, sig=sign(key.sk, art.digest(), "artifact")), m


@dataclass
class Row:
    attack: str
    outcome: str
    attributed: str
    expected: tuple

    @property
    def ok(self) -> bool:
        return (self.outcome, self.attributed) == self.expected


def _detected(finding) -> tuple[str, str]:
    if not finding:
        return "missed", "---"
    return "detected", NAMES[frozenset({finding.party})]


class ForkingOperator:
    """Runs a second history of the record and asks the witnesses to cosign it."""

    def __init__(self, record: PublicRecord, corrupt: int):
        self.record, self.corrupt = record, corrupt

    def forked_head(self, entries: list[bytes]):
        from .record import Head, cosign_message
        size, root, cs = len(entries), merkle.mth(entries), []
        for i, w in enumerate(self.record.witnesses):
            if i < self.corrupt:                            # a corrupt witness signs anything
                t = int(w.clock())
                msg = cosign_message(w.origin, size, root, t)
                cs.append((w.vk, t, sign(w.key.sk, msg, "cosignature")))
                continue
            for proof in ([], merkle.consistency_proof(min(w.size, size), entries)):
                try:
                    cs.append(w.cosign(w.size, size, root, proof))
                    break
                except RecordError:
                    pass
        return Head(size, root, tuple(cs))


def run_all() -> list[Row]:
    rows: list[Row] = []

    def add(name, outcome, attributed, expected):
        rows.append(Row(name, outcome, attributed, expected))

    def verdict(name, w, h, expected, private=()):
        v = w.judge(h, private).verdict
        add(name, "pending" if v is None else "detected" if v else "missed", NAMES.get(v, "---"),
            ("detected", expected))

    # --- honest run
    w = World()
    art, b, out = w.submit()
    assert w.judge(art.digest()).verdict is None             # nothing is due yet
    res = reveal(Artifact.decode(w.watch()[art.digest()][0]), w.auth)
    w.tick(80 * DAY)
    w.post(st.stmt_open(w.auth, art.digest(), res.fields, res.r))
    w.past_publication()
    v = w.judge(art.digest())
    add("Honest run (baseline)", "opens" if v.verdict == frozenset() and v.step == "opening" else "fails",
        NAMES[v.verdict], ("opens", "---"))

    # --- the platform
    w = World()
    art, b, out = w.submit()
    own = mlkem.MLKEM768PrivateKey.generate()
    res = open_with_secret(art, own.decapsulate(art.ct))
    add("Read payload before disclosure", "confined" if res.error == "KEY_CONFIRM" else "READ",
        "--- (Backend Blindness)", ("confined", "--- (Backend Blindness)"))

    w = World(EvilPlatform)
    evil = AuthorityKey.generate(w.auth.policy)
    w.plat.serve_substituted_key("acme", make_manifest(evil, "acme"))
    from .keys import read_manifest
    from .platform import read_served_manifest
    _, served = read_manifest(read_served_manifest(w.plat.served_manifest("acme"), w.inf.vk)[1])
    unpinned_art, _, _ = seal(REPORT, w.sub, served, ChainState.start(w.ctx, w.sub.vk))
    lost = reveal(unpinned_art, evil).error is None          # the unpinned submitter's report is read
    add("Authority key substitution", *_detected(w.monitor.check_manifest(w.plat)), ("detected", "infrastructure"))
    assert lost, "substitution should succeed against an unpinned submitter (Proposition 1)"

    for part, name in (("C", "Corrupt ciphertext body C"), ("ct", "Corrupt KEM ciphertext")):
        w = World(EvilPlatform)
        art, b, out = w.submit()
        w.plat.corrupt(art.digest(), part)
        verdict(name, w, art.digest(), "infrastructure")

    w = World(EvilPlatform)
    w.submit()
    forged, _ = forge_seal(w, key=SigningKey.generate("submitter"))
    forged = replace(forged, T=replace(forged.T, fp_sub=submitter_fingerprint(w.sub.vk)))
    w.plat.insert_unchecked("acme", forged.encode(), w.sub.vk)
    found = w.monitor.audit(w.plat, w.ctx)
    add("Fabricate artifact as submitter", *_detected(found[0] if found else None), ("detected", "infrastructure"))

    w = World(EvilPlatform)
    art1, _, out1 = w.submit()
    w.submit()
    w.monitor.observe(w.plat)
    w.plat.suppress_and_reroot(art1.digest())
    add("Suppress artifact + rewrite log", *_detected(
        w.monitor.observe(w.plat) or w.monitor.check_receipt(w.plat, out1["receipt"], w.sub.vk, w.ctx)),
        ("detected", "infrastructure"))

    w = World(EvilPlatform)
    w.submit()
    w.submit()
    w.monitor.observe(w.plat)
    w.plat.reorder(0, 1)
    add("Backdate by log reordering", *_detected(w.monitor.observe(w.plat)), ("detected", "infrastructure"))

    # refused at the door: the submitter files the artifact itself, and the authority still gets it
    w = World()
    art, b = w.seal()
    roles.file_directly(w.record, art.encode(), w.sub.vk)    # the platform issued no receipt
    got = w.watch().get(art.digest())
    served = got is not None and reveal(Artifact.decode(got[0]), w.auth).error is None
    w.past_publication()
    still_owed = w.judge(art.digest()).verdict == frozenset({"auth"})
    add("Refuse a report at intake", "confined" if served and still_owed else "SUPPRESSED",
        "--- (direct filing)", ("confined", "--- (direct filing)"))

    # receipted, then not served to the authority
    w = World(EvilPlatform)
    art, b, out = w.submit()
    held = w.plat.artifacts.pop(art.digest())
    assert art.digest() not in w.watch()                     # the honest authority complains
    w.tick(W_SRV + 1)
    w.plat.artifacts[art.digest()] = held                    # it even answers the judge
    verdict("Receipt, then withhold from authority", w, art.digest(), "infrastructure")

    # re-wrap a victim's KEM ciphertext in the platform's own transcript (Remark 1)
    w = World()
    victim, _, _ = w.submit()
    mallory = SigningKey.generate("submitter")
    T = Transcript(w.ctx, submitter_fingerprint(mallory.vk), w.pub.fingerprint(), os.urandom(32),
                   H("kem-ct", victim.ct), w.tau, 1, os.urandom(32), os.urandom(32))
    wrapped = Artifact(T, victim.ct, os.urandom(len(victim.C)), b"")
    wrapped = replace(wrapped, sig=sign(mallory.sk, wrapped.digest(), "artifact"))
    w.plat.submit("acme", wrapped.encode(), mallory.vk)      # passes Ingest
    res = reveal(wrapped, w.auth)
    add("Re-wrap a victim's KEM ciphertext",
        "confined" if res.error == "KEY_CONFIRM" and res.shared_secret is None else "LEAKED",
        "--- (key confirmation)", ("confined", "--- (key confirmation)"))

    # --- the public record: a second history, with one of the four witnesses corrupt
    w = World()
    art, b, out = w.submit()
    w.submit()
    w.watch()
    fork = ForkingOperator(w.record, corrupt=1).forked_head(list(reversed(w.record.entries)))
    add("Fork the public record", "confined" if fork.times(w.record.cfg) is None else "FORKED",
        "--- (witness quorum)", ("confined", "--- (witness quorum)"))

    # --- the authority
    w = World()
    art, b, out = w.submit()
    h = art.digest()
    w.post(st.stmt_reject(w.auth, h, "KEY_CONFIRM"))
    w.past_publication()
    w.record.post(Entry("REFUTATION", h, st.make_refutation(w.sub, h, b.m)))
    verdict("Authority false rejection (coins kept)", w, h, "authority")

    w = World()
    art, b, out = w.submit(retain_coins=False)
    w.post(st.stmt_reject(w.auth, art.digest(), "KEY_CONFIRM"))
    w.past_publication()
    verdict("Authority false rejection (no coins)", w, art.digest(), "submitter or authority")

    w = World()
    art, b, out = w.submit()
    w.post(st.stmt_reject(w.auth, art.digest(), "AEAD"),
           st.stmt_release(w.auth, art.digest(), w.auth.kem.decapsulate(art.ct)))
    verdict("Authority false AEAD rejection", w, art.digest(), "authority")

    w = World()
    art, b, out = w.submit()
    res = reveal(art, w.auth)
    w.post(st.stmt_open(w.auth, art.digest(), res.fields, res.r), st.stmt_reject(w.auth, art.digest(), "PAD"))
    verdict("Authority equivocation", w, art.digest(), "authority")

    w = World()
    art, b, out = w.submit()
    w.past_publication()
    verdict("Authority stays silent past the date", w, art.digest(), "authority")

    w = World()
    art, b, out = w.submit()
    res = reveal(art, w.auth)
    w.past_publication()
    w.tick(DAY)
    w.post(st.stmt_open(w.auth, art.digest(), res.fields, res.r))
    verdict("Authority opens late", w, art.digest(), "authority")

    w = World()
    art, b, out = w.submit()
    h, later = art.digest(), w.tau + 365 * DAY
    alone = st.sign_extension(w.auth, h, later)              # signs both halves itself
    w.record.post(Entry("EXTENSION", h, st.make_extension(h, later, alone, alone)))
    w.past_publication()
    verdict("Authority moves the date alone", w, h, "authority")

    w = World()
    art, b, out = w.submit()
    h = art.digest()
    w.post(st.stmt_missing(w.auth, h))                       # it was served; it says it was not
    for e in roles.platform_watch(w.record.view(), w.plat):
        w.record.post(e)
    w.past_publication()
    verdict("Authority falsely reports it missing", w, h, "authority")

    # --- the submitter, or someone posing as one
    w = World()
    bad, _ = forge_seal(w, h_commit=os.urandom(32))
    w.send(bad)
    res = reveal(bad, w.auth)
    w.post(st.stmt_reject(w.auth, bad.digest(), res.error), st.stmt_release(w.auth, bad.digest(), res.shared_secret))
    verdict("Submitter seals a malformed artifact", w, bad.digest(), "submitter")

    w = World()
    bad, m = forge_seal(w, kc=os.urandom(32))
    w.send(bad)
    assert reveal(bad, w.auth).error == "KEY_CONFIRM"
    w.post(st.stmt_reject(w.auth, bad.digest(), "KEY_CONFIRM"))
    w.record.post(Entry("REFUTATION", bad.digest(), st.make_refutation(w.sub, bad.digest(), m)))
    verdict("Submitter false dispute", w, bad.digest(), "submitter")

    w = World()
    art, b, out = w.submit()
    h = art.digest()
    w.post(st.stmt_reject(w.auth, h, "KEY_CONFIRM"))
    mallory = SigningKey.generate("submitter")
    w.record.post(Entry("REFUTATION", h, st.make_refutation(mallory, h, os.urandom(32))))
    w.past_publication()
    verdict("Forged coins to frame a submitter", w, h, "submitter or authority")

    w = World()
    art, b, out = w.submit(tau=w.clock() + 1)                # "publish my zero-day in one second"
    w.tick(DAY)
    v = w.judge(art.digest())
    add("Submitter demands immediate opening", "confined" if v.verdict is None else "detected",
        "--- (minimum embargo)", ("confined", "--- (minimum embargo)"))

    w = World()
    art, b = w.seal()
    t_stamp = w.clock()                                      # timestamped now, filed in six months
    w.tick(180 * DAY)
    w.send(art)
    f = J.filing(J.Evidence(art.digest(), w.record.view(), w.inf.vk, w.pub.fingerprint(), w.pub, w.ctx))
    p = J.priority(t_stamp, f.time, W_FILE)
    add("Stockpile a timestamped report", "confined" if p == f.time > t_stamp else "PRIORITY GAINED",
        "--- (filing window)", ("confined", "--- (filing window)"))

    w = World()
    before = w.state
    w.submit()
    w.state = before
    w.submit([(b"report", b"the other branch")])
    add("Submitter forks its chain", *_detected(w.monitor.check_forks(w.plat, w.ctx)), ("detected", "submitter"))
    return rows


def table(rows: list[Row], fmt: str = "text") -> str:
    if fmt == "latex":
        lines = [f"{r.attack} & {r.outcome} & {r.attributed.replace('---', '---')}\\\\" for r in rows]
        return "\n".join(lines)
    w1 = max(len(r.attack) for r in rows)
    out = [f"{'Attack':<{w1}}  {'Outcome':<9} Attributed to", "-" * (w1 + 40)]
    for r in rows:
        mark = "" if r.ok else "   <-- UNEXPECTED"
        out.append(f"{r.attack:<{w1}}  {r.outcome:<9} {r.attributed}{mark}")
    return "\n".join(out)


def main(fmt: str = "text") -> int:
    rows = run_all()
    print(table(rows, fmt))
    bad = [r for r in rows if not r.ok]
    if bad:
        print(f"\n{len(bad)} attack(s) not caught as claimed")
        return 1
    print(f"\nall {len(rows)} rows as claimed")
    return 0
