"""The public judge J of paper Section 6.4.

A verdict is a frozenset of parties read as a disjunction: {"auth"} blames the authority,
{"sub", "auth"} means "submitter or authority". The empty set means no deviation was
established. None means the verdict is pending: a deadline has not passed yet.

The judge has no clock and takes no "is it time yet?" flag. Every date comes from the public
record, and every deadline from the artifact and the pinned policy.
"""
from __future__ import annotations

from dataclasses import dataclass

from .artifact import (Artifact, NEVER, coins_matching, ingest, open_with_secret, verify_opening)
from .encoding import dec
from .keys import AuthorityPublic
from .record import RecordView
from .statements import Receipt, Statement, read_extension, read_refutation

SUB, INF, AUTH = "sub", "inf", "auth"


def show(verdict: frozenset | None) -> str:
    if verdict is None:
        return "pending"
    if not verdict:
        return "none"
    return " \u2228 ".join(p for p in (SUB, INF, AUTH) if p in verdict)


@dataclass
class Evidence:
    h_art: bytes
    view: RecordView                    # the public record, under the pinned config
    vk_inf: bytes                       # pinned infrastructure key
    fp_auth_pinned: bytes               # pinned fp*
    auth_pub: AuthorityPublic           # must match the pin
    ctx: bytes                          # the program context, pinned with fp*
    presented: tuple | None = None      # (artifact, vk_sub): the infrastructure's answer to J's own request
    private: tuple = ()                 # RELEASE or REFUTATION entries handed to an arbiter only


@dataclass
class Judgment:
    verdict: frozenset | None
    reason: str
    step: str
    deadline: int | None = None         # tau*, once known

    def __str__(self) -> str:
        return f"{show(self.verdict)}  [{self.step}] {self.reason}"


def _v(*parties: str) -> frozenset:
    return frozenset(parties)


def _safe(fn, *a):
    try:
        return fn(*a)
    except Exception:                    # noqa: BLE001  malformed entries are not evidence
        return None


@dataclass
class Filing:
    time: int                           # t_file
    receipted: bool
    direct: Artifact | None             # the artifact, if it is in the record itself
    direct_index: int | None
    vk_sub: bytes | None                # the key it was filed with; Ingest ties it to the transcript


def filing(ev: Evidence) -> Filing | None:
    """The earliest valid filing of H_art: a receipt under pk_inf that names this authority and
    context, or the artifact itself."""
    times, receipted, direct, at, vk = [], False, None, None, None
    for i, body in ev.view.find("RECEIPT", ev.h_art):
        rc = _safe(Receipt.decode, body)
        if rc and rc.files(ev.h_art, ev.fp_auth_pinned, ev.ctx, ev.vk_inf):
            receipted = True
            times.append(ev.view.time(i))
    for i, body in ev.view.find("ARTIFACT", ev.h_art):
        parts = _safe(dec, body, 2)
        if not parts:
            continue
        art, err = ingest(parts[0], parts[1], ev.fp_auth_pinned, ev.ctx)
        if err is None and art.digest() == ev.h_art:
            times.append(ev.view.time(i))
            if direct is None:
                direct, at, vk = art, i, parts[1]
    return Filing(min(times), receipted, direct, at, vk) if times else None


def deadline(ev: Evidence, art: Artifact, vk_sub: bytes, t_file: int) -> int:
    """tau* = max(tau_pub, t_file + W_min, every extension both parties signed)."""
    tau = max(art.T.tau_pub, t_file + ev.auth_pub.policy.min_embargo)
    for _, body in ev.view.find("EXTENSION", ev.h_art):
        x = _safe(read_extension, body, vk_sub, ev.auth_pub.vk)
        if x and x[0] == ev.h_art:
            tau = max(tau, x[1])
    return tau


def priority(t_stamp: int | None, t_file: int, window: int) -> int:
    """The date an artifact's priority counts from. A timestamp counts only if the artifact was
    filed within W_file of it; otherwise the filing does. Stockpiling a report gains nothing."""
    if t_stamp is None or t_file > t_stamp + window:
        return t_file
    return min(t_stamp, t_file)


def judge(ev: Evidence) -> Judgment:
    # 0. pins: the authority key, and through its policy the public record
    pol = ev.auth_pub.policy
    if ev.auth_pub.fingerprint() != ev.fp_auth_pinned:
        raise ValueError("the authority key given to the judge does not match the pin")
    if ev.view.cfg.digest() != pol.record:
        raise ValueError("this is not the public record the pinned policy names")
    h, view = ev.h_art, ev.view

    # 1. filing
    f = filing(ev)
    if f is None:
        return Judgment(_v(), "nothing valid is filed under this digest", "filing")

    # 2. custody: a receipt obliges the infrastructure to present the artifact on request
    art, vk_sub = f.direct, f.vk_sub
    if f.receipted:
        a, err = (None, "absent") if ev.presented is None else ingest(
            *ev.presented, ev.fp_auth_pinned, ev.ctx)
        if err or a.digest() != h:
            return Judgment(_v(INF), "the infrastructure receipted this digest but cannot present "
                            "an artifact with it that passes Ingest", "custody")
        art, vk_sub = a, ev.presented[1]

    # statements for this artifact, under the pinned authority key
    stmts: list[tuple[int, Statement]] = []
    handed = [(-1, e.body) for e in ev.private if e.kind == "STATEMENT" and e.h_art == h]
    for i, body in view.find("STATEMENT", h) + handed:
        s = _safe(Statement.decode, body)
        if i < 0 and (s is None or s.kind != "RELEASE"):
            continue
        if s and s.h_art == h and s.verify(ev.auth_pub.vk):
            stmts.append((i, s))
    by = {k: [(i, s) for i, s in stmts if s.kind == k] for k in ("OPEN", "REJECT", "RELEASE", "MISSING")}
    opens, rejects = by["OPEN"], by["REJECT"]

    # 3. service: a timely MISSING must be cured by publishing the artifact in the record
    #    (Without a receipt there is nothing to serve: the artifact is in the record already.)
    missing = [i for i, _ in by["MISSING"] if not view.late(i, f.time + pol.service)]
    if missing and f.receipted:
        due = max(f.time, view.time(missing[0])) + pol.service
        if f.direct_index is None:
            if view.now >= due:
                return Judgment(_v(INF), "the authority reported the artifact missing and nobody "
                                "published it in time", "service")
            if not opens and not rejects:
                return Judgment(None, "reported missing; the infrastructure can still publish it", "service")
        elif view.late(f.direct_index, due):
            return Judgment(_v(INF), "the missing artifact was published too late", "service")

    # 4. equivocation
    if (opens and rejects) or len({s.error for _, s in rejects}) > 1:
        return Judgment(_v(AUTH), "the authority signed contradictory statements", "equivocation")

    # 5. availability
    tau = deadline(ev, art, vk_sub, f.time)
    answers = opens or rejects
    if not answers:
        if tau < NEVER and view.now >= tau:
            return Judgment(_v(AUTH), "no OPEN or REJECT by the publication deadline", "availability", tau)
        return Judgment(None, "no statement yet; the publication deadline has not passed", "availability", tau)
    if tau < NEVER and all(view.late(i, tau) for i, _ in answers):
        return Judgment(_v(AUTH), "the statement came after the publication deadline", "availability", tau)

    # 6. opening
    if opens:
        op = _safe(opens[0][1].opening)
        if op and verify_opening(art, *op):
            return Judgment(_v(), "the opening reproduces the commitment", "opening", tau)
        return Judgment(_v(AUTH), "the published opening does not reproduce the commitment", "opening", tau)

    err = rejects[0][1].error
    # 7. rejection with release material
    if err in ("AEAD", "PAD", "COMMIT"):
        rel = [(i, s) for i, s in by["RELEASE"] if len(s.body) == 1 and len(s.body[0]) == 32
               and not (i >= 0 and tau < NEVER and view.late(i, tau))]
        if not rel:
            if tau < NEVER and view.now >= tau:
                return Judgment(_v(AUTH), f"REJECT({err}) without release material by the "
                                "publication deadline", "release", tau)
            return Judgment(None, "release material is due at the publication deadline", "release", tau)
        res = open_with_secret(art, rel[0][1].body[0])
        if res.error == "KEY_CONFIRM":
            return Judgment(_v(AUTH), "the released secret does not confirm kc", "release", tau)
        if res.error is not None:
            return Judgment(_v(SUB), f"replay under the confirmed secret fails ({res.error}); "
                            "the submitter signed a malformed artifact", "release", tau)
        return Judgment(_v(AUTH), "replay under the confirmed secret opens the artifact; "
                        "the rejection was false", "release", tau)

    # 8. key-confirmation rejection: only coins the submitter signed are evidence
    if err == "KEY_CONFIRM":
        handed = [(-1, e.body) for e in ev.private if e.kind == "REFUTATION" and e.h_art == h]
        for _, body in view.find("REFUTATION", h) + handed:
            x = _safe(read_refutation, body, vk_sub)
            if not x or x[0] != h:
                continue
            same_ct, ss = coins_matching(art, ev.auth_pub.ek, x[1])
            if not same_ct:
                return Judgment(_v(SUB), "the submitter signed coins that do not reproduce the KEM "
                                "ciphertext", "key-confirm", tau)
            if open_with_secret(art, ss).error != "KEY_CONFIRM":
                return Judgment(_v(AUTH), "the coins reproduce ct and kc confirms: the rejection was "
                                "false (or a decapsulation failure, p <= delta)", "key-confirm", tau)
            return Judgment(_v(SUB), "the coins reproduce ct but kc does not confirm", "key-confirm", tau)
        if tau < NEVER and view.now >= tau:
            return Judgment(_v(SUB, AUTH), "no signed coins by the publication deadline; public "
                            "evidence cannot separate the two", "key-confirm", tau)
        return Judgment(None, "coins, if any, are due at the publication deadline", "key-confirm", tau)

    return Judgment(_v(AUTH), f"unknown rejection type {err!r}", "rejection", tau)
