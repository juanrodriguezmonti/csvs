"""Exhaustive check of Theorem 3 over a matrix of behaviours: every combination of one submitter,
one platform and one authority behaviour, honest or deviating. For each run it checks fairness (a
verdict names a party that deviated) and completeness (once the deadline has passed there is a
verdict, and it is empty only if the report was opened correctly). It is a test of the judge's code
against the theorem, not a proof: the behaviours are the ones listed here."""
from __future__ import annotations

import itertools
import os
from collections import Counter

from . import roles, statements as st
from .artifact import Artifact, reveal
from .attacks import DAY, REPORT, W_SRV, EvilPlatform, World, forge_seal
from .keys import SigningKey
from .record import Entry

SUBMITTER = ("honest", "honest-fips", "honest-soon", "bad-commit", "bad-kc-refutes", "bad-kc-silent", "signs-wrong-coins")
PLATFORM = ("honest", "refuses", "withholds", "withholds-from-authority", "corrupts", "corrupts-later",
            "cures-last-minute", "cures-late")
AUTHORITY = ("honest", "silent", "false-kc", "false-aead-no-release", "false-aead", "wrong-secret", "opens-late",
             "wrong-opening", "equivocates", "false-missing", "late-missing", "extends-alone", "releases-late")
W_MIN = 3 * W_SRV            # the tightest valid policy
HOUR = 3600


def honest(b: str) -> bool:
    return b.startswith("honest")


def run(sb: str, pb: str, ab: str):
    w = World(EvilPlatform, w_min=W_MIN)
    m, tau = None, w.clock() + 60 if sb == "honest-soon" else w.tau
    if sb == "bad-commit":
        art, m = forge_seal(w, h_commit=os.urandom(32))
    elif sb.startswith("bad-kc"):
        art, m = forge_seal(w, kc=os.urandom(32))
    else:
        art, b = w.seal(retain_coins=sb != "honest-fips", tau=tau)
        m = b.m
    h, due = art.digest(), max(art.T.tau_pub, w.clock() + w.auth.policy.min_embargo)
    # intake and filing
    if pb == "refuses":
        roles.file_directly(w.record, art.encode(), w.sub.vk)
    else:
        w.send(art)
    good = w.plat.artifacts.get(h)
    if pb in ("withholds", "withholds-from-authority", "cures-last-minute", "cures-late"):
        del w.plat.artifacts[h]
    if pb == "corrupts":
        w.plat.corrupt(h, "C")
    # a stranger files junk under this digest: it must not pass for the artifact
    w.record.post(Entry("ARTIFACT", h, b"junk"))
    # service window: an honest authority may take all of it before it complains
    w.tick(W_SRV - HOUR)
    if ab == "honest":
        have = w.watch()
    else:
        have = {h: (art.encode(), w.sub.vk)}                 # a deviating authority may collude
        if ab == "false-missing":
            w.post(st.stmt_missing(w.auth, h))
    if pb in ("honest", "corrupts-later"):
        for e in roles.platform_watch(w.record.view(), w.plat):
            w.record.post(e)
    w.tick(W_SRV - HOUR)
    if pb == "cures-last-minute":
        w.plat.artifacts[h] = good
        for e in roles.platform_watch(w.record.view(), w.plat):
            w.record.post(e)
    w.tick(2 * HOUR)
    if pb in ("withholds-from-authority", "cures-late"):
        w.plat.artifacts[h] = good
    if pb == "cures-late":
        for e in roles.platform_watch(w.record.view(), w.plat):
            w.record.post(e)
    if ab == "late-missing":
        w.post(st.stmt_missing(w.auth, h))
    if pb in ("honest", "corrupts-later"):
        for e in roles.platform_watch(w.record.view(), w.plat):
            w.record.post(e)
    # the stranger adds more noise
    w.record.post(Entry("REFUTATION", h, st.make_refutation(SigningKey.generate("submitter"), h, os.urandom(32))))
    w.record.post(Entry("STATEMENT", h, b"junk"))
    # answers: a day before the deadline, and at least a day after the last delivery
    w.tick(max(DAY, due - DAY - w.clock()))
    if ab == "honest":                                      # look again: a complaint may be cured
        have |= roles.authority_watch(w.record.view(), w.auth, w.inf.vk, w.ctx,
                                      w.plat.get_artifact)[0]
    truth = reveal(art, w.auth)
    ss = w.auth.kem.decapsulate(art.ct)
    kc_rejected = False
    if ab == "honest":
        if h in have:
            res = reveal(Artifact.decode(have[h][0]), w.auth)
            if res.error is None:
                w.post(st.stmt_open(w.auth, h, res.fields, res.r))
            else:
                w.post(st.stmt_reject(w.auth, h, res.error))
                kc_rejected = res.error == "KEY_CONFIRM"
                if res.shared_secret is not None:
                    w.post(st.stmt_release(w.auth, h, res.shared_secret))
    elif ab == "false-kc":
        w.post(st.stmt_reject(w.auth, h, "KEY_CONFIRM"))
        kc_rejected = True
    elif ab == "false-aead-no-release":
        w.post(st.stmt_reject(w.auth, h, "AEAD"))
    elif ab == "releases-late":
        w.post(st.stmt_reject(w.auth, h, "AEAD"))
    elif ab == "false-aead":
        w.post(st.stmt_reject(w.auth, h, "AEAD"), st.stmt_release(w.auth, h, ss))
    elif ab == "wrong-secret":
        w.post(st.stmt_reject(w.auth, h, "PAD"), st.stmt_release(w.auth, h, os.urandom(32)))
    elif ab == "wrong-opening":
        w.post(st.stmt_open(w.auth, h, [(b"title", b"nothing to see")], os.urandom(32)))
    elif ab == "equivocates":
        w.post(st.stmt_open(w.auth, h, REPORT, os.urandom(32)), st.stmt_reject(w.auth, h, "KEY_CONFIRM"))
        kc_rejected = True
    elif ab == "extends-alone":
        s = st.sign_extension(w.auth, h, due + 999 * DAY)
        w.record.post(Entry("EXTENSION", h, st.make_extension(h, due + 999 * DAY, s, s)))
    if pb == "corrupts-later":
        w.plat.corrupt(h, "ct")
    if kc_rejected and m is not None and sb != "bad-kc-silent":
        coins = os.urandom(32) if sb == "signs-wrong-coins" else m
        w.record.post(Entry("REFUTATION", h, st.make_refutation(w.sub, h, coins)))
    w.tick(2 * DAY)
    if ab == "opens-late" and truth.error is None:
        w.post(st.stmt_open(w.auth, h, truth.fields, truth.r))
    if ab == "releases-late":
        w.post(st.stmt_release(w.auth, h, ss))
    v = w.judge(h)

    # "signs-wrong-coins" deviates only if it is ever asked for coins
    deviated = set()
    if not honest(sb) and (sb != "signs-wrong-coins" or kc_rejected):
        deviated.add("sub")
    if pb not in ("honest", "refuses", "cures-last-minute"):
        deviated.add("inf")
    if ab != "honest":
        deviated.add("auth")
    fair = not v.verdict or bool(v.verdict & deviated)
    opened = v.step == "opening" and v.verdict == frozenset()
    complete = v.verdict is not None and (bool(v.verdict) or opened)
    return v, fair, complete, deviated


def main() -> int:
    bad, tally, joint = [], Counter(), Counter()
    for c in itertools.product(SUBMITTER, PLATFORM, AUTHORITY):
        v, fair, complete, dev = run(*c)
        tally[len(v.verdict) if v.verdict is not None else -1] += 1
        if v.verdict and len(v.verdict) == 2:
            joint[(v.step, tuple(sorted(v.verdict)))] += 1
        if not (fair and complete) or (not dev and v.verdict):
            bad.append((c, str(v), sorted(dev)))
    n = len(SUBMITTER) * len(PLATFORM) * len(AUTHORITY)
    print(f"{n} runs: {tally[1]} individual verdicts, {tally[2]} joint, {tally[0]} opened, {tally[-1]} pending")
    for k, c in joint.items():
        print("joint:", k, c)
    for b in bad:
        print("VIOLATION", b)
    print("fairness and completeness hold in every run" if not bad else f"{len(bad)} violations")
    return 1 if bad else 0
