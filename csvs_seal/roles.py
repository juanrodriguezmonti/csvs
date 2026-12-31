"""What an honest authority and an honest platform owe the public record (paper Section 5.7)."""
from __future__ import annotations

from .artifact import Artifact, ingest
from .encoding import dec, enc
from .keys import AuthorityKey
from .record import Entry, RecordView
from .statements import Receipt, Statement, stmt_missing


def post(record, kind: str, h_art: bytes, body: bytes):
    return record.post(Entry(kind, h_art, body))


def file_receipt(record, receipt: bytes):
    """The submitter files its artifact by publishing the platform's receipt."""
    return post(record, "RECEIPT", Receipt.decode(receipt).h_art, receipt)


def usable_receipt(receipt: bytes, artifact: bytes, vk_inf: bytes) -> bool:
    """The submitter's check before it relies on a receipt. One that fails files nothing, so the
    submitter then files the artifact itself."""
    try:
        art = Artifact.decode(artifact)
        return Receipt.decode(receipt).files(art.digest(), art.T.fp_auth, art.T.ctx, vk_inf)
    except Exception:                                       # noqa: BLE001
        return False


def file_directly(record, artifact: bytes, vk_sub: bytes):
    """If the platform refuses or stalls, publish the artifact itself. It is opaque: Backend
    Blindness already assumes the platform sees every byte of it."""
    return post(record, "ARTIFACT", Artifact.decode(artifact).digest(), enc(artifact, vk_sub))


def in_record(view: RecordView, h: bytes, fp_auth: bytes, ctx: bytes) -> tuple | None:
    for _, body in view.find("ARTIFACT", h):
        try:
            a, vk = dec(body, 2)
            art, err = ingest(a, vk, fp_auth, ctx)
        except Exception:                                   # noqa: BLE001
            continue
        if err is None and art.digest() == h:
            return a, vk
    return None


def authority_watch(view: RecordView, auth: AuthorityKey, vk_inf: bytes, ctx: bytes,
                    fetch) -> tuple[dict, list[Entry]]:
    """Scan the record for filings addressed to this authority. `fetch(h)` asks the platform for
    (artifact, vk_sub) or raises. Returns the artifacts in hand and the MISSING complaints to post."""
    fp = auth.public().fingerprint()
    have, complain = {}, []
    for e in view.items:
        if e is None or e.h_art in have or any(c.h_art == e.h_art for c in complain):
            continue
        if e.kind == "RECEIPT":
            try:
                rc = Receipt.decode(e.body)
            except Exception:                               # noqa: BLE001
                continue
            if not rc.files(e.h_art, fp, ctx, vk_inf):
                continue
        elif e.kind != "ARTIFACT":
            continue
        got = in_record(view, e.h_art, fp, ctx)
        if got is None and e.kind == "RECEIPT":
            try:
                a, vk = fetch(e.h_art)[:2]
                art, err = ingest(a, vk, fp, ctx)
                got = (a, vk) if err is None and art.digest() == e.h_art else None
            except Exception:                               # noqa: BLE001
                got = None
            if got is None:
                complain.append(Entry("STATEMENT", e.h_art, stmt_missing(auth, e.h_art).encode()))
        if got is not None:
            have[e.h_art] = got
    return have, complain


def platform_watch(view: RecordView, platform) -> list[Entry]:
    """Answer every MISSING complaint by publishing the artifact in the record. An entry filed under
    the same digest answers it only if it passes Ingest: anyone can post junk there."""
    out = []
    for e in view.items:
        if e is None or e.kind != "STATEMENT" or e.h_art not in platform.artifacts:
            continue
        try:
            s = Statement.decode(e.body)
        except Exception:                                   # noqa: BLE001
            continue
        if s.kind != "MISSING" or any(o.h_art == e.h_art for o in out):
            continue
        a, vk, _ = platform.artifacts[e.h_art]
        T = Artifact.decode(a).T
        if in_record(view, e.h_art, T.fp_auth, T.ctx) is None:
            out.append(Entry("ARTIFACT", e.h_art, enc(a, vk)))
    return out


def is_open(view: RecordView, vk_auth: bytes, h: bytes) -> bool:
    """Has this authority published a full OPEN for h? DUPLICATE waits for both of its artifacts."""
    for _, body in view.find("STATEMENT", h):
        try:
            s = Statement.decode(body)
        except Exception:                                   # noqa: BLE001
            continue
        if s.kind == "OPEN" and s.h_art == h and s.verify(vk_auth):
            return True
    return False
