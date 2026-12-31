"""What an honest authority and an honest platform owe the public record (paper Section 7.2)."""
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


def authority_watch(view: RecordView, auth: AuthorityKey, vk_inf: bytes, ctx: bytes, program: str,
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
            if rc.h_art != e.h_art or rc.program != program or not rc.verify(vk_inf):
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
    """Answer every MISSING complaint by publishing the artifact in the record."""
    out = []
    for e in view.items:
        if e is None or e.kind != "STATEMENT" or e.h_art not in platform.artifacts:
            continue
        try:
            s = Statement.decode(e.body)
        except Exception:                                   # noqa: BLE001
            continue
        if s.kind == "MISSING" and not view.find("ARTIFACT", e.h_art) \
                and not any(o.h_art == e.h_art for o in out):
            a, vk, _ = platform.artifacts[e.h_art]
            out.append(Entry("ARTIFACT", e.h_art, enc(a, vk)))
    return out
