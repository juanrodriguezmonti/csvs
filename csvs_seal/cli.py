"""csvs-seal command line."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import artifact as A
from . import commit as cm
from . import judge as J
from . import rfc3161, statements as st
from .encoding import dec, enc, sha3, unpack_file, pack_file, DecodeError
from .keys import (DAY, AuthorityKey, Policy, SigningKey, make_manifest, pin_file, read_manifest, read_pin)
from .record import Entry, RecordClient, RecordConfig


def _date(s: str) -> int:
    """'never', a number of days from now, or an ISO date (UTC midnight)."""
    import datetime as dt
    import time
    if s == "never":
        return A.NEVER
    if s.isdigit():
        return int(time.time()) + int(s) * DAY
    return int(dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc).timestamp())


def _show_date(t: int) -> str:
    import datetime as dt
    return "never" if t == A.NEVER else dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _record(a) -> RecordClient:
    return RecordClient(a.record, RecordConfig.decode(_rd(a.record_config)))


def _post(a, kind: str, h: bytes, body: bytes) -> None:
    i, head = _record(a).post(Entry(kind, h, body))
    print(f"published in the record: {kind} at index {i}, head of size {head.size} "
          f"cosigned by {len(head.cosigs)} witnesses")


def _rd(p) -> bytes:
    return Path(p).read_bytes()


def _wr(p, data: bytes) -> None:
    Path(p).write_bytes(data)
    print(f"wrote {p} ({len(data)} bytes)")


def _pub_file(role: str, vk: bytes) -> bytes:
    return pack_file("public-key", role.encode(), vk)


def _read_pub(p) -> bytes:
    _, (role, vk) = unpack_file(_rd(p), "public-key")
    return vk


def _auth_from(manifest_path, pin_path):
    program, pub = read_manifest(_rd(manifest_path))
    if pub.fingerprint() != read_pin(_rd(pin_path)):
        sys.exit("refusing: the manifest's key does not match the pinned fingerprint")
    return program, pub


def _platform(url: str):
    from .platform import PlatformClient
    return PlatformClient(url)


def _get_token(args, data: bytes) -> bytes:
    if getattr(args, "tsa", None):
        return rfc3161.request(args.tsa, data)
    if getattr(args, "local_tsa", None):
        return rfc3161.LocalTSA(args.local_tsa).timestamp(data)
    sys.exit("a time-stamp authority is required: --tsa URL or --local-tsa DIR")


# --- commands -----------------------------------------------------------------------------
def cmd_authority_keygen(a):
    cfg = RecordConfig.decode(_rd(a.record_config))
    pol = Policy(a.min_embargo * DAY, a.service * DAY, a.filing * DAY, cfg.digest())
    _wr(a.o, AuthorityKey.generate(pol).to_file())


def cmd_keygen(a):
    k = SigningKey.generate(a.role)
    _wr(a.o, k.to_file())
    _wr(a.pub or (a.o + ".pub"), _pub_file(a.role, k.vk))


def cmd_record_config(a):
    cfg = RecordConfig(a.origin, a.quorum, tuple(_read_pub(w) for w in a.witness))
    _wr(a.o, cfg.encode())
    print("digest", cfg.digest().hex(), "(goes into the authority's policy, hence under the pin)")


def cmd_manifest(a):
    auth = AuthorityKey.from_file(_rd(a.key))
    _wr(a.o, make_manifest(auth, a.program))
    _wr(a.pin, pin_file(auth.public().fingerprint()))
    print("fingerprint", auth.public().fingerprint().hex(), "(distribute the pin out of band)")


def _state_path(a, ctx: bytes) -> Path:
    return Path(a.state) if a.state else Path(f"{a.key}.{sha3(ctx).hex()[:12]}.chain")


def cmd_seal(a):
    sub = SigningKey.from_file(_rd(a.key))
    _, pub = _auth_from(a.manifest, a.pin)
    ctx = a.context.encode()
    fields = []
    for f in a.field or []:
        n, _, v = f.partition("=")
        fields.append((n.encode(), v.encode()))
    for f in a.field_file or []:
        n, _, p = f.partition("=")
        fields.append((n.encode(), _rd(p)))
    sp = _state_path(a, ctx)
    state = A.ChainState.decode(_rd(sp)) if sp.exists() else A.ChainState.start(ctx, sub.vk)
    if state.ctx != ctx:
        sys.exit("chain state belongs to another context")
    tau = _date(a.publish_on)
    art, bundle, new = A.seal(fields, sub, pub, state, tau_pub=tau, retain_coins=not a.fips)
    _wr(a.o, art.encode())
    _wr(a.bundle, bundle.encode())
    _wr(sp, new.encode())
    print("H_art", art.digest().hex(), "index", art.T.index, " publish on", _show_date(tau))


def cmd_timestamp(a):
    art = A.Artifact.decode(_rd(a.artifact))
    _wr(a.o or (a.artifact + ".tsr"), _get_token(a, art.digest()))


def cmd_submit(a):
    sub = SigningKey.from_file(_rd(a.key))
    data = _rd(a.artifact)
    art = A.Artifact.decode(data)
    if a.timestamp:
        # the token on H_art is obtained before the platform sees the artifact (Section 7)
        _wr(a.artifact + ".tsr", _get_token(a, art.digest()))
    try:
        out = _platform(a.url).submit(a.program, data, sub.vk)
    except Exception as e:                                  # noqa: BLE001
        print(f"the platform did not accept the artifact ({e}); filing it directly in the record")
        _post(a, "ARTIFACT", art.digest(), enc(data, sub.vk))
        return
    from .roles import usable_receipt
    if not usable_receipt(out["receipt"], data, _read_pub(a.platform_pub)):
        print("the receipt is not signed by the pinned platform key, or names another artifact, "
              "authority or context; filing the artifact directly in the record")
        _post(a, "ARTIFACT", art.digest(), enc(data, sub.vk))
        return
    _post(a, "RECEIPT", art.digest(), out["receipt"])
    rc = st.Receipt.decode(out["receipt"])
    _wr(a.o or a.artifact.rsplit(".", 1)[0] + ".receipt", enc(out["receipt"], out["checkpoint"], enc(*out["proof"])))
    print(f"log index {rc.index}, tree size {rc.size}")


def cmd_verify(a):
    vk_sub = _read_pub(a.sub_pub)
    fp = read_pin(_rd(a.pin))
    if a.manifest:
        _, pub = read_manifest(_rd(a.manifest))
        if pub.fingerprint() != fp:
            print("FAIL: manifest key does not match the pin (key substitution)")
            return 1
    data = _rd(a.artifact)
    opening = partial = None
    if a.opening:
        s = st.Statement.decode(_rd(a.opening))
        if a.manifest and not s.verify(pub.vk):
            print("FAIL: opening statement not signed by the authority")
            return 1
        if s.kind == "OPEN":
            opening = s.opening()
        elif s.kind == "OPEN-PARTIAL":
            partial = s.partial()
    ok, why = A.verify_full(data, vk_sub, fp, expected_ctx=a.context.encode() if a.context else None,
                            opening=opening, partial=partial)
    if not ok:
        print("FAIL:", why)
        return 1
    art = A.Artifact.decode(data)
    print("OK artifact: signature, fingerprints, size class, KEM binding")
    print("   H_art", art.digest().hex(), " context", art.T.ctx.decode(), " index", art.T.index,
          " publish on", _show_date(art.T.tau_pub))
    if a.receipt:
        from . import merkle
        from .platform import log_leaf
        rc_b, cp_b, proof = dec(_rd(a.receipt), 3)
        rc = st.Receipt.decode(rc_b)
        vk_inf = _read_pub(a.platform_pub)
        if not rc.files(art.digest(), art.T.fp_auth, art.T.ctx, vk_inf):
            print("FAIL: receipt does not verify or names another artifact, authority or context")
            return 1
        if not merkle.verify_inclusion(rc.index, rc.size, log_leaf(rc.program, rc.h_art), dec(proof), rc.root):
            print("FAIL: inclusion proof")
            return 1
        print(f"OK receipt: log index {rc.index} in a signed head of size {rc.size}")
    if a.timestamp:
        from cryptography import x509
        root = x509.load_pem_x509_certificate(_rd(a.tsa_root))
        t = rfc3161.verify(_rd(a.timestamp), art.digest(), root)
        print("OK time: H_art existed at", t.isoformat())
    if opening:
        print("OK opening reproduces the commitment:")
        for n, v in opening[0]:
            print(f"   {n.decode()}: {v.decode(errors='replace')[:100]}")
    if partial:
        print("OK partial opening:")
        for n, v in partial.fields():
            print(f"   {n.decode()}: {v.decode(errors='replace')[:100]}")
    return 0


def cmd_open(a):
    auth = AuthorityKey.from_file(_rd(a.key))
    vk_sub = _read_pub(a.sub_pub)
    art, err = A.ingest(_rd(a.artifact), vk_sub, auth.public().fingerprint())
    if err:
        sys.exit(f"Ingest fails: {err}")
    res = A.reveal(art, auth)
    h = art.digest()
    if res.error:
        _wr(a.o, st.stmt_reject(auth, h, res.error).encode())
        if res.shared_secret is not None:
            _wr(a.o + ".release", st.stmt_release(auth, h, res.shared_secret).encode())
            print("publish the .release file only at the publication event or to an arbiter")
        print("REJECT", res.error)
        return 2
    if a.partial:
        names = [n.encode() for n in a.partial.split(",")]
        _wr(a.o, st.stmt_open_partial(auth, h, cm.partial_open(res.r, res.fields, names)).encode())
    else:
        _wr(a.o, st.stmt_open(auth, h, res.fields, res.r).encode())
    for n, v in res.fields:
        print(f"{n.decode()}: {v.decode(errors='replace')[:100]}")
    return 0


def cmd_duplicate(a):
    auth = AuthorityKey.from_file(_rd(a.key))
    h = A.Artifact.decode(_rd(a.artifact)).digest()
    prior = A.Artifact.decode(_rd(a.prior)).digest()
    from .roles import is_open
    view = _record(a).view()
    if not (is_open(view, auth.public().vk, h) and is_open(view, auth.public().vk, prior)):
        sys.exit("both artifacts must be open in the record first: an earlier DUPLICATE would tell "
                 "the platform what a sealed report is about")
    _wr(a.o, st.stmt_duplicate(auth, h, prior).encode())


def cmd_publish(a):
    data = _rd(a.statement)
    _post(a, "STATEMENT", st.Statement.decode(data).h_art, data)
    if a.url:
        _platform(a.url).post_statement(a.program, data)    # a convenience copy



def cmd_watch(a):
    """One pass over the record as the authority: collect filed artifacts, complain about missing ones."""
    from .roles import authority_watch
    auth = AuthorityKey.from_file(_rd(a.key))
    plat, rec = _platform(a.url), _record(a)
    have, complaints = authority_watch(rec.view(), auth, _read_pub(a.platform_pub), a.context.encode(),
                                       plat.get_artifact)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for h, (art, vk) in have.items():
        (out / f"{h.hex()}.csvs").write_bytes(art)
        (out / f"{h.hex()}.pub").write_bytes(_pub_file("submitter", vk))
    for e in complaints:
        rec.post(e)
    print(f"{len(have)} artifact(s) in {out}, {len(complaints)} reported MISSING")


def cmd_extend_sign(a):
    data = _rd(a.key)
    kind, _ = unpack_file(data)
    key = AuthorityKey.from_file(data) if kind == "authority-key" else SigningKey.from_file(data)
    _wr(a.o, st.sign_extension(key, A.Artifact.decode(_rd(a.artifact)).digest(), _date(a.until)))


def cmd_extend(a):
    h = A.Artifact.decode(_rd(a.artifact)).digest()
    _post(a, "EXTENSION", h, st.make_extension(h, _date(a.until), _rd(a.sub_sig), _rd(a.auth_sig)))


def cmd_dispute(a):
    sub = SigningKey.from_file(_rd(a.key))
    h = A.Artifact.decode(_rd(a.artifact)).digest()
    _post(a, "DISPUTE", h, st.make_dispute(sub, h))


def cmd_refute(a):
    b = A.Bundle.decode(_rd(a.bundle))
    if b.m is None:
        sys.exit("this artifact was sealed with randomized encapsulation; there are no coins")
    body = st.make_refutation(SigningKey.from_file(_rd(a.key)), b.h_art, b.m)
    if a.o:
        _wr(a.o, Entry("REFUTATION", b.h_art, body).encode())
        print("give this file to the arbiter only: the coins disclose the report")
    else:
        if not a.disclose:
            sys.exit("publishing the coins discloses the report; pass --disclose at the publication date")
        _post(a, "REFUTATION", b.h_art, body)


def cmd_judge(a):
    _, pub = read_manifest(_rd(a.manifest))
    h = bytes.fromhex(a.digest) if a.digest else A.Artifact.decode(_rd(a.artifact)).digest()
    try:
        presented = _platform(a.url).get_artifact(h)[:2] if a.url else None
    except Exception:                                       # noqa: BLE001
        presented = None
    j = J.judge(J.Evidence(h, _record(a).view(), _read_pub(a.platform_pub), read_pin(_rd(a.pin)), pub,
                           a.context.encode(), presented,
                           tuple(Entry.decode(_rd(p)) for p in a.private or [])))
    print("verdict:", j)
    if j.deadline is not None:
        print("publication deadline:", _show_date(j.deadline))


def cmd_serve(a):
    import time
    from .platform import BlindPlatform, serve
    p = BlindPlatform(SigningKey.from_file(_rd(a.key)), a.state)
    p.register_program(a.program, _rd(a.manifest), a.context.encode())
    srv = serve(p, a.host, a.port)
    print(f"blind platform on http://{a.host}:{srv.server_address[1]} (Ctrl-C to stop)")
    from .roles import platform_watch
    rec = _record(a) if a.record else None
    try:
        while True:
            if rec:                                         # answer MISSING complaints
                try:
                    for e in platform_watch(rec.view(), p):
                        rec.post(e)
                except Exception as e:                      # noqa: BLE001
                    print("record unavailable:", e)
            time.sleep(a.poll)
    except KeyboardInterrupt:
        srv.shutdown()


def _forever(srv):
    import time
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        srv.shutdown()


def cmd_witness_serve(a):
    from .record import Witness, serve_witness
    srv = serve_witness(Witness(SigningKey.from_file(_rd(a.key)), a.origin, state=a.state), a.host, a.port)
    print(f"witness for {a.origin} on http://{a.host}:{srv.server_address[1]}")
    _forever(srv)


def cmd_record_serve(a):
    import time
    from .record import PublicRecord, WitnessClient, serve_record
    rec = PublicRecord(RecordConfig.decode(_rd(a.record_config)), [WitnessClient(u) for u in a.witness], a.state)
    srv = serve_record(rec, a.host, a.port)
    print(f"public record {rec.cfg.origin} on http://{a.host}:{srv.server_address[1]}")
    try:
        while True:                                         # a fresh head even when nothing is posted
            try:
                rec.refresh()
            except Exception as e:                          # noqa: BLE001
                print("no fresh head:", e)
            time.sleep(a.interval)
    except KeyboardInterrupt:
        srv.shutdown()


def cmd_tsa_serve(a):
    import time
    tsa = rfc3161.LocalTSA(a.dir)
    srv = rfc3161.serve_tsa(tsa, a.host, a.port)
    print(f"local TSA on http://{a.host}:{srv.server_address[1]}; root: {a.dir}/root.pem")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        srv.shutdown()


def cmd_inspect(a):
    data = _rd(a.file)
    try:
        art = A.Artifact.decode(data)
        T = art.T
        print("artifact", len(data), "bytes;  H_art", art.digest().hex())
        print("  publish  ", _show_date(T.tau_pub))
        for k in ("ctx", "fp_sub", "fp_auth", "h_commit", "h_ct", "prev", "kc"):
            v = getattr(T, k)
            print(f"  {k:9s} {v.decode() if k == 'ctx' else v.hex()}")
        print(f"  index     {T.index}\n  |ct| {len(art.ct)}  |C| {len(art.C)}  |sig| {len(art.sig)}")
        return 0
    except DecodeError:
        pass
    try:
        kind, fields = unpack_file(data)
    except DecodeError:
        if a.file.endswith(".receipt"):
            rc_b, cp_b, proof = dec(data, 3)
            rc = st.Receipt.decode(rc_b)
            print(f"receipt: program {rc.program}, H_art {rc.h_art.hex()}, index {rc.index}, size {rc.size}")
            print(f"  authority {rc.fp_auth.hex()}, context {rc.ctx.decode(errors='replace')}")
            return 0
        print("not a csvs-seal file")
        return 1
    print(kind, len(data), "bytes")
    if kind == "statement":
        s = st.Statement.decode(data)
        print(f"  {s.kind}  H_art {s.h_art.hex()}")
    elif kind in ("manifest",):
        program, pub = read_manifest(data)
        print(f"  program {program}  fingerprint {pub.fingerprint().hex()}")
    elif kind == "pin":
        print("  fingerprint", fields[0].hex())
    else:
        for f in fields:
            print("  ", f[:48].hex() + ("..." if len(f) > 48 else ""), f"({len(f)} bytes)")
    return 0


def cmd_demo(a):
    from .demo import main
    return main()


def cmd_attack_demo(a):
    from .attacks import main
    return main("latex" if a.latex else "text")


def cmd_matrix(a):
    from .matrix import main
    return main()


def cmd_kat(a):
    from .kat import main
    return main()


def cmd_bench(a):
    from .bench import main
    return main(quick=a.quick, out=a.json)


def build() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="csvs-seal", description="Reference implementation of CSVS-v6.")
    s = p.add_subparsers(dest="cmd", required=True)

    def c(name, fn, help_):
        sp = s.add_parser(name, help=help_)
        sp.set_defaults(fn=fn)
        return sp

    def rec(x, required=True):
        x.add_argument("--record", required=required, help="URL of the public record")
        x.add_argument("--record-config", required=required, help="its pinned configuration")

    x = c("record-config", cmd_record_config, "describe a public record: origin, witnesses, quorum")
    x.add_argument("--origin", required=True)
    x.add_argument("--quorum", type=int, required=True)
    x.add_argument("--witness", action="append", required=True, help="a witness public key file")
    x.add_argument("-o", required=True)
    x = c("authority-keygen", cmd_authority_keygen, "generate an authority key with its policy")
    x.add_argument("--record-config", required=True)
    x.add_argument("--min-embargo", type=int, default=30, help="days (W_min)")
    x.add_argument("--service", type=int, default=7, help="days (W_srv)")
    x.add_argument("--filing", type=int, default=1, help="days (W_file)")
    x.add_argument("-o", required=True)
    x = c("keygen", cmd_keygen, "generate a submitter, platform or witness signing key")
    x.add_argument("-o", required=True)
    x.add_argument("--pub")
    x.add_argument("--role", choices=["submitter", "infrastructure", "witness"], default="submitter")
    x = c("manifest", cmd_manifest, "write the authority manifest and the pin")
    x.add_argument("--key", required=True)
    x.add_argument("--program", required=True)
    x.add_argument("-o", required=True)
    x.add_argument("--pin", required=True)
    x = c("seal", cmd_seal, "seal a report to the pinned authority key")
    for f in ("--key", "--manifest", "--pin", "--context", "-o", "--bundle"):
        x.add_argument(f, required=True)
    x.add_argument("--field", action="append", help="name=value")
    x.add_argument("--field-file", action="append", help="name=path")
    x.add_argument("--publish-on", required=True, help="YYYY-MM-DD, days from now, or never (tau_pub)")
    x.add_argument("--state", help="chain state file (default: next to the key)")
    x.add_argument("--fips", action="store_true", help="randomized encapsulation; no refutation")
    for name, fn, h in (("timestamp", cmd_timestamp, "get an RFC 3161 token on H_art"),
                        ("submit", cmd_submit, "submit an artifact to the blind platform")):
        x = c(name, fn, h)
        x.add_argument("--artifact", required=True)
        x.add_argument("--tsa")
        x.add_argument("--local-tsa")
        x.add_argument("-o")
    x.add_argument("--key", required=True)
    x.add_argument("--program", required=True)
    x.add_argument("--url", required=True)
    x.add_argument("--platform-pub", required=True, help="the pinned platform key, to check the receipt")
    x.add_argument("--timestamp", action="store_true", help="timestamp H_art before submitting")
    rec(x)
    x = c("verify", cmd_verify, "verify an artifact, receipt, time and opening")
    for f in ("--artifact", "--pin", "--sub-pub"):
        x.add_argument(f, required=True)
    for f in ("--manifest", "--context", "--receipt", "--platform-pub", "--timestamp", "--tsa-root", "--opening"):
        x.add_argument(f)
    x = c("open", cmd_open, "authority: decrypt and write a signed statement")
    for f in ("--key", "--artifact", "--sub-pub", "-o"):
        x.add_argument(f, required=True)
    x.add_argument("--partial", help="comma-separated field names to open")
    x = c("duplicate", cmd_duplicate, "authority: DUPLICATE statement naming an earlier artifact, once both are open")
    for f in ("--key", "--artifact", "--prior", "-o"):
        x.add_argument(f, required=True)
    rec(x)
    x = c("publish", cmd_publish, "publish a statement in the public record")
    x.add_argument("--statement", required=True)
    x.add_argument("--url", help="also copy it to the platform")
    x.add_argument("--program")
    rec(x)
    x = c("watch", cmd_watch, "authority: collect filed artifacts, report missing ones")
    for f in ("--key", "--url", "--platform-pub", "--context", "--out"):
        x.add_argument(f, required=True)
    rec(x)
    x = c("extend-sign", cmd_extend_sign, "either side: sign a later publication date")
    for f in ("--key", "--artifact", "--until", "-o"):
        x.add_argument(f, required=True)
    x = c("extend", cmd_extend, "publish an extension carrying both signatures")
    for f in ("--artifact", "--until", "--sub-sig", "--auth-sig"):
        x.add_argument(f, required=True)
    rec(x)
    x = c("dispute", cmd_dispute, "submitter: signed dispute notice")
    for f in ("--key", "--artifact"):
        x.add_argument(f, required=True)
    rec(x)
    x = c("refute", cmd_refute, "submitter: release the signed encapsulation coins")
    x.add_argument("--key", required=True)
    x.add_argument("--bundle", required=True)
    x.add_argument("-o", help="write a file for an arbiter instead of publishing")
    x.add_argument("--disclose", action="store_true", help="publish them; this discloses the report")
    rec(x, False)
    x = c("judge", cmd_judge, "run the public judge")
    g = x.add_mutually_exclusive_group(required=True)
    g.add_argument("--artifact")
    g.add_argument("--digest", help="H_art in hex")
    for f in ("--manifest", "--pin", "--platform-pub", "--context"):
        x.add_argument(f, required=True)
    x.add_argument("--url", help="the platform, which the judge asks for the artifact")
    x.add_argument("--private", action="append", help="release material handed to an arbiter")
    rec(x)
    x = c("serve", cmd_serve, "run the blind platform over HTTP")
    for f in ("--key", "--program", "--manifest", "--context"):
        x.add_argument(f, required=True)
    x.add_argument("--state")
    x.add_argument("--host", default="127.0.0.1")
    x.add_argument("--port", type=int, default=8080)
    x.add_argument("--poll", type=float, default=60, help="seconds between looks at the record")
    rec(x, False)
    x = c("witness-serve", cmd_witness_serve, "run a witness for a public record")
    for f in ("--key", "--origin", "--state"):
        x.add_argument(f, required=True)
    x.add_argument("--host", default="127.0.0.1")
    x.add_argument("--port", type=int, default=8400)
    x = c("record-serve", cmd_record_serve, "run a public record")
    x.add_argument("--record-config", required=True)
    x.add_argument("--witness", action="append", required=True, help="a witness URL")
    x.add_argument("--state", required=True)
    x.add_argument("--interval", type=float, default=3600, help="seconds between heads")
    x.add_argument("--host", default="127.0.0.1")
    x.add_argument("--port", type=int, default=8300)
    x = c("tsa-serve", cmd_tsa_serve, "run a local RFC 3161 TSA over HTTP")
    x.add_argument("--dir", required=True)
    x.add_argument("--host", default="127.0.0.1")
    x.add_argument("--port", type=int, default=8318)
    x = c("inspect", cmd_inspect, "describe any csvs-seal file")
    x.add_argument("file")
    c("demo", cmd_demo, "the coordinated-disclosure story, offline")
    x = c("attack-demo", cmd_attack_demo, "run every attack and print the table")
    x.add_argument("--latex", action="store_true")
    c("matrix", cmd_matrix, "check the judge over every combination of behaviours")
    c("kat", cmd_kat, "print the known-answer vector")
    x = c("bench", cmd_bench, "measure the tables of paper Section 8")
    x.add_argument("--quick", action="store_true")
    x.add_argument("--json")
    return p


def main(argv=None) -> int:
    a = build().parse_args(argv)
    r = a.fn(a)
    return r if isinstance(r, int) else 0
