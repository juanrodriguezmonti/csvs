"""The coordinated-disclosure story end to end, offline (paper Sections 9.1 and 10). The record's
witnesses run on a simulated clock, so a 90-day embargo passes in a moment."""
from __future__ import annotations

import datetime as dt
import tempfile

from cryptography.hazmat.primitives.asymmetric import mlkem

from . import judge as J
from . import rfc3161, roles, statements as st
from .artifact import Artifact, ChainState, open_with_secret, reveal, seal, verify_full
from .attacks import DAY, REPORT, W_FILE, W_MIN, W_SRV, Clock, EvilPlatform, make_record
from .keys import AuthorityKey, Policy, SigningKey, make_manifest
from .platform import Monitor, PlatformClient, serve
from .record import RecordClient, serve_record


def day(t: int) -> str:
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d")


def main() -> int:
    say = print
    tmp = tempfile.mkdtemp(prefix="csvs-demo-")
    say("== setup")
    clock = Clock(int(dt.datetime.now(dt.timezone.utc).timestamp()))
    record = make_record(clock)
    rec_srv = serve_record(record)
    rec = RecordClient(f"http://127.0.0.1:{rec_srv.server_address[1]}", record.cfg)
    say(f"public record at {rec.url}: heads need {record.cfg.quorum} of {len(record.witnesses)} witnesses")
    auth = AuthorityKey.generate(Policy(W_MIN, W_SRV, W_FILE, record.cfg.digest()))
    pub, pin = auth.public(), auth.public().fingerprint()
    say(f"program 'acme' publishes its key and policy; one pin covers both: fp* = {pin.hex()[:16]}...")
    inf = SigningKey.generate("infrastructure")
    plat = EvilPlatform(inf)                                # honest until told otherwise
    ctx = b"acme.example/bugbounty"
    plat.register_program("acme", make_manifest(auth, "acme"), ctx)
    srv = serve(plat, port=0)
    client = PlatformClient(f"http://127.0.0.1:{srv.server_address[1]}")
    tsa = rfc3161.LocalTSA(tmp + "/tsa")
    monitor = Monitor(inf.vk, pin, "acme")

    def judge(h):
        return J.judge(J.Evidence(h, rec.view(), inf.vk, pin, pub, ctx, client.get_artifact(h)[:2]))

    say("\n== the researcher seals a report, to be published in 90 days")
    researcher = SigningKey.generate("submitter")
    tau = clock() + 90 * DAY
    art, bundle, chain = seal(REPORT, researcher, pub, ChainState.start(ctx, researcher.vk), tau_pub=tau)
    h = art.digest()
    rfc3161.verify(tsa.timestamp(h), h, tsa.root)
    say(f"{len(art.encode())}-byte artifact, publication date {day(tau)} under the signature; "
        "timestamped before the platform sees it")
    out = client.submit("acme", art.encode(), researcher.vk)
    roles.file_receipt(rec, out["receipt"])
    say("platform receipt filed in the public record: the clocks start now")
    say(f"monitor: manifest {monitor.check_manifest(client) or 'ok'}, log {monitor.observe(client) or 'ok'}")

    say("\n== the platform tries to read it")
    stolen = Artifact.decode(client.get_artifact(h)[0])
    res = open_with_secret(stolen, mlkem.MLKEM768PrivateKey.generate().decapsulate(stolen.ct))
    say(f"decapsulating with a key of its own: {res.error} -- nothing to read")

    say("\n== the program picks it up from the record and opens it privately")
    have, complaints = roles.authority_watch(rec.view(), auth, inf.vk, ctx, "acme", client.get_artifact)
    res = reveal(Artifact.decode(have[h][0]), auth)
    for n, v in res.fields[:3]:
        say(f"   {n.decode()}: {v.decode()}")
    say(f"judge today: {judge(h)}")

    say("\n== 90 days later the program publishes OPEN, on time")
    clock.advance(90 * DAY - 3600)
    s_open = st.stmt_open(auth, h, res.fields, res.r)
    roles.post(rec, "STATEMENT", h, s_open.encode())
    clock.advance(7200)
    rec.refresh()
    ok, why = verify_full(client.get_artifact(h)[0], researcher.vk, pin, expected_ctx=ctx, opening=s_open.opening())
    say(f"anyone verifies authorship, integrity and the opening: {why}")
    v_ok = judge(h)
    say(f"judge: {v_ok}")

    say("\n== a second report: the platform refuses it, then the program sits on it")
    art2, _, _ = seal(REPORT, researcher, pub, chain, tau_pub=clock() + 90 * DAY)
    roles.file_directly(rec, art2.encode(), researcher.vk)
    have, _ = roles.authority_watch(rec.view(), auth, inf.vk, ctx, "acme", client.get_artifact)
    say(f"filed directly in the record; the program has it anyway: {art2.digest() in have}")
    clock.advance(91 * DAY)
    rec.refresh()
    v_silent = J.judge(J.Evidence(art2.digest(), rec.view(), inf.vk, pin, pub, ctx))
    say(f"judge after the date: {v_silent}")

    say("\n== later, the platform flips one byte of the first report's ciphertext")
    plat.corrupt(h, "C")
    v_bad = judge(h)
    say(f"judge, from the platform's own receipt: {v_bad}")
    for s in (srv, rec_srv):
        s.shutdown()
    good = (v_ok.verdict, v_silent.verdict, v_bad.verdict) == (frozenset(), frozenset({"auth"}), frozenset({"inf"}))
    return 0 if good else 1
