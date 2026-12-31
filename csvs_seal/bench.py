"""Benchmarks for paper Section 8 (Tables 4 and 5, and the stage profile)."""
from __future__ import annotations

import hashlib
import json
import os
import platform as pyplatform
import statistics
import sys
import time

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from . import commit as cm
from . import hpke, mlkem_py
from .artifact import (Artifact, ChainState, HPKE_INFO, Transcript, ingest, key_confirmation,
                       reveal, seal, size_class, verify_full, verify_opening)
from .encoding import H, be64
from .keys import DAY, AuthorityKey, Policy, SigningKey, sign, submitter_fingerprint

SIZES = [("200 B", 200), ("1 KiB", 1024), ("5 KiB", 5120), ("10 KiB", 10240),
         ("100 KiB", 102400), ("1 MiB", 1048576)]


def timeit(fn, runs: int) -> dict:
    fn()                                    # warm-up
    xs = []
    for _ in range(runs):
        t = time.perf_counter_ns()
        fn()
        xs.append((time.perf_counter_ns() - t) / 1000)
    xs.sort()
    return {"median_us": statistics.median(xs), "p95_us": xs[int(0.95 * (len(xs) - 1))], "runs": runs}


def env() -> dict:
    cpu = pyplatform.processor() or pyplatform.machine()
    try:
        for line in open("/proc/cpuinfo"):
            if line.lower().startswith(("model name", "cpu model")):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    if cpu in ("", "aarch64", "arm64") and sys.platform.startswith("linux"):
        import subprocess
        for line in subprocess.run(["lscpu"], capture_output=True, text=True).stdout.splitlines():
            if line.startswith("Model name"):
                cpu = line.split(":", 1)[1].strip()
    if cpu in ("", "aarch64", "arm64") and sys.platform == "darwin":
        import subprocess
        cpu = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True).stdout.strip()
    return {"cpu": cpu, "cores": os.cpu_count(), "machine": pyplatform.machine(),
            "python": sys.version.split()[0], "cryptography": cryptography.__version__,
            "openssl": backend.openssl_version_text()}


def main(quick: bool = False, out: str | None = None) -> int:
    runs = 50 if quick else 500
    auth = AuthorityKey.generate(Policy(90 * DAY, 7 * DAY, DAY, os.urandom(32)))
    pub = auth.public()
    sub = SigningKey.generate("submitter")
    ctx = b"bench/ctx-14by"                     # 14 bytes, as in Table 5
    res = {"env": env(), "runs": runs, "primitives": {}, "stages_10KiB": {}, "pipeline": {}}
    say = print
    say(f"platform: {res['env']}")

    # primitives
    sk_k = auth.kem
    pk_k = sk_k.public_key()
    ss0, ct0 = pk_k.encapsulate()
    sk_s = sub.sk
    msg = os.urandom(32)
    sig0 = sk_s.sign(msg, b"ctx")
    vk_s = sk_s.public_key()
    big = os.urandom(1 << 20)
    prim = {
        "ML-KEM-768 Encaps (native)": timeit(pk_k.encapsulate, runs),
        "ML-KEM-768 Encaps (deterministic, Python)": timeit(lambda: mlkem_py.encaps_internal(pub.ek, msg), max(50, runs // 5)),
        "ML-KEM-768 Decaps": timeit(lambda: sk_k.decapsulate(ct0), runs),
        "ML-DSA-65 Sign": timeit(lambda: sk_s.sign(msg, b"ctx"), runs),
        "ML-DSA-65 Verify": timeit(lambda: vk_s.verify(sig0, msg, b"ctx"), runs),
        "HPKE key schedule": timeit(lambda: hpke.key_schedule(ss0, HPKE_INFO), runs),
        "SHA3-256 1 MiB": timeit(lambda: hashlib.sha3_256(big).digest(), max(20, runs // 10)),
    }
    res["primitives"] = prim
    say("\nprimitive                                   median        p95")
    for k, v in prim.items():
        say(f"  {k:42s} {v['median_us']:9.1f} us {v['p95_us']:9.1f} us")
    say(f"  SHA3-256 throughput: {1e6 / prim['SHA3-256 1 MiB']['median_us']:.0f} MiB/s")

    # stage profile at 10 KiB (randomized encapsulation, as on the FIPS path)
    fields = [(b"report", os.urandom(10240))]
    r = os.urandom(32)
    state = ChainState.start(ctx, sub.vk)
    ss, ct = pk_k.encapsulate()
    ch = hpke.key_schedule(ss, HPKE_INFO)
    T = Transcript(ctx, submitter_fingerprint(sub.vk), pub.fingerprint(), cm.commit(r, fields),
                   H("kem-ct", ct), 0, 1, state.prev, os.urandom(32))
    p_hat = cm.encode_payload(fields)
    M = r + be64(len(p_hat)) + p_hat
    M_pad = M + b"\x00" * (size_class(len(M)) - len(M))
    C = ch.seal(T.hash(), M_pad)
    art = Artifact(T, ct, C, b"")
    stages = {
        "commitment": timeit(lambda: cm.commit(r, fields), runs),
        "KEM encapsulation (native)": timeit(pk_k.encapsulate, runs),
        "KEM encapsulation (deterministic)": timeit(lambda: mlkem_py.encaps_internal(pub.ek, msg), max(50, runs // 5)),
        "key schedule + confirmation": timeit(lambda: key_confirmation(hpke.key_schedule(ss, HPKE_INFO), T.core_hash()), runs),
        "padding + AEAD seal": timeit(lambda: ch.seal(T.hash(), (r + be64(len(p_hat)) + p_hat).ljust(len(M_pad), b"\0")), runs),
        "H_art": timeit(lambda: art.digest(), runs),
        "ML-DSA signing": timeit(lambda: sign(sk_s, art.digest(), "artifact"), runs),
    }
    res["stages_10KiB"] = stages
    say("\nstage (10 KiB)                              median")
    for k, v in stages.items():
        say(f"  {k:42s} {v['median_us']:9.1f} us")

    # pipeline by payload size, both encapsulation modes; ingest, reveal, verify
    say("\npayload    seal(FIPS)  seal(coins)   ingest    reveal    verify   artifact")
    for name, n in SIZES:
        k = 50 if n >= 1 << 20 else runs
        fields = [(b"report", os.urandom(n))]
        st = ChainState.start(ctx, sub.vk)
        art, b, _ = seal(fields, sub, pub, st)
        data = art.encode()
        row = {
            "seal_fips": timeit(lambda: seal(fields, sub, pub, st, retain_coins=False), k),
            "seal_coins": timeit(lambda: seal(fields, sub, pub, st, retain_coins=True), max(20, k // 5)),
            "ingest": timeit(lambda: ingest(data, sub.vk, pub.fingerprint(), ctx), k),
            "reveal": timeit(lambda: reveal(art, auth), k),
            "verify": timeit(lambda: verify_full(data, sub.vk, pub.fingerprint(), opening=(fields, b.r)), k),
            "artifact_bytes": len(data), "C_bytes": len(art.C), "transcript_bytes": len(art.T.encode()),
        }
        res["pipeline"][name] = row
        say(f"  {name:8s} {row['seal_fips']['median_us'] / 1000:8.2f} ms {row['seal_coins']['median_us'] / 1000:8.2f} ms"
            f" {row['ingest']['median_us'] / 1000:8.2f} ms {row['reveal']['median_us'] / 1000:8.2f} ms"
            f" {row['verify']['median_us'] / 1000:8.2f} ms {len(data):9d}")
    # the public record: one cosignature, checking one head (4 witnesses), one full judgment
    from . import statements as stm
    from .attacks import World
    from .record import cosign_message
    w = World()
    art, _, _ = w.submit([(b"report", os.urandom(5120))])
    o = reveal(art, w.auth)
    w.post(stm.stmt_open(w.auth, art.digest(), o.fields, o.r))
    w.past_publication()
    head, wk = w.record.heads[-1], w.record.witnesses[0].key.sk
    view, plat = w.record.view(), w.plat.get_artifact(art.digest())[:2]
    from . import judge as J
    ev = J.Evidence(art.digest(), view, w.inf.vk, w.pub.fingerprint(), w.pub, w.ctx, plat)
    assert J.judge(ev).step == "opening"
    res["record"] = {
        "cosign a head": timeit(lambda: sign(wk, cosign_message("o", 8, bytes(32), 0), "cosignature"), runs),
        "check a head (4 cosignatures)": timeit(lambda: head.times(w.record.cfg), runs),
        "judge an opened artifact": timeit(lambda: J.judge(ev), runs),
        "head_bytes": len(head.encode()),
        "receipt_entry_bytes": len(w.record.entries[0]),
    }
    say("\npublic record")
    for k, v in res["record"].items():
        say(f"  {k:42s} {v['median_us']:9.1f} us" if isinstance(v, dict) else f"  {k:42s} {v:9d}")
    if out:
        with open(out, "w") as f:
            json.dump(res, f, indent=2)
        say(f"\nwrote {out}")
    return 0
