"""csvs-seal test suite: python -m unittest discover -s tests"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import mlkem

from csvs_seal import artifact as A
from csvs_seal import attacks, commit as cm, judge as J, kat, merkle, mlkem_py, rfc3161
from csvs_seal import statements as st
from csvs_seal.encoding import DecodeError, dec, enc
from csvs_seal import matrix, roles
from csvs_seal.keys import DAY, AuthorityKey, Policy, SigningKey, make_manifest
from csvs_seal.platform import BlindPlatform, Monitor, PlatformClient, serve
from csvs_seal.record import (Entry, PublicRecord, RecordClient, RecordConfig, RecordError, RecordView, Witness,
                              WitnessClient, serve_record, serve_witness)

ROOT = Path(__file__).resolve().parents[1]
POLICY = Policy(30 * DAY, 3 * DAY, DAY, bytes(32))


class TestKAT(unittest.TestCase):
    def test_vector_matches_file_and_paper(self):
        got = kat.compute()
        ref = json.loads((ROOT / "kat" / "csvs-v6-kat.json").read_text())
        self.assertEqual(got, ref)
        self.assertEqual(got["|transcript|"], 279)
        self.assertEqual(got["|artifact|"], 8824)


class TestMLKEM(unittest.TestCase):
    def test_deterministic_encaps_matches_native_decaps(self):
        for _ in range(8):
            sk = mlkem.MLKEM768PrivateKey.generate()
            ek = sk.public_key().public_bytes_raw()
            ss, ct = mlkem_py.encaps_internal(ek, os.urandom(32))
            self.assertEqual(len(ct), 1088)
            self.assertEqual(sk.decapsulate(ct), ss)

    def test_matches_kyber_py_if_installed(self):
        try:
            from kyber_py.ml_kem import ML_KEM_768
        except ImportError:
            self.skipTest("kyber-py not installed")
        for _ in range(4):
            ek, _ = ML_KEM_768.keygen()
            m = os.urandom(32)
            self.assertEqual(mlkem_py.encaps_internal(ek, m), ML_KEM_768._encaps_internal(ek, m))

    def test_modulus_check(self):
        ek = bytearray(mlkem.MLKEM768PrivateKey.generate().public_key().public_bytes_raw())
        ek[0:2] = b"\xff\xff"                     # coefficient >= q
        with self.assertRaises(ValueError):
            mlkem_py.encaps_internal(bytes(ek), os.urandom(32))


class TestEncodingAndMerkle(unittest.TestCase):
    def test_strict_decoding(self):
        x = enc(b"ab", b"c")
        self.assertEqual(dec(x), [b"ab", b"c"])
        self.assertNotEqual(enc(b"ab", b"c"), enc(b"a", b"bc"))
        for bad in (x + b"\x00", x[:-1], b"\x00\x00"):
            with self.assertRaises(DecodeError):
                dec(bad)

    def test_proofs(self):
        leaves = [os.urandom(8) for _ in range(33)]
        for n in range(1, 34):
            root = merkle.mth(leaves[:n])
            for i in range(n):
                self.assertTrue(merkle.verify_inclusion(i, n, leaves[i], merkle.inclusion_proof(i, leaves[:n]), root))
            for m in range(1, n):
                p = merkle.consistency_proof(m, leaves[:n])
                self.assertTrue(merkle.verify_consistency(m, n, merkle.mth(leaves[:m]), root, p))
                self.assertFalse(merkle.verify_consistency(m, n, os.urandom(32), root, p))


class TestCommitments(unittest.TestCase):
    F = [(b"a", b"1"), (b"b", b"2"), (b"c", b"3")]

    def test_binding_and_partial(self):
        r = os.urandom(32)
        h = cm.commit(r, self.F)
        self.assertNotEqual(h, cm.commit(r, [(b"a", b"1"), (b"b", b"X"), (b"c", b"3")]))
        po = cm.partial_open(r, self.F, [b"b"])
        self.assertTrue(cm.verify_partial(h, cm.PartialOpening.decode(po.encode())))
        po.opened[0] = (po.opened[0][0], po.opened[0][1], b"b", b"X", po.opened[0][4])
        self.assertFalse(cm.verify_partial(h, po))

    def test_duplicate_names_rejected(self):
        with self.assertRaises(ValueError):
            cm.commit(os.urandom(32), [(b"a", b"1"), (b"a", b"2")])


class TestProtocol(unittest.TestCase):
    def setUp(self):
        self.auth = AuthorityKey.generate(POLICY)
        self.pub = self.auth.public()
        self.sub = SigningKey.generate("submitter")
        self.ctx = b"test/ctx"
        self.state = A.ChainState.start(self.ctx, self.sub.vk)

    def seal(self, fields, **kw):
        art, b, self.state = A.seal(fields, self.sub, self.pub, self.state, **kw)
        return art, b

    def test_roundtrip_across_size_classes(self):
        for n in (0, 1, 4096 - 81, 4096 - 80, 100 * 1024 - 81, 100 * 1024 - 80, 300_000):
            for retain in (True, False):
                art, b = self.seal([(b"report", b"x" * n)], retain_coins=retain)
                self.assertTrue(A.is_size_class(len(art.C) - 16))
                a2, err = A.ingest(art.encode(), self.sub.vk, self.pub.fingerprint(), self.ctx)
                self.assertIsNone(err)
                res = A.reveal(a2, self.auth)
                self.assertIsNone(res.error)
                self.assertEqual(res.fields, [(b"report", b"x" * n)])

    def test_size_classes(self):
        self.assertEqual(A.size_class(281), 4096)
        self.assertEqual(A.size_class(102400), 102400)
        self.assertEqual(A.size_class(102401), 114688)

    def test_date_and_policy_are_bound(self):
        art, _ = self.seal([(b"r", b"1")], tau_pub=1806537600)
        self.assertEqual(A.Artifact.decode(art.encode()).T.tau_pub, 1806537600)
        moved = replace(art, T=replace(art.T, tau_pub=1806537601))
        self.assertEqual(A.ingest(moved, self.sub.vk, self.pub.fingerprint(), self.ctx)[1], "SIGNATURE")
        other = AuthorityKey(self.auth.kem_seed, self.auth.sig_seed, Policy(31 * DAY, 3 * DAY, DAY, bytes(32)))
        self.assertNotEqual(other.public().fingerprint(), self.pub.fingerprint())
        with self.assertRaises(ValueError):
            Policy(8 * DAY, 3 * DAY, DAY, bytes(32))         # W_min < 3 W_srv

    def test_chain(self):
        a1, _ = self.seal([(b"r", b"1")])
        a2, _ = self.seal([(b"r", b"2")])
        self.assertEqual(a1.T.prev, A.genesis(self.ctx, a1.T.fp_sub))
        self.assertEqual(a2.T.prev, a1.T.hash())
        self.assertEqual(a2.T.index, 2)
        ok, _ = A.verify_full(a2, self.sub.vk, self.pub.fingerprint(), expected_prev=a1.T.hash())
        self.assertTrue(ok)

    def test_ingest_errors(self):
        art, _ = self.seal([(b"r", b"1")])
        fp = self.pub.fingerprint()
        cases = {
            "FP_SUB": (art, SigningKey.generate("submitter").vk, fp, self.ctx),
            "FP_AUTH": (art, self.sub.vk, os.urandom(32), self.ctx),
            "CONTEXT": (art, self.sub.vk, fp, b"other"),
            "SIZE": (replace(art, C=art.C + b"\x00"), self.sub.vk, fp, self.ctx),
            "KEM_CT": (replace(art, ct=bytes(1088)), self.sub.vk, fp, self.ctx),
            "SIGNATURE": (replace(art, C=bytes(len(art.C))), self.sub.vk, fp, self.ctx),
        }
        for want, args in cases.items():
            self.assertEqual(A.ingest(*args)[1], want)
        self.assertEqual(A.ingest(b"junk", self.sub.vk, fp)[1], "PARSE")

    def test_reveal_errors_are_typed(self):
        w = attacks.World()
        bad, _ = attacks.forge_seal(w, kc=os.urandom(32))
        self.assertEqual(A.reveal(bad, w.auth).error, "KEY_CONFIRM")
        bad, _ = attacks.forge_seal(w, h_commit=os.urandom(32))
        self.assertEqual(A.reveal(bad, w.auth).error, "COMMIT")
        art, _ = attacks.forge_seal(w)
        self.assertIsNone(A.reveal(art, w.auth).error)
        bad, _ = attacks.forge_seal(w, c=os.urandom(len(art.C)))
        self.assertEqual(A.reveal(bad, w.auth).error, "AEAD")

    def test_key_confirmation_is_necessary(self):
        """Negative control: without the kc check, the re-wrap attack of Remark 1 leaks."""
        w = attacks.World()
        victim, _, _ = w.submit()
        mallory = SigningKey.generate("submitter")
        T = A.Transcript(w.ctx, A.submitter_fingerprint(mallory.vk), w.pub.fingerprint(),
                         os.urandom(32), A.H("kem-ct", victim.ct), w.tau, 1, os.urandom(32), os.urandom(32))
        wrapped = A.Artifact(T, victim.ct, os.urandom(len(victim.C)), b"")
        self.assertEqual(A.reveal(wrapped, w.auth).error, "KEY_CONFIRM")
        original = A.key_confirmation
        try:
            A.key_confirmation = lambda ctx, core: T.kc if core == T.core_hash() else original(ctx, core)
            res = A.reveal(wrapped, w.auth)                 # an authority that skips the check
            self.assertEqual(res.error, "AEAD")
            leaked = A.open_with_secret(victim, res.shared_secret)
        finally:
            A.key_confirmation = original
        self.assertIsNone(leaked.error)                     # the released secret opens the victim


class TestJudge(unittest.TestCase):
    def test_attack_table(self):
        rows = attacks.run_all()
        self.assertTrue(all(r.ok for r in rows), attacks.table(rows))

    def test_matrix(self):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(matrix.main(), 0, out.getvalue())

    def test_matrix_has_teeth(self):
        """Negative controls: undo one v6 rule at a time and the matrix must catch it."""
        def any_entry(view, h, fp, ctx):                     # v6: junk under the digest was an answer
            return view.find("ARTIFACT", h) or None
        case = ("honest", "honest", "false-missing")
        self.assertTrue(all(matrix.run(*case)[1:3]))
        with mock.patch.object(roles, "in_record", any_entry):
            self.assertFalse(matrix.run(*case)[1], "junk filing")

        def unsigned(data, vk):                              # v5: anyone's coins count
            _, (msg, _sig) = st.unpack_file(data, "refutation")
            return tuple(dec(msg, 3)[1:])
        for name, broken, case in (
                ("read_refutation", unsigned, ("honest-fips", "honest", "false-kc")),
                ("deadline", lambda ev, art, vk, t: art.T.tau_pub, ("honest-soon", "honest", "honest"))):
            self.assertTrue(all(matrix.run(*case)[1:3]))
            with mock.patch.object(J, name, broken):
                _, fair, _, _ = matrix.run(*case)
            self.assertFalse(fair, name)

    def test_the_authority_needs_a_third_service_window(self):
        """With W_min = 2 W_srv, a platform that cures at the last moment frames the authority."""
        case = ("honest-soon", "cures-last-minute", "honest")
        v, fair, complete, dev = matrix.run(*case)
        self.assertEqual((v.step, v.verdict, dev), ("opening", frozenset(), set()))
        with mock.patch.object(Policy, "__post_init__", lambda self: None), \
                mock.patch.object(matrix, "W_MIN", 2 * attacks.W_SRV):
            v, fair, _, _ = matrix.run(*case)
        self.assertEqual((v.verdict, fair), (frozenset({"auth"}), False))

    def test_release_after_the_deadline_is_late(self):
        w = attacks.World()
        art, _ = attacks.forge_seal(w, h_commit=os.urandom(32))
        w.send(art)
        h = art.digest()
        w.post(st.stmt_reject(w.auth, h, "COMMIT"))
        w.past_publication()
        w.post(st.stmt_release(w.auth, h, w.auth.kem.decapsulate(art.ct)))
        self.assertEqual((w.judge(h).step, w.judge(h).verdict), ("release", frozenset({"auth"})))

    def test_pending_until_the_date(self):
        w = attacks.World()
        art, b, out = w.submit()
        self.assertIsNone(w.judge(art.digest()).verdict)
        w.post(st.stmt_reject(w.auth, art.digest(), "KEY_CONFIRM"))
        self.assertIsNone(w.judge(art.digest()).verdict)

    def test_never_published_goes_to_an_arbiter(self):
        w = attacks.World()
        art, b, out = w.submit(tau=A.NEVER)
        h = art.digest()
        w.post(st.stmt_reject(w.auth, h, "KEY_CONFIRM"))
        w.tick(3650 * DAY)
        self.assertIsNone(w.judge(h).verdict)
        coins = Entry("REFUTATION", h, st.make_refutation(w.sub, h, b.m))
        self.assertEqual(w.judge(h, [coins]).verdict, frozenset({"auth"}))

    def test_extension_needs_both(self):
        w = attacks.World()
        art, b, out = w.submit()
        h, later = art.digest(), w.tau + 30 * DAY
        sigs = st.sign_extension(w.sub, h, later), st.sign_extension(w.auth, h, later)
        w.record.post(Entry("EXTENSION", h, st.make_extension(h, later, *sigs)))
        w.past_publication()
        self.assertIsNone(w.judge(h).verdict)
        w.tick(31 * DAY)
        self.assertEqual(w.judge(h).verdict, frozenset({"auth"}))

    def test_forged_receipt_is_not_a_filing(self):
        w = attacks.World()
        art, b = w.seal()
        other = SigningKey.generate("infrastructure")
        rc = st.make_receipt(other, "acme", w.pub.fingerprint(), w.ctx, art.digest(), 0, 1, os.urandom(32))
        roles.file_receipt(w.record, rc.encode())
        w.past_publication()
        self.assertEqual(w.judge(art.digest()).step, "filing")

    def test_a_misaddressed_receipt_files_nothing(self):
        """A platform that receipts a report under another program, authority or context must not
        get the authority blamed for a filing it cannot recognise as its own."""
        for change, usable in (({"program": "other"}, True), ({"fp_auth": os.urandom(32)}, False),
                               ({"ctx": b"other"}, False)):
            w = attacks.World()
            art, _ = w.seal()
            h = art.digest()
            rc = replace(st.Receipt.decode(w.plat.submit("acme", art.encode(), w.sub.vk)["receipt"]), **change)
            rc = replace(rc, sig=st.sign(w.inf.sk, rc.message(), "receipt")).encode()
            self.assertEqual(roles.usable_receipt(rc, art.encode(), w.inf.vk), usable)
            roles.file_receipt(w.record, rc)                 # a colluding submitter files it anyway
            have = w.watch()
            self.assertEqual(h in have, usable)              # the authority and the judge agree
            w.past_publication()
            v = w.judge(h)
            self.assertEqual((v.step, v.verdict), ("availability", frozenset({"auth"})) if usable
                             else ("filing", frozenset()))
            if not usable:                                   # an honest submitter files the artifact
                roles.file_directly(w.record, art.encode(), w.sub.vk)
                self.assertIn(h, w.watch())

    def test_junk_under_the_digest_does_not_silence_the_platform(self):
        w = attacks.World()
        art, _, _ = w.submit()
        h = art.digest()
        w.record.post(Entry("ARTIFACT", h, b"junk"))
        w.post(st.stmt_missing(w.auth, h))                   # a false complaint
        for _ in range(2):                                   # it answers, and only once
            for e in roles.platform_watch(w.record.view(), w.plat):
                w.record.post(e)
        self.assertEqual(sum(e.kind == "ARTIFACT" for e in w.record.view().items), 2)
        w.past_publication()
        self.assertEqual(w.judge(h).verdict, frozenset({"auth"}))

    def test_malformed_entries_do_not_stop_the_judge(self):
        w = attacks.World()
        art, _ = w.seal()
        h = art.digest()
        wide = enc(b"RECEIPT", b"acme", w.pub.fingerprint(), w.ctx, h, b"\1" + bytes(9), bytes(8), bytes(32))
        w.record.post(Entry("RECEIPT", h, st.pack_file("receipt", wide, b"")))   # a stranger, no key
        w.send(art)
        self.assertIn(h, w.watch())
        res = A.reveal(art, w.auth)
        w.post(st.stmt_open(w.auth, h, res.fields, res.r))
        self.assertEqual((w.judge(h).step, w.judge(h).verdict), ("opening", frozenset()))
        for body in ((), (b"\xff",), (b"AEAD", b"x")):       # signed by the authority: its fault
            w = attacks.World()
            art, _, _ = w.submit()
            w.post(st.make_statement(w.auth, "REJECT", art.digest(), *body))
            w.past_publication()
            self.assertEqual(w.judge(art.digest()).verdict, frozenset({"auth"}))

    def test_duplicate_waits_for_both_openings(self):
        w = attacks.World()
        (a, _, _), (b, _, _) = w.submit(), w.submit()
        opened = lambda x: roles.is_open(w.record.view(), w.auth.public().vk, x.digest())
        stranger = AuthorityKey.generate(POLICY)
        for x, key in ((a, w.auth), (b, stranger)):
            res = A.reveal(x, w.auth)
            w.post(st.stmt_open(key, x.digest(), res.fields, res.r))
        self.assertEqual((opened(a), opened(b)), (True, False))

    def test_statement_under_wrong_key_ignored(self):
        w = attacks.World()
        art, b, out = w.submit()
        w.post(st.stmt_reject(AuthorityKey.generate(POLICY), art.digest(), "AEAD"))
        w.past_publication()
        self.assertEqual(w.judge(art.digest()).step, "availability")

    def test_priority_rule(self):
        self.assertEqual(J.priority(100, 100 + DAY, DAY), 100)
        self.assertEqual(J.priority(100, 101 + DAY, DAY), 101 + DAY)
        self.assertEqual(J.priority(None, 7, DAY), 7)


class TestRecord(unittest.TestCase):
    def entry(self, i):
        return Entry("DISPUTE", bytes(32), bytes([i]))

    def test_view_and_lateness(self):
        clock = attacks.Clock(1000)
        rec = attacks.make_record(clock)
        rec.post(self.entry(0))
        clock.advance(100)
        rec.refresh()
        clock.advance(100)
        rec.post(self.entry(1))
        v = rec.view()
        self.assertEqual((v.now, v.time(0), v.time(1)), (1200, 1000, 1200))
        self.assertTrue(v.late(1, 1100))
        self.assertFalse(v.late(1, 1101))                    # no head between 1101 and 1200 lacks it
        self.assertFalse(v.late(0, 1000))
        # tampered entries: heads no longer match, so nothing is believed
        self.assertEqual(RecordView(rec.cfg, [b"x"] + rec.entries[1:], rec.heads).now, 0)

    def test_one_wild_clock_moves_nothing(self):
        for skew in (-10**9, 10**12):
            clock = attacks.Clock(10**9 + 1000)
            rec = attacks.make_record(clock)                 # n = 4, q = 3
            rec.witnesses[0].clock = lambda: clock() + skew
            rec.post(self.entry(0))
            clock.advance(100)
            rec.post(self.entry(1))
            v = rec.view()
            t = 10**9 + 1000
            self.assertEqual((v.now, v.time(0), v.time(1)), (t + 100, t, t + 100))
            self.assertTrue(v.late(1, t))
            self.assertFalse(v.late(0, t))

    def test_witness_refuses_rewrites_and_quorum_is_enforced(self):
        rec = attacks.make_record(attacks.Clock())
        for i in range(3):
            rec.post(self.entry(i))
        w = rec.witnesses[0]
        with self.assertRaises(RecordError):
            w.cosign(3, 3, os.urandom(32), [])
        with self.assertRaises(RecordError):
            w.cosign(2, 4, os.urandom(32), [])
        rec.witnesses = rec.witnesses[:2]                    # two of four are gone
        with self.assertRaises(RecordError):
            rec.refresh()
        vks = tuple(SigningKey.generate("witness").vk for _ in range(4))
        with self.assertRaises(ValueError):
            RecordConfig("o", 2, vks)                        # two quorums need not intersect

    def test_http_and_persistence(self):
        d = tempfile.mkdtemp()
        try:
            keys = [SigningKey.generate("witness") for _ in range(3)]
            ws = [serve_witness(Witness(k, "o", state=f"{d}/w{i}")) for i, k in enumerate(keys)]
            urls = [f"http://127.0.0.1:{s.server_address[1]}" for s in ws]
            cfg = RecordConfig.decode(RecordConfig("o", 2, tuple(k.vk for k in keys)).encode())
            srv = serve_record(PublicRecord(cfg, [WitnessClient(u) for u in urls], f"{d}/rec"))
            c = RecordClient(f"http://127.0.0.1:{srv.server_address[1]}", cfg)
            for i in range(3):
                c.post(self.entry(i))
            self.assertEqual(len(c.view().items), 3)
            again = PublicRecord(cfg, [WitnessClient(u) for u in urls], f"{d}/rec")
            again.post(self.entry(9))                        # the operator restarts
            self.assertEqual(len(again.view().items), 4)
            w = Witness(keys[0], "o", state=f"{d}/w0")       # a witness restarts and remembers
            self.assertEqual(w.size, 4)
            for s in ws + [srv]:
                s.shutdown()
                s.server_close()
        finally:
            shutil.rmtree(d)


class TestPlatform(unittest.TestCase):
    def test_http_monitor_and_persistence(self):
        d = tempfile.mkdtemp()
        try:
            auth, sub, inf = AuthorityKey.generate(POLICY), SigningKey.generate("submitter"), SigningKey.generate("infrastructure")
            pub, ctx = auth.public(), b"c"
            p = BlindPlatform(inf, d)
            p.register_program("acme", make_manifest(auth, "acme"), ctx)
            srv = serve(p, port=0)
            c = PlatformClient(f"http://127.0.0.1:{srv.server_address[1]}")
            mon = Monitor(inf.vk, pub.fingerprint(), "acme")
            state = A.ChainState.start(ctx, sub.vk)
            receipts = []
            for i in range(4):
                art, _, state = A.seal([(b"r", bytes([i]))], sub, pub, state)
                receipts.append(c.submit("acme", art.encode(), sub.vk)["receipt"])
                self.assertIsNone(mon.observe(c))
            for rc in receipts:
                self.assertIsNone(mon.check_receipt(c, rc, sub.vk, ctx))
            self.assertEqual(mon.audit(c, ctx), [])
            with self.assertRaises(Exception):
                c.submit("acme", b"junk", sub.vk)
            srv.shutdown()
            srv.server_close()
            p2 = BlindPlatform(inf, d)                      # reload from disk
            self.assertEqual(p2.checkpoint().root, p.checkpoint().root)
        finally:
            shutil.rmtree(d)


class TestRFC3161(unittest.TestCase):
    def test_local_and_openssl_interop(self):
        d = tempfile.mkdtemp()
        try:
            tsa = rfc3161.LocalTSA(d + "/tsa")
            data = os.urandom(32)
            resp = tsa.timestamp(data)
            rfc3161.verify(resp, data, tsa.root)
            with self.assertRaises(rfc3161.TimestampError):
                rfc3161.verify(resp, b"x", tsa.root)
            with self.assertRaises(rfc3161.TimestampError):
                rfc3161.verify(resp, data, rfc3161.LocalTSA(d + "/other").root)
            if not shutil.which("openssl"):
                self.skipTest("openssl CLI not available")
            Path(d, "data.bin").write_bytes(data)
            Path(d, "ours.tsr").write_bytes(resp)
            r = subprocess.run(["openssl", "ts", "-verify", "-in", f"{d}/ours.tsr", "-data", f"{d}/data.bin",
                                "-CAfile", f"{d}/tsa/root.pem"], capture_output=True, text=True)
            self.assertIn("Verification: OK", r.stdout)
            Path(d, "ts.cnf").write_text(f"""[ tsa ]
default_tsa = t
[ t ]
serial = {d}/serial
signer_cert = {d}/tsa/tsa.pem
certs = {d}/tsa/tsa.pem
signer_key = {d}/tsa/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256
ess_cert_id_alg = sha256
""")
            Path(d, "serial").write_text("01\n")
            subprocess.run(["openssl", "ts", "-query", "-data", f"{d}/data.bin", "-sha256", "-cert",
                            "-out", f"{d}/q.tsq"], check=True, capture_output=True)
            subprocess.run(["openssl", "ts", "-reply", "-config", f"{d}/ts.cnf", "-queryfile", f"{d}/q.tsq",
                            "-out", f"{d}/o.tsr"], check=True, capture_output=True)
            rfc3161.verify(Path(d, "o.tsr").read_bytes(), data, tsa.root)
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()
