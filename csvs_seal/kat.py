"""Known-answer vector of paper Appendix B, computed with csvs-seal's own code paths."""
from __future__ import annotations

import json

from . import commit as cm
from . import hpke, mlkem_py
from .artifact import (ChainState, Transcript, HPKE_INFO, key_confirmation, seal)
from .encoding import H, enc, be64, label
from .keys import AuthorityKey, Policy, SigningKey

INPUTS = {
    "authority_kem_seed": "28b5f47f37b26a16c1e1765b41da06791304733895a1a12b3c22a43ff638795d"
                          "4280f71fb7b8a367bbbf5534ae2eebe013dafaad16af77d3fd87bf35dcaf3347",
    "authority_sig_seed": "4412427b9e3bbc5df9dd8ad0693ee3f2c4d035c38255b366acd2e2037aded4cd",
    "submitter_sig_seed": "e30b4822947bb7468fca37d4347c950deeb27882c1e29bf2e28e7d20734ae88f",
    "record": "9d1f6c0b5a7e43d28c61f4b7e2903a5dd47c1e86b90f35a2c8e7164d3fb2a950",
    "W_min": 7776000,
    "W_srv": 604800,
    "W_file": 86400,
    "ctx": "bugbounty/acme-web",
    "tau_pub": 1806537600,
    "index": 1,
    "r": "27f5b79e63ff22bf2d2f1220a3e3e68112bc84a7a2e64d1938505993d3372b17",
    "m": "f454de8e2eda48487c10b1c4339caeb84e5de5194917d2b778cf253360fbe12a",
    "fields": [["title", "Stored XSS in profile name"],
               ["asset", "app.acme.example"],
               ["weakness", "CWE-79"],
               ["details", "Set display name to <img src=x onerror=alert(1)> and open /team."]],
}


def compute() -> dict:
    x = bytes.fromhex
    policy = Policy(INPUTS["W_min"], INPUTS["W_srv"], INPUTS["W_file"], x(INPUTS["record"]))
    auth = AuthorityKey(x(INPUTS["authority_kem_seed"]), x(INPUTS["authority_sig_seed"]), policy)
    sub = SigningKey(x(INPUTS["submitter_sig_seed"]), "submitter")
    pub = auth.public()
    ctx = INPUTS["ctx"].encode()
    fields = [(n.encode(), v.encode()) for n, v in INPUTS["fields"]]
    state = ChainState.start(ctx, sub.vk)
    art, bundle, _ = seal(fields, sub, pub, state, tau_pub=INPUTS["tau_pub"],
                          retain_coins=True, r=x(INPUTS["r"]), m=x(INPUTS["m"]))
    ss, ct = mlkem_py.encaps_internal(pub.ek, x(INPUTS["m"]))
    assert ct == art.ct and auth.kem.decapsulate(ct) == ss
    ctx_hpke = hpke.key_schedule(ss, HPKE_INFO)
    p_hat = cm.encode_payload(fields)
    return {
        "fp_auth": pub.fingerprint().hex(),
        "fp_sub": art.T.fp_sub.hex(),
        "genesis": state.prev.hex(),
        "H_commit": art.T.h_commit.hex(),
        "ss": ss.hex(),
        "H_ct": art.T.h_ct.hex(),
        "hpke_key": ctx_hpke.key.hex(),
        "hpke_nonce": ctx_hpke.base_nonce.hex(),
        "kc": art.T.kc.hex(),
        "H_tr": art.T.hash().hex(),
        "H_art": art.digest().hex(),
        "|M|": 40 + len(p_hat),
        "|transcript|": len(art.T.encode()),
        "|C|": len(art.C),
        "|artifact|": len(art.encode()),
    }


def main() -> int:
    print(json.dumps(compute(), indent=2))
    return 0
