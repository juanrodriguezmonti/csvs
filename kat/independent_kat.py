"""Independent implementation of the deterministic parts of CSVS-v6 (suite 1),
written from the specification text of the paper, not from csvs-seal.

It computes the known-answer vector of Appendix B.

Requires: kyber-py, dilithium-py, cryptography.
    pip install kyber-py dilithium-py cryptography
Usage:
    python3 independent_kat.py            # print the vector
    python3 independent_kat.py --json     # emit JSON
"""
import hashlib, hmac, struct, json, sys
from kyber_py.ml_kem import ML_KEM_768
from dilithium_py.ml_dsa import ML_DSA_65
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = b"CSVS-v6"
SUITE = 1
HPKE_KEM, HPKE_KDF, HPKE_AEAD = 0x0041, 0x0001, 0x0002   # ML-KEM-768, HKDF-SHA256, AES-256-GCM

X = bytes.fromhex
BE16 = lambda v: struct.pack(">H", v)
BE32 = lambda v: struct.pack(">I", v)
BE64 = lambda v: struct.pack(">Q", v)

def lp(x): return BE32(len(x)) + x
def enc(*xs): return b"".join(lp(x) for x in xs)
def label(n): return VERSION + b"/" + n.encode()
def H(n, *xs): return hashlib.sha3_256(enc(label(n), *xs)).digest()
def MAC(k, n, *xs):
    assert len(k) == 32
    return hmac.new(k, enc(label(n), *xs), hashlib.sha3_256).digest()
def sha3(x): return hashlib.sha3_256(x).digest()

def mth(leaves):
    """RFC 9162 Merkle tree head over SHA3-256 (leaf prefix 0x00, node prefix 0x01)."""
    if len(leaves) == 1:
        return sha3(b"\x00" + leaves[0])
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return sha3(b"\x01" + mth(leaves[:k]) + mth(leaves[k:]))

def commit(r, fields):
    k = len(fields)
    rj = [MAC(r, "commit-key", BE32(j)) for j in range(k + 1)]
    leaves = [MAC(rj[j], "commit-leaf", BE32(j), *fields[j - 1]) for j in range(1, k + 1)]
    return MAC(rj[0], "commit-root", BE32(k), mth(leaves))

# HPKE (RFC 9180) base-mode key schedule with the KEM of draft-ietf-hpke-pq.
def _extract(salt, ikm): return hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
def _expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t; i += 1
    return out[:n]
def hpke_schedule(shared_secret, info):
    sid = b"HPKE" + BE16(HPKE_KEM) + BE16(HPKE_KDF) + BE16(HPKE_AEAD)
    lext = lambda salt, lab, ikm: _extract(salt, b"HPKE-v1" + sid + lab + ikm)
    lexp = lambda prk, lab, inf, n: _expand(prk, BE16(n) + b"HPKE-v1" + sid + lab + inf, n)
    ksc = b"\x00" + lext(b"", b"psk_id_hash", b"") + lext(b"", b"info_hash", info)
    secret = lext(shared_secret, b"secret", b"")          # shared secret is the HMAC key
    key = lexp(secret, b"key", ksc, 32)
    base_nonce = lexp(secret, b"base_nonce", ksc, 12)
    exporter = lexp(secret, b"exp", ksc, 32)
    export = lambda ctx, n: lexp(exporter, b"sec", ctx, n)
    return key, base_nonce, export

def size_class(n):
    if n <= 100 * 1024:
        return 4096 * -(-n // 4096)
    return 16384 * -(-n // 16384)

def run():
    authority_kem_seed = X("28b5f47f37b26a16c1e1765b41da06791304733895a1a12b3c22a43ff638795d"
                           "4280f71fb7b8a367bbbf5534ae2eebe013dafaad16af77d3fd87bf35dcaf3347")
    authority_sig_seed = X("4412427b9e3bbc5df9dd8ad0693ee3f2c4d035c38255b366acd2e2037aded4cd")
    submitter_sig_seed = X("e30b4822947bb7468fca37d4347c950deeb27882c1e29bf2e28e7d20734ae88f")
    ctx = b"bugbounty/acme-web"
    record = X("9d1f6c0b5a7e43d28c61f4b7e2903a5dd47c1e86b90f35a2c8e7164d3fb2a950")
    policy = enc(BE64(7776000), BE64(604800), BE64(86400), record)   # W_min, W_srv, W_file
    tau_pub = 1806537600                                     # 2027-04-01T00:00:00Z
    index = 1
    r = X("27f5b79e63ff22bf2d2f1220a3e3e68112bc84a7a2e64d1938505993d3372b17")
    m = X("f454de8e2eda48487c10b1c4339caeb84e5de5194917d2b778cf253360fbe12a")
    fields = [(b"title", b"Stored XSS in profile name"),
              (b"asset", b"app.acme.example"),
              (b"weakness", b"CWE-79"),
              (b"details", b"Set display name to <img src=x onerror=alert(1)> and open /team.")]

    ek, dk = ML_KEM_768.key_derive(authority_kem_seed)
    vk_auth, _ = ML_DSA_65.key_derive(authority_sig_seed)
    vk_sub, _ = ML_DSA_65.key_derive(submitter_sig_seed)

    fp_auth = H("fingerprint", b"authority", ek, vk_auth, policy)
    fp_sub = H("fingerprint", b"submitter", vk_sub)
    genesis = H("genesis", ctx, fp_sub)                      # H_chain,0 for this (submitter, context)
    H_commit = commit(r, fields)
    ss, ct = ML_KEM_768._encaps_internal(ek, m)             # deterministic encapsulation with coins m
    assert ML_KEM_768.decaps(dk, ct) == ss
    H_ct = H("kem-ct", ct)
    key, nonce, export = hpke_schedule(ss, enc(label("hpke-info")))
    T0 = [VERSION, BE16(SUITE), ctx, fp_sub, fp_auth, H_commit, H_ct, BE64(tau_pub), BE64(index), genesis]
    H_core = H("transcript-core", *T0)
    kc = export(enc(label("key-confirm"), H_core), 32)
    T = T0 + [kc]
    T_bytes = enc(*T)
    H_tr = H("transcript", *T)
    P_hat = enc(label("payload"), BE32(len(fields)), *[x for f in fields for x in f])
    M = r + BE64(len(P_hat)) + P_hat
    M_pad = M + b"\x00" * (size_class(len(M)) - len(M))
    C = AESGCM(key).encrypt(nonce, M_pad, H_tr)
    H_art = H("artifact", H_tr, H("ciphertext", C))
    sig_len = 3309                                           # ML-DSA-65 signature size (FIPS 204)
    artifact_len = len(enc(label("artifact"), T_bytes, ct, C, b"\x00" * sig_len))
    # decryption check
    assert AESGCM(key).decrypt(nonce, C, H_tr) == M_pad

    out = dict(fp_auth=fp_auth, fp_sub=fp_sub, genesis=genesis, H_commit=H_commit, ss=ss,
               H_ct=H_ct, hpke_key=key, hpke_nonce=nonce, kc=kc, H_tr=H_tr, H_art=H_art)
    out = {k: v.hex() for k, v in out.items()}
    out.update({"|transcript|": len(T_bytes), "|C|": len(C), "|artifact|": artifact_len,
                "|M|": len(M)})
    return out

if __name__ == "__main__":
    v = run()
    if "--json" in sys.argv:
        print(json.dumps(v, indent=2))
    else:
        for k, val in v.items():
            print(f"{k:13s} {val}")
