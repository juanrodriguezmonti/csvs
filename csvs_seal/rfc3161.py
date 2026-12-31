"""RFC 3161 time stamping: request builder, client, token verifier, and a local TSA.

Tokens are interoperable with `openssl ts` in both directions (see tests). The local TSA
is a demo convenience with its own two-certificate PKI; a deployment pins a public TSA's
root instead. The time evidence here is signed with ECDSA P-256, a classical algorithm:
see paper Section 11.5 for how long such evidence remains valid.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import os
import urllib.request
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# --- OIDs -------------------------------------------------------------------------------
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TSTINFO = "1.2.840.113549.1.9.16.1.4"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SIGNING_CERT = "1.2.840.113549.1.9.16.2.12"
OID_SIGNING_CERT_V2 = "1.2.840.113549.1.9.16.2.47"
OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3"
OID_ECDSA_SHA512 = "1.2.840.10045.4.3.4"
OID_RSA = "1.2.840.113549.1.1.1"
OID_RSA_SHA256 = "1.2.840.113549.1.1.11"
OID_RSA_SHA384 = "1.2.840.113549.1.1.12"
OID_RSA_SHA512 = "1.2.840.113549.1.1.13"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
TEST_POLICY = "1.2.3.4.1"            # the policy OID used in OpenSSL's TSA examples
HASHES = {
    "2.16.840.1.101.3.4.2.1": ("sha256", hashes.SHA256),
    "2.16.840.1.101.3.4.2.2": ("sha384", hashes.SHA384),
    "2.16.840.1.101.3.4.2.3": ("sha512", hashes.SHA512),
    "1.3.14.3.2.26": ("sha1", hashes.SHA1),
}
SHA256_OID = "2.16.840.1.101.3.4.2.1"


class TimestampError(Exception):
    pass


# --- minimal DER --------------------------------------------------------------------------
def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def der_set(*items: bytes) -> bytes:
    return tlv(0x31, b"".join(sorted(items)))         # DER: SET OF sorted by encoding


def integer(n: int) -> bytes:
    if n == 0:
        return tlv(0x02, b"\x00")
    b = n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True)
    while len(b) > 1 and b[0] == 0 and b[1] < 0x80:
        b = b[1:]
    return tlv(0x02, b)


def oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, bytes(out))


def octet(b: bytes) -> bytes:
    return tlv(0x04, b)


def boolean(v: bool) -> bytes:
    return tlv(0x01, b"\xff" if v else b"\x00")


def gentime(t: dt.datetime) -> bytes:
    return tlv(0x18, t.astimezone(dt.timezone.utc).strftime("%Y%m%d%H%M%SZ").encode())


def explicit(n: int, content: bytes) -> bytes:
    return tlv(0xA0 + n, content)


def alg(dotted: str, null: bool = False) -> bytes:
    return seq(oid(dotted), tlv(0x05, b"")) if null else seq(oid(dotted))


def parse(data: bytes, i: int = 0) -> tuple[int, bytes, int, int]:
    """Return (tag, content, start_of_tlv, end_of_tlv)."""
    start = i
    if i + 2 > len(data):
        raise TimestampError("truncated DER")
    tag = data[i]
    ln = data[i + 1]
    i += 2
    if ln & 0x80:
        k = ln & 0x7F
        if k == 0 or k > 4:
            raise TimestampError("unsupported DER length")
        ln = int.from_bytes(data[i:i + k], "big")
        i += k
    if i + ln > len(data):
        raise TimestampError("truncated DER")
    return tag, data[i:i + ln], start, i + ln


def children(content: bytes) -> list[tuple[int, bytes, bytes]]:
    """Children of a constructed value as (tag, content, raw_tlv)."""
    out, i = [], 0
    while i < len(content):
        tag, c, s, e = parse(content, i)
        out.append((tag, c, content[s:e]))
        i = e
    return out


def read_oid(content: bytes) -> str:
    first = content[0]
    parts = [first // 40, first % 40]
    v = 0
    for b in content[1:]:
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def read_int(content: bytes) -> int:
    return int.from_bytes(content, "big", signed=True)


def read_time(content: bytes) -> dt.datetime:
    s = content.decode()
    if not s.endswith("Z"):
        raise TimestampError("non-UTC GeneralizedTime")
    s = s[:-1]
    frac = ""
    if "." in s:
        s, frac = s.split(".")
    t = dt.datetime.strptime(s, "%Y%m%d%H%M%S").replace(tzinfo=dt.timezone.utc)
    if frac:
        t += dt.timedelta(microseconds=int((frac + "000000")[:6]))
    return t


# --- requests -----------------------------------------------------------------------------
def make_request(data: bytes, nonce: int | None = None, cert_req: bool = True) -> bytes:
    """TimeStampReq over SHA-256(data). CSVS timestamps the 32-byte artifact digest H_art."""
    imprint = seq(alg(SHA256_OID, null=True), octet(hashlib.sha256(data).digest()))
    items = [integer(1), imprint]
    if nonce is not None:
        items.append(integer(nonce))
    if cert_req:
        items.append(boolean(True))
    return seq(*items)


def request(url: str, data: bytes, timeout: float = 30) -> bytes:
    """Ask a TSA over HTTP (RFC 3161 Section 3.4). Returns the DER TimeStampResp."""
    nonce = int.from_bytes(os.urandom(8), "big")
    req = urllib.request.Request(url, data=make_request(data, nonce), method="POST",
                                 headers={"Content-Type": "application/timestamp-query"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        resp = r.read()
    info = verify_structure(resp)
    if info["nonce"] != nonce:
        raise TimestampError("nonce mismatch")
    return resp


# --- verification -------------------------------------------------------------------------
def _token_from(resp_or_token: bytes) -> bytes:
    tag, c, _, _ = parse(resp_or_token)
    kids = children(c)
    if kids and kids[0][0] == 0x30 and len(kids) >= 1 and kids[0][1][:1] == b"\x02":
        status = read_int(children(kids[0][1])[0][1])     # PKIStatusInfo.status
        if status not in (0, 1):
            raise TimestampError(f"TSA refused (status {status})")
        if len(kids) < 2:
            raise TimestampError("no token in response")
        return kids[1][2]
    return resp_or_token                                   # already a ContentInfo


def _parse_tstinfo(der: bytes) -> dict:
    _, c, _, _ = parse(der)
    k = children(c)
    imprint = children(k[2][1])
    halg = read_oid(children(imprint[0][1])[0][1])
    info = {"policy": read_oid(k[1][1]), "hash_alg": halg, "hashed": imprint[1][1],
            "serial": read_int(k[3][1]), "time": read_time(k[4][1]), "nonce": None}
    for tag, cc, _ in k[5:]:
        if tag == 0x02:
            info["nonce"] = read_int(cc)
    return info


def verify_structure(resp_or_token: bytes) -> dict:
    """Parse the token and check its CMS signature against the certificate it names.
    Does not check the chain; see verify()."""
    token = _token_from(resp_or_token)
    _, ci, _, _ = parse(token)
    ck = children(ci)
    if read_oid(ck[0][1]) != OID_SIGNED_DATA:
        raise TimestampError("not SignedData")
    _, sd, _, _ = parse(ck[1][1])
    sdk = children(sd)
    encap = children(sdk[2][1])
    if read_oid(encap[0][1]) != OID_TSTINFO:
        raise TimestampError("not a TSTInfo")
    tst_der = children(encap[1][1])[0][1]
    certs = []
    signer_infos = None
    for tag, c, raw in sdk[3:]:
        if tag == 0xA0:
            certs = [x509.load_der_x509_certificate(r) for _, _, r in children(c)]
        elif tag == 0x31:
            signer_infos = children(c)
    if not signer_infos:
        raise TimestampError("no SignerInfo")
    si = children(signer_infos[0][1])
    sid = si[1]
    if sid[0] != 0x30:
        raise TimestampError("only IssuerAndSerialNumber signer identifiers are supported")
    serial = read_int(children(sid[1])[1][1])
    signer = next((c for c in certs if c.serial_number == serial), None)
    if signer is None:
        raise TimestampError("signer certificate not in token")
    dig_oid = read_oid(children(si[2][1])[0][1])
    if dig_oid not in HASHES or HASHES[dig_oid][0] == "sha1":
        raise TimestampError("unsupported digest")
    dig_name, dig_cls = HASHES[dig_oid]
    attrs_tag, attrs_c, attrs_raw = si[3]
    if attrs_tag != 0xA0:
        raise TimestampError("signed attributes required")
    attrs = {}
    for _, a, _ in children(attrs_c):
        ak = children(a)
        attrs[read_oid(ak[0][1])] = children(ak[1][1])[0]
    if read_oid(attrs[OID_CONTENT_TYPE][1]) != OID_TSTINFO:
        raise TimestampError("contentType attribute mismatch")
    if attrs[OID_MESSAGE_DIGEST][1] != hashlib.new(dig_name, tst_der).digest():
        raise TimestampError("messageDigest mismatch")
    cert_der = signer.public_bytes(serialization.Encoding.DER)
    if OID_SIGNING_CERT_V2 in attrs:
        ids = children(children(attrs[OID_SIGNING_CERT_V2][1])[0][1])
        first = children(ids[0][1])
        h_name = "sha256"
        if first[0][0] == 0x30:
            h_name = HASHES[read_oid(children(first[0][1])[0][1])][0]
            first = first[1:]
        if first[0][1] != hashlib.new(h_name, cert_der).digest():
            raise TimestampError("signingCertificateV2 does not match the signer")
    elif OID_SIGNING_CERT in attrs:
        ids = children(children(attrs[OID_SIGNING_CERT][1])[0][1])
        if children(ids[0][1])[0][1] != hashlib.sha1(cert_der).digest():
            raise TimestampError("signingCertificate does not match the signer")
    else:
        raise TimestampError("no ESS signing-certificate attribute")
    signed = b"\x31" + attrs_raw[1:]                     # [0] IMPLICIT -> SET for the signature
    sig_alg = read_oid(children(si[4][1])[0][1])
    sig = si[5][1]
    pk = signer.public_key()
    try:
        if isinstance(pk, ec.EllipticCurvePublicKey):
            h = {OID_ECDSA_SHA256: hashes.SHA256(), OID_ECDSA_SHA384: hashes.SHA384(),
                 OID_ECDSA_SHA512: hashes.SHA512()}.get(sig_alg, dig_cls())
            pk.verify(sig, signed, ec.ECDSA(h))
        elif isinstance(pk, rsa.RSAPublicKey):
            h = {OID_RSA_SHA256: hashes.SHA256(), OID_RSA_SHA384: hashes.SHA384(),
                 OID_RSA_SHA512: hashes.SHA512()}.get(sig_alg, dig_cls())
            pk.verify(sig, signed, padding.PKCS1v15(), h)
        else:
            raise TimestampError("unsupported TSA key type")
    except TimestampError:
        raise
    except Exception:
        raise TimestampError("token signature invalid") from None
    info = _parse_tstinfo(tst_der)
    info.update(signer=signer, certs=certs)
    return info


def verify(resp_or_token: bytes, data: bytes, root: x509.Certificate) -> dt.datetime:
    """Full verification: signature, signer EKU, chain to the pinned root, and the imprint of
    `data`. Returns the time asserted by the TSA."""
    info = verify_structure(resp_or_token)
    signer = info["signer"]
    try:
        eku = signer.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    except x509.ExtensionNotFound:
        raise TimestampError("signer has no extendedKeyUsage") from None
    if not eku.critical or list(eku.value) != [ExtendedKeyUsageOID.TIME_STAMPING]:
        raise TimestampError("signer is not a dedicated time-stamping certificate")
    cert, pool = signer, list(info["certs"]) + [root]
    for _ in range(8):
        if cert.issuer == root.subject:
            try:
                cert.verify_directly_issued_by(root)
            except Exception:
                raise TimestampError("chain does not verify to the pinned root") from None
            break
        issuer = next((c for c in pool if c.subject == cert.issuer and c is not cert), None)
        if issuer is None:
            raise TimestampError("chain does not reach the pinned root")
        try:
            cert.verify_directly_issued_by(issuer)
        except Exception:
            raise TimestampError("chain signature invalid") from None
        cert = issuer
    else:
        raise TimestampError("chain too long")
    t = info["time"]
    for c in (signer,):
        if not (c.not_valid_before_utc <= t <= c.not_valid_after_utc):
            raise TimestampError("time outside the signer certificate's validity")
    if info["hash_alg"] not in HASHES:
        raise TimestampError("unsupported imprint hash")
    name = HASHES[info["hash_alg"]][0]
    if name == "sha1" or info["hashed"] != hashlib.new(name, data).digest():
        raise TimestampError("token is not for this data")
    return t


# --- a local TSA --------------------------------------------------------------------------
class LocalTSA:
    """A small RFC 3161 TSA with its own root CA, for offline use and tests."""

    def __init__(self, directory: str | os.PathLike):
        self.dir = Path(directory)
        if (self.dir / "tsa.key").exists():
            self.key = serialization.load_pem_private_key((self.dir / "tsa.key").read_bytes(), None)
            self.cert = x509.load_pem_x509_certificate((self.dir / "tsa.pem").read_bytes())
            self.root = x509.load_pem_x509_certificate((self.dir / "root.pem").read_bytes())
        else:
            self._create()
        self._serial_file = self.dir / "serial"

    def _create(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        now = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)
        root_key = ec.generate_private_key(ec.SECP256R1())
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "csvs-seal local TSA root")])
        self.root = (x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name)
                     .public_key(root_key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(now).not_valid_after(now + dt.timedelta(days=3650))
                     .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                     .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                     .sign(root_key, hashes.SHA256()))
        self.key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "csvs-seal local TSA")])
        self.cert = (x509.CertificateBuilder().subject_name(name).issuer_name(root_name)
                     .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(now).not_valid_after(now + dt.timedelta(days=3650))
                     .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                     .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
                     .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
                     .sign(root_key, hashes.SHA256()))
        pem = serialization.Encoding.PEM
        (self.dir / "tsa.key").write_bytes(self.key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                                  serialization.NoEncryption()))
        (self.dir / "tsa.pem").write_bytes(self.cert.public_bytes(pem))
        (self.dir / "root.pem").write_bytes(self.root.public_bytes(pem))

    def _next_serial(self) -> int:
        n = int(self._serial_file.read_text()) + 1 if self._serial_file.exists() else 1
        self._serial_file.write_text(str(n))
        return n

    def respond(self, req_der: bytes, now: dt.datetime | None = None) -> bytes:
        _, c, _, _ = parse(req_der)
        k = children(c)
        imprint_raw = k[1][2]
        nonce = cert_req = None
        for tag, cc, raw in k[2:]:
            if tag == 0x02:
                nonce = read_int(cc)
            elif tag == 0x01:
                cert_req = cc != b"\x00"
        halg = read_oid(children(children(k[1][1])[0][1])[0][1])
        if halg not in HASHES or HASHES[halg][0] == "sha1":
            return seq(seq(integer(2)))                    # rejection, badAlg
        now = now or dt.datetime.now(dt.timezone.utc)
        tst_items = [integer(1), oid(TEST_POLICY), imprint_raw, integer(self._next_serial()),
                     gentime(now)]
        if nonce is not None:
            tst_items.append(integer(nonce))
        tst = seq(*tst_items)
        cert_der = self.cert.public_bytes(serialization.Encoding.DER)
        ess = seq(seq(seq(octet(hashlib.sha256(cert_der).digest()))))
        attrs = [
            seq(oid(OID_CONTENT_TYPE), der_set(oid(OID_TSTINFO))),
            seq(oid(OID_MESSAGE_DIGEST), der_set(octet(hashlib.sha256(tst).digest()))),
            seq(oid(OID_SIGNING_CERT_V2), der_set(ess)),
        ]
        signed_set = der_set(*attrs)
        sig = self.key.sign(signed_set, ec.ECDSA(hashes.SHA256()))
        issuer_der = self.cert.issuer.public_bytes()
        signer_info = seq(integer(1), seq(issuer_der, integer(self.cert.serial_number)),
                          alg(SHA256_OID, null=True), tlv(0xA0, signed_set[len(_hdr(signed_set)):]),
                          alg(OID_ECDSA_SHA256), octet(sig))
        sd_items = [integer(3), der_set(alg(SHA256_OID, null=True)),
                    seq(oid(OID_TSTINFO), explicit(0, octet(tst)))]
        if cert_req:
            sd_items.append(tlv(0xA0, cert_der))
        sd_items.append(der_set(signer_info))
        token = seq(oid(OID_SIGNED_DATA), explicit(0, seq(*sd_items)))
        return seq(seq(integer(0)), token)

    def timestamp(self, data: bytes) -> bytes:
        return self.respond(make_request(data))


def _hdr(der: bytes) -> bytes:
    """The tag-and-length header of a DER TLV."""
    _, c, s, e = parse(der)
    return der[: e - len(c)]


def serve_tsa(tsa: LocalTSA, host: str = "127.0.0.1", port: int = 0):
    """Serve a LocalTSA over HTTP (POST application/timestamp-query)."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            out = tsa.respond(body)
            self.send_response(200)
            self.send_header("Content-Type", "application/timestamp-reply")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = ThreadingHTTPServer((host, port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
