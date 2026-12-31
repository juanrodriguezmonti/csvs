"""Pure-Python ML-KEM-768 deterministic encapsulation (FIPS 203, Algorithms 14 and 17).

Used when the submitter retains its encapsulation coins m so that it can later refute a
false KEY_CONFIRM rejection (paper Remark 3), and by the judge to re-run encapsulation
from released coins. Decapsulation is always done by the native implementation. The
test suite checks that native decapsulation recovers the secret produced here.
"""
from __future__ import annotations

import hashlib

Q, N, K = 3329, 256, 3
ETA1, ETA2, DU, DV = 2, 2, 10, 4
EK_LEN = 384 * K + 32
CT_LEN = 32 * (DU * K + DV)


def _bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]


def _ntt(f: list[int]) -> list[int]:
    f = list(f)
    i, ln = 1, 128
    while ln >= 2:
        for start in range(0, 256, 2 * ln):
            z = ZETAS[i]
            i += 1
            for j in range(start, start + ln):
                t = z * f[j + ln] % Q
                f[j + ln] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        ln //= 2
    return f


def _intt(f: list[int]) -> list[int]:
    f = list(f)
    i, ln = 127, 2
    while ln <= 128:
        for start in range(0, 256, 2 * ln):
            z = ZETAS[i]
            i -= 1
            for j in range(start, start + ln):
                t = f[j]
                f[j] = (t + f[j + ln]) % Q
                f[j + ln] = z * (f[j + ln] - t) % Q
        ln *= 2
    return [x * 3303 % Q for x in f]        # 3303 = 128^-1 mod q


def _mul_ntt(a: list[int], b: list[int]) -> list[int]:
    c = [0] * 256
    for i in range(128):
        a0, a1, b0, b1 = a[2 * i], a[2 * i + 1], b[2 * i], b[2 * i + 1]
        c[2 * i] = (a0 * b0 + a1 * b1 % Q * GAMMAS[i]) % Q
        c[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return c


def _add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def _byte_encode(f: list[int], d: int) -> bytes:
    acc = nbits = 0
    out = bytearray()
    for x in f:
        acc |= x << nbits
        nbits += d
        while nbits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nbits -= 8
    return bytes(out)


def _byte_decode(b: bytes, d: int) -> list[int]:
    acc = int.from_bytes(b, "little")
    m = (1 << d) - 1
    f = [(acc >> (d * i)) & m for i in range(256)]
    return [x % Q for x in f] if d == 12 else f


def _compress(f: list[int], d: int) -> list[int]:
    return [((x << d) + Q // 2) // Q % (1 << d) for x in f]


def _decompress(f: list[int], d: int) -> list[int]:
    return [(x * Q + (1 << (d - 1))) >> d for x in f]


def _sample_ntt(seed: bytes) -> list[int]:
    xof = hashlib.shake_128(seed)
    need, buf_len = 256, 840
    while True:
        buf = xof.digest(buf_len)
        a, i = [], 0
        while len(a) < need and i + 3 <= len(buf):
            c0, c1, c2 = buf[i], buf[i + 1], buf[i + 2]
            d1 = c0 + 256 * (c1 % 16)
            d2 = c1 // 16 + 16 * c2
            if d1 < Q:
                a.append(d1)
            if d2 < Q and len(a) < need:
                a.append(d2)
            i += 3
        if len(a) == need:
            return a
        buf_len *= 2


def _cbd(b: bytes, eta: int) -> list[int]:
    bits = int.from_bytes(b, "little")
    f = []
    for i in range(256):
        x = sum((bits >> (2 * i * eta + j)) & 1 for j in range(eta))
        y = sum((bits >> (2 * i * eta + eta + j)) & 1 for j in range(eta))
        f.append((x - y) % Q)
    return f


def _prf(eta: int, s: bytes, n: int) -> bytes:
    return hashlib.shake_256(s + bytes([n])).digest(64 * eta)


def check_ek(ek: bytes) -> None:
    """FIPS 203 Section 7.2 encapsulation-key checks (type and modulus)."""
    if len(ek) != EK_LEN:
        raise ValueError("bad ML-KEM-768 encapsulation key length")
    for i in range(K):
        chunk = ek[384 * i:384 * (i + 1)]
        if _byte_encode(_byte_decode(chunk, 12), 12) != chunk:
            raise ValueError("ML-KEM-768 encapsulation key fails the modulus check")


def _kpke_encrypt(ek: bytes, m: bytes, r: bytes) -> bytes:
    t_hat = [_byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(K)]
    rho = ek[384 * K:]
    a_hat = [[_sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]
    n = 0
    y = []
    for _ in range(K):
        y.append(_cbd(_prf(ETA1, r, n), ETA1))
        n += 1
    e1 = []
    for _ in range(K):
        e1.append(_cbd(_prf(ETA2, r, n), ETA2))
        n += 1
    e2 = _cbd(_prf(ETA2, r, n), ETA2)
    y_hat = [_ntt(p) for p in y]
    u = []
    for i in range(K):
        acc = [0] * 256
        for j in range(K):
            acc = _add(acc, _mul_ntt(a_hat[j][i], y_hat[j]))
        u.append(_add(_intt(acc), e1[i]))
    mu = _decompress(_byte_decode(m, 1), 1)
    acc = [0] * 256
    for j in range(K):
        acc = _add(acc, _mul_ntt(t_hat[j], y_hat[j]))
    v = _add(_add(_intt(acc), e2), mu)
    c1 = b"".join(_byte_encode(_compress(p, DU), DU) for p in u)
    c2 = _byte_encode(_compress(v, DV), DV)
    return c1 + c2


def encaps_internal(ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """ML-KEM.Encaps_internal(ek, m) -> (shared secret, ciphertext)."""
    if len(m) != 32:
        raise ValueError("coins are 32 bytes")
    check_ek(ek)
    g = hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest()
    k, r = g[:32], g[32:]
    return k, _kpke_encrypt(ek, m, r)
