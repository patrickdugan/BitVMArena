"""Independent pure-Python NIST FIPS 204 (ML-DSA-44) & FIPS 205 (SLH-DSA-SHA2-128f/s) verifier.

Maintained independently inside BitVMArena (zero imports from EspressoVM, zero
external dependencies — Python stdlib `hashlib` + `hmac` only) so BitVMArena
independently cryptographically verifies PQ BFT reservation certificates,
equivocation fraud proofs, and epoch handover certificates using ONLY public keys.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac


# ===========================================================================
# 1. Independent FIPS 204 ML-DSA-44 Verification (k=4, l=4, tau=39, d=13)
# ===========================================================================

_Q = 8380417
_N = 256
_D = 13
_K = 4
_L = 4
_TAU = 39
_BETA = 78
_GAMMA1 = 1 << 17
_GAMMA2 = (_Q - 1) // 88
_OMEGA = 80
_CTILDE_BYTES = 32
_INV_256 = pow(_N, _Q - 2, _Q)

ML_DSA_44_PK_BYTES = 1312
ML_DSA_44_SIG_BYTES = 2420


def _bitrev8(x: int) -> int:
    r = 0
    for _ in range(8):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


_ZETAS: tuple[int, ...] = tuple(pow(1753, _bitrev8(i), _Q) for i in range(_N))


def _ntt(poly: list[int]) -> list[int]:
    w = [c % _Q for c in poly]
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < _N:
            m += 1
            z = _ZETAS[m]
            for j in range(start, start + length):
                t = (z * w[j + length]) % _Q
                u = w[j]
                w[j] = (u + t) % _Q
                w[j + length] = (u - t) % _Q
            start += 2 * length
        length >>= 1
    return w


def _inv_ntt(poly: list[int]) -> list[int]:
    w = [c % _Q for c in poly]
    m = 256
    length = 1
    while length < _N:
        start = 0
        while start < _N:
            m -= 1
            z = (_Q - _ZETAS[m]) % _Q
            for j in range(start, start + length):
                u = w[j]
                v = w[j + length]
                w[j] = (u + v) % _Q
                w[j + length] = (z * ((u - v) % _Q)) % _Q
            start += 2 * length
        length <<= 1
    return [(c * _INV_256) % _Q for c in w]


def _bit_unpack_u(data: bytes, bits: int) -> list[int]:
    buf = 0
    nbits = 0
    pos = 0
    mask = (1 << bits) - 1
    out: list[int] = []
    for _ in range(_N):
        while nbits < bits:
            buf |= data[pos] << nbits
            pos += 1
            nbits += 8
        out.append(buf & mask)
        buf >>= bits
        nbits -= bits
    return out


def _bit_pack_u(poly: list[int], bits: int) -> bytes:
    buf = 0
    nbits = 0
    out = bytearray()
    mask = (1 << bits) - 1
    for c in poly:
        buf |= (c & mask) << nbits
        nbits += bits
        while nbits >= 8:
            out.append(buf & 0xFF)
            buf >>= 8
            nbits -= 8
    return bytes(out)


def _centered(c: int) -> int:
    c %= _Q
    return c - _Q if c > (_Q - 1) // 2 else c


def _use_hint(h: int, r: int) -> int:
    r %= _Q
    alpha = 2 * _GAMMA2
    r0 = r % alpha
    if r0 > (alpha >> 1):
        r0 -= alpha
    if r - r0 == _Q - 1:
        r1, r0 = 0, r0 - 1
    else:
        r1 = (r - r0) // alpha
    m = (_Q - 1) // alpha
    if h == 1:
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


def _rej_ntt(seed: bytes) -> list[int]:
    stream = hashlib.shake_128(seed).digest(1024)
    out: list[int] = []
    pos = 0
    while len(out) < _N:
        if pos + 3 > len(stream):
            stream = hashlib.shake_128(seed).digest(len(stream) + 512)
        val = stream[pos] | (stream[pos + 1] << 8) | ((stream[pos + 2] & 0x7F) << 16)
        pos += 3
        if val < _Q:
            out.append(val)
    return out


def _sample_in_ball(ctilde: bytes) -> list[int]:
    stream = hashlib.shake_256(ctilde).digest(256)
    sign_bits = int.from_bytes(stream[:8], "little")
    pos = 8
    c = [0] * _N
    for i in range(_N - _TAU, _N):
        while True:
            if pos >= len(stream):
                stream = hashlib.shake_256(ctilde).digest(len(stream) + 128)
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = (_Q - 1) if (sign_bits & 1) else 1
        sign_bits >>= 1
    return c


def _hint_unpack(y: bytes) -> list[list[int]] | None:
    if len(y) != _OMEGA + _K:
        return None
    h = [[0] * _N for _ in range(_K)]
    idx = 0
    for i in range(_K):
        lim = y[_OMEGA + i]
        if lim < idx or lim > _OMEGA:
            return None
        first = idx
        while idx < lim:
            if idx > first and y[idx] <= y[idx - 1]:
                return None
            h[i][y[idx]] = 1
            idx += 1
    for j in range(idx, _OMEGA):
        if y[j] != 0:
            return None
    return h


def independent_ml_dsa_44_verify(pk_hex: str, msg: bytes, sig_hex: str, ctx: bytes = b"") -> bool:
    try:
        pk = bytes.fromhex(pk_hex)
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    if len(ctx) > 255 or len(pk) != ML_DSA_44_PK_BYTES or len(sig) != ML_DSA_44_SIG_BYTES:
        return False
    ctilde = sig[:_CTILDE_BYTES]
    off = _CTILDE_BYTES
    z: list[list[int]] = []
    for _ in range(_L):
        z.append([(_GAMMA1 - v) % _Q for v in _bit_unpack_u(sig[off : off + 576], 18)])
        off += 576
    h = _hint_unpack(sig[off:])
    if h is None:
        return False
    if max(abs(_centered(c)) for p in z for c in p) >= _GAMMA1 - _BETA:
        return False
    rho = pk[:32]
    t1 = [_bit_unpack_u(pk[32 + i * 320 : 32 + (i + 1) * 320], 10) for i in range(_K)]
    m_prime = bytes([0, len(ctx)]) + ctx + msg
    tr = hashlib.shake_256(pk).digest(64)
    mu = hashlib.shake_256(tr + m_prime).digest(64)
    a_hat = [[_rej_ntt(rho + bytes([s, r])) for s in range(_L)] for r in range(_K)]
    c_hat = _ntt(_sample_in_ball(ctilde))
    z_hat = [_ntt(p) for p in z]
    w1_prime: list[list[int]] = []
    for i in range(_K):
        acc = [0] * _N
        for a_ij, z_j in zip(a_hat[i], z_hat):
            acc = [(x + (u * v) % _Q) % _Q for x, u, v in zip(acc, a_ij, z_j)]
        t1_hat = _ntt([(c << _D) % _Q for c in t1[i]])
        diff = [(x - (u * v) % _Q) % _Q for x, u, v in zip(acc, c_hat, t1_hat)]
        w_approx = _inv_ntt(diff)
        w1_prime.append([_use_hint(h[i][j], w_approx[j]) for j in range(_N)])
    w1_enc = b"".join(_bit_pack_u(p, 6) for p in w1_prime)
    ctilde_prime = hashlib.shake_256(mu + w1_enc).digest(_CTILDE_BYTES)
    return hmac.compare_digest(ctilde, ctilde_prime)


# ===========================================================================
# 2. Independent FIPS 205 SLH-DSA-SHA2-128f & 128s Verification
# ===========================================================================

@dataclass(frozen=True)
class _SlhP:
    n: int
    h: int
    d: int
    hp: int
    a: int
    k: int
    m: int
    sig_bytes: int


_SLH_128F = _SlhP(n=16, h=66, d=22, hp=3, a=6, k=33, m=34, sig_bytes=17088)
_SLH_128S = _SlhP(n=16, h=63, d=7, hp=9, a=12, k=14, m=30, sig_bytes=7856)


def _adrs_c(b: bytearray) -> bytes:
    return bytes(b[3:4] + b[8:16] + b[19:20] + b[20:32])


def _th(pk_pad: bytes, b: bytearray, payload: bytes, n: int) -> bytes:
    return hashlib.sha256(pk_pad + _adrs_c(b) + payload).digest()[:n]


def _mgf1(seed: bytes, length: int) -> bytes:
    out = bytearray()
    c = 0
    while len(out) < length:
        out.extend(hashlib.sha256(seed + c.to_bytes(4, "big")).digest())
        c += 1
    return bytes(out[:length])


def _base_2b(x: bytes, bits_per: int, count: int) -> list[int]:
    inp = 0
    bits = 0
    tot = 0
    mask = (1 << bits_per) - 1
    out: list[int] = []
    for _ in range(count):
        while bits < bits_per:
            tot = (tot << 8) | x[inp]
            inp += 1
            bits += 8
        bits -= bits_per
        out.append((tot >> bits) & mask)
    return out


def independent_slh_dsa_verify(scheme: str, pk_hex: str, msg: bytes, sig_hex: str, ctx: bytes = b"") -> bool:
    p = _SLH_128F if scheme == "SLH-DSA-SHA2-128f" else (_SLH_128S if scheme == "SLH-DSA-SHA2-128s" else None)
    if p is None:
        return False
    try:
        pk = bytes.fromhex(pk_hex)
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    if len(ctx) > 255 or len(pk) != 2 * p.n or len(sig) != p.sig_bytes:
        return False
    n = p.n
    pk_seed, pk_root = pk[:n], pk[n : 2 * n]
    pk_pad = pk_seed + b"\x00" * (64 - n)
    m_prime = bytes([0, len(ctx)]) + ctx + msg
    r = sig[:n]
    fors_size = p.k * (1 + p.a) * n
    sig_fors = sig[n : n + fors_size]
    sig_ht = sig[n + fors_size :]

    inner = hashlib.sha256(r + pk_seed + pk_root + m_prime).digest()
    digest = _mgf1(r + pk_seed + inner, p.m)
    ka_b = (p.k * p.a + 7) // 8
    tr_b = (p.h - p.hp + 7) // 8
    lf_b = (p.hp + 7) // 8
    md = digest[:ka_b]
    idx_tree = int.from_bytes(digest[ka_b : ka_b + tr_b], "big") & ((1 << (p.h - p.hp)) - 1)
    idx_leaf = int.from_bytes(digest[ka_b + tr_b : ka_b + tr_b + lf_b], "big") & ((1 << p.hp) - 1)

    # FORS pk from sig
    indices = _base_2b(md, p.a, p.k)
    roots: list[bytes] = []
    stride = (1 + p.a) * n
    for i, idx in enumerate(indices):
        chunk = sig_fors[i * stride : (i + 1) * stride]
        adrs = bytearray(32)
        adrs[4:16] = idx_tree.to_bytes(12, "big")
        adrs[16:20] = (3).to_bytes(4, "big")
        adrs[20:24] = idx_leaf.to_bytes(4, "big")
        ti = (i << p.a) + idx
        adrs[24:28] = (0).to_bytes(4, "big")
        adrs[28:32] = ti.to_bytes(4, "big")
        node = _th(pk_pad, adrs, chunk[:n], n)
        for j in range(p.a):
            auth_j = chunk[(1 + j) * n : (2 + j) * n]
            ti >>= 1
            adrs[24:28] = (j + 1).to_bytes(4, "big")
            adrs[28:32] = ti.to_bytes(4, "big")
            node = _th(pk_pad, adrs, (node + auth_j) if ((idx >> j) & 1 == 0) else (auth_j + node), n)
        roots.append(node)
    fpk_adrs = bytearray(32)
    fpk_adrs[4:16] = idx_tree.to_bytes(12, "big")
    fpk_adrs[16:20] = (4).to_bytes(4, "big")
    fpk_adrs[20:24] = idx_leaf.to_bytes(4, "big")
    node = _th(pk_pad, fpk_adrs, b"".join(roots), n)

    # Hypertree verify
    wots_len = 35
    wots_size = wots_len * n
    xmss_size = (wots_len + p.hp) * n
    cur_tree, cur_leaf = idx_tree, idx_leaf
    for layer in range(p.d):
        s_layer = sig_ht[layer * xmss_size : (layer + 1) * xmss_size]
        digits = _base_2b(node, 4, 32)
        csum = sum(15 - d for d in digits) << 4
        digits = digits + _base_2b(csum.to_bytes(2, "big"), 4, 3)
        w_parts: list[bytes] = []
        w_adrs = bytearray(32)
        w_adrs[0:4] = layer.to_bytes(4, "big")
        w_adrs[4:16] = cur_tree.to_bytes(12, "big")
        w_adrs[16:20] = (0).to_bytes(4, "big")
        w_adrs[20:24] = cur_leaf.to_bytes(4, "big")
        for ci, d_i in enumerate(digits):
            w_adrs[24:28] = ci.to_bytes(4, "big")
            tmp = s_layer[ci * n : (ci + 1) * n]
            for st in range(d_i, 15):
                w_adrs[28:32] = st.to_bytes(4, "big")
                tmp = _th(pk_pad, w_adrs, tmp, n)
            w_parts.append(tmp)
        wpk_adrs = bytearray(32)
        wpk_adrs[0:4] = layer.to_bytes(4, "big")
        wpk_adrs[4:16] = cur_tree.to_bytes(12, "big")
        wpk_adrs[16:20] = (1).to_bytes(4, "big")
        wpk_adrs[20:24] = cur_leaf.to_bytes(4, "big")
        node = _th(pk_pad, wpk_adrs, b"".join(w_parts), n)

        t_adrs = bytearray(32)
        t_adrs[0:4] = layer.to_bytes(4, "big")
        t_adrs[4:16] = cur_tree.to_bytes(12, "big")
        t_adrs[16:20] = (2).to_bytes(4, "big")
        ti = cur_leaf
        for k in range(p.hp):
            auth_k = s_layer[wots_size + k * n : wots_size + (k + 1) * n]
            ti >>= 1
            t_adrs[24:28] = (k + 1).to_bytes(4, "big")
            t_adrs[28:32] = ti.to_bytes(4, "big")
            node = _th(pk_pad, t_adrs, (node + auth_k) if ((cur_leaf >> k) & 1 == 0) else (auth_k + node), n)
        cur_leaf = cur_tree & ((1 << p.hp) - 1)
        cur_tree >>= p.hp
    return hmac.compare_digest(node, pk_root)
