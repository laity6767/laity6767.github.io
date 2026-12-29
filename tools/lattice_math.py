#!/usr/bin/env python3
"""lattice_math - gmpy2-accelerated exact lattice & number-theory helper for CTF Crypto.

Provides both Python API and JSON CLI:
  lll         Reduce an integer basis matrix (--matrix '[[...],[...]]')
  cvp         Babai nearest-plane CVP (--matrix '...' --target '[...]')
  wiener      RSA small-d Wiener attack (--e E --n N)
  common-mod  RSA common modulus attack (--n N --e1 E1 --c1 C1 --e2 E2 --c2 C2)
  hastad      RSA Hastad broadcast attack (--e E --pairs '[[n1,c1],[n2,c2],...]')
  fermat      RSA Fermat factorization (--n N [--steps 200000])
  crt         Chinese Remainder Theorem (--pairs '[[r1,m1],[r2,m2],...]')
  bsgs        Baby-step Giant-step discrete log (--g G --h H --p P [--order Q])
  knapsack        CJLOSS LLL subset-sum solver (--weights '[...]' --target S)
  coppersmith     Univariate small-roots solver (--coeffs '[a0,a1,...,ad]' --n N --x X [--m 3] [--t 1])
  known-factor    Coppersmith known-partial-factor RSA solver (high prefix or low suffix)
  lcg-crack       Recover LCG (m, a, c) from consecutive states and predict next/prev states
  gf-solve        Exact Gauss-Jordan linear system solver & nullspace over GF(p)
  berlekamp-welch Recover polynomial deg < k from noisy evaluations over GF(p)
  ortho-hss       Nguyen-Stern orthogonal lattice Hidden Subset Sum solver
  ecc-solve       ECC/SM2 nonce reuse, Smart anomalous curve (#E=p), Pohlig-Hellman DLP
  hnp-solve       Kannan-embedding Hidden Number Problem / biased-nonce ECDSA recovery
  bm-lfsr         Exact GF(p) Berlekamp-Massey LFSR recovery and prediction
  franklin-reiter Franklin-Reiter related-message RSA attack over Z_N[x]
  cpa-aes         Vectorized NumPy Round-1 AES-128 S-box HW CPA side-channel attack
  mt19937         Untemper MT19937 or clone Python random state from >=624 outputs
  lwe-solve       Primal Kannan-embedding LLL solver for small-noise LWE
  pollard-p1      Pollard p-1 factorization (Stage 1/2) for smooth p-1 moduli
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from fractions import Fraction
from pathlib import Path

try:
    import gmpy2  # type: ignore

    _HAS_GMPY2 = True
    _mpz = gmpy2.mpz
    _mpq = gmpy2.mpq
except Exception:
    _HAS_GMPY2 = False
    _mpz = int
    _mpq = Fraction


def _nearest_int(q) -> int:
    if _HAS_GMPY2:
        num = gmpy2.numer(q)
        den = gmpy2.denom(q)
        # Round half away/up consistently
        if num >= 0:
            return int((2 * num + den) // (2 * den))
        return -int((2 * (-num) + den) // (2 * den))
    return round(q)


def _dot(u: list, v: list):
    s = _mpz(0)
    for a, b in zip(u, v):
        s += a * b
    return s


def _compute_gs(b: list[list], mu: list[list], B_norm: list) -> None:
    m = len(b)
    for i in range(m):
        for j in range(i):
            if B_norm[j] == 0:
                mu[i][j] = _mpq(0)
            else:
                num = _mpq(_dot(b[i], b[j]))
                for l in range(j):
                    num -= mu[j][l] * mu[i][l] * B_norm[l]
                mu[i][j] = num / B_norm[j]
        norm = _mpq(_dot(b[i], b[i]))
        for j in range(i):
            norm -= mu[i][j] * mu[i][j] * B_norm[j]
        B_norm[i] = norm


def lll_reduce(basis: list[list[int]], delta_num: int = 3, delta_den: int = 4) -> list[list[int]]:
    """Exact rational Gram-Schmidt LLL reduction on integer row vectors."""
    if not basis:
        return []
    m = len(basis)
    n = len(basis[0])
    if n == 0 or m == 1:
        return [[int(x) for x in row] for row in basis]

    b = [[_mpz(x) for x in row] for row in basis]
    mu = [[_mpq(0) for _ in range(m)] for _ in range(m)]
    B_norm = [_mpq(0) for _ in range(m)]
    _compute_gs(b, mu, B_norm)

    delta = _mpq(delta_num, delta_den)
    k = 1
    while k < m:
        # Size-reduce b[k] against b[k-1] first, then remaining j < k-1
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > _mpq(1, 2):
                q_int = _nearest_int(mu[k][j])
                if q_int != 0:
                    q_mpz = _mpz(q_int)
                    bk = b[k]
                    bj = b[j]
                    for col in range(n):
                        bk[col] -= q_mpz * bj[col]
                    for l in range(j):
                        mu[k][l] -= q_int * mu[j][l]
                    mu[k][j] -= q_int

        # Lovasz condition
        rhs = (delta - mu[k][k - 1] * mu[k][k - 1]) * B_norm[k - 1]
        if B_norm[k] < rhs:
            mu_old = mu[k][k - 1]
            B_new = B_norm[k] + mu_old * mu_old * B_norm[k - 1]
            b[k], b[k - 1] = b[k - 1], b[k]
            if B_new == 0:
                _compute_gs(b, mu, B_norm)
            else:
                mu[k][k - 1] = mu_old * B_norm[k - 1] / B_new
                B_norm[k] = B_norm[k - 1] * B_norm[k] / B_new
                B_norm[k - 1] = B_new
                for j in range(k - 1):
                    mu[k - 1][j], mu[k][j] = mu[k][j], mu[k - 1][j]
                for i in range(k + 1, m):
                    t = mu[i][k]
                    mu[i][k] = mu[i][k - 1] - mu_old * t
                    mu[i][k - 1] = t + mu[k][k - 1] * mu[i][k]
            k = max(k - 1, 1)
        else:
            k += 1

    return [[int(x) for x in row] for row in b]


def babai_cvp(basis: list[list[int]], target: list[int]) -> list[int]:
    """Babai nearest-plane algorithm after LLL reduction."""
    red = lll_reduce(basis)
    if not red:
        return []
    m = len(red)
    n = len(red[0])
    b = [[_mpz(x) for x in row] for row in red]
    mu = [[_mpq(0) for _ in range(m)] for _ in range(m)]
    B_norm = [_mpq(0) for _ in range(m)]
    _compute_gs(b, mu, B_norm)

    # Compute Gram-Schmidt vectors b_star
    b_star: list[list] = []
    for i in range(m):
        v = [_mpq(x) for x in b[i]]
        for j in range(i):
            c = mu[i][j]
            if c != 0:
                bsj = b_star[j]
                for col in range(n):
                    v[col] -= c * bsj[col]
        b_star.append(v)

    w = [_mpq(x) for x in target]
    for i in range(m - 1, -1, -1):
        if B_norm[i] == 0:
            continue
        num = _mpq(0)
        for col in range(n):
            num += w[col] * b_star[i][col]
        c = _nearest_int(num / B_norm[i])
        if c != 0:
            for col in range(n):
                w[col] -= c * b[i][col]

    return [int(target[col] - int(w[col])) for col in range(n)]


def _isqrt(n: int) -> int:
    if _HAS_GMPY2:
        r, _ = gmpy2.isqrt_rem(_mpz(n))
        return int(r)
    return math.isqrt(n)


def _iroot(n: int, k: int) -> tuple[int, bool]:
    if _HAS_GMPY2:
        r, exact = gmpy2.iroot(_mpz(n), k)
        return int(r), bool(exact)
    if n < 0:
        raise ValueError("negative integer root not supported")
    lo, hi = 0, 1 << ((n.bit_length() + k - 1) // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo, (lo ** k == n)


def wiener_attack(e: int, n: int) -> dict | None:
    """Recover small private exponent d via continued fractions of e/n."""
    # Continued fraction expansion of e / n
    a, b = e, n
    cf: list[int] = []
    while b:
        q, r = divmod(a, b)
        cf.append(q)
        a, b = b, r

    h0, h1 = 0, 1
    k0, k1 = 1, 0
    for q in cf:
        h2 = q * h1 + h0
        k2 = q * k1 + k0
        h0, h1 = h1, h2
        k0, k1 = k1, k2
        k, d = h1, k1
        if k == 0 or d <= 1:
            continue
        ed_1 = e * d - 1
        if ed_1 % k != 0:
            continue
        phi = ed_1 // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc >= 0:
            sq = _isqrt(disc)
            if sq * sq == disc and (s + sq) % 2 == 0:
                p = (s + sq) // 2
                q_val = (s - sq) // 2
                if p * q_val == n and p > 1 and q_val > 1:
                    return {"d": int(d), "p": int(p), "q": int(q_val)}
    return None


def common_modulus_attack(n: int, e1: int, c1: int, e2: int, c2: int) -> int:
    """Recover m given (n, e1, c1, e2, c2) with gcd(e1, e2) == 1."""
    # Extended GCD
    old_r, r = e1, e2
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    if old_r != 1:
        raise ValueError(f"gcd(e1, e2) = {old_r} != 1")
    s1, s2 = old_s, old_t
    p1 = pow(c1, s1, n) if s1 >= 0 else pow(pow(c1, -1, n), -s1, n)
    p2 = pow(c2, s2, n) if s2 >= 0 else pow(pow(c2, -1, n), -s2, n)
    return int((_mpz(p1) * _mpz(p2)) % _mpz(n))


def crt(pairs: list[tuple[int, int]]) -> tuple[int, int]:
    """Chinese Remainder Theorem for [(r_i, m_i), ...]. Returns (x, M)."""
    x = _mpz(0)
    M = _mpz(1)
    for r_i, m_i in pairs:
        r_m = _mpz(r_i) % _mpz(m_i)
        m_m = _mpz(m_i)
        g = math.gcd(int(M), int(m_m))
        if (int(r_m) - int(x)) % g != 0:
            raise ValueError("CRT system has no solution")
        m1 = M // g
        m2 = m_m // g
        inv = pow(int(m1), -1, int(m2))
        k = ((r_m - x) // g * inv) % m2
        x = (x + k * M) % (m1 * m2 * g)
        M = m1 * m2 * g
    return int(x), int(M)


def fermat_factor(n: int, max_steps: int = 200_000) -> tuple[int, int] | None:
    """Factor n = p*q when |p - q| is small."""
    if n % 2 == 0:
        return 2, n // 2
    a = _isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = _isqrt(b2)
        if b * b == b2:
            return int(a - b), int(a + b)
        a += 1
    return None


def hastad_broadcast(e: int, pairs: list[tuple[int, int]]) -> int:
    """Hastad broadcast attack given e and [(n_i, c_i), ...] with len >= e."""
    crt_pairs = [(c, n) for n, c in pairs]
    c_combined, _ = crt(crt_pairs)
    m, exact = _iroot(c_combined, e)
    if not exact:
        raise ValueError("Combined ciphertext is not an exact e-th power (need more moduli or padded plaintext)")
    return int(m)


def bsgs(g: int, h: int, p: int, order: int | None = None, max_steps: int = 1 << 20) -> int | None:
    """Baby-step Giant-step discrete logarithm g^x == h (mod p)."""
    ord_g = order if order is not None else p - 1
    m = _isqrt(ord_g) + 1
    if m > max_steps:
        raise ValueError(f"step count {m} exceeds max_steps={max_steps}")
    table: dict[int, int] = {}
    cur = 1
    for j in range(m):
        if cur not in table:
            table[cur] = j
        cur = (cur * g) % p
    inv_gm = pow(pow(g, m, p), -1, p)
    gamma = h % p
    for i in range(m):
        if gamma in table:
            ans = i * m + table[gamma]
            if pow(g, ans, p) == h % p:
                return int(ans)
        gamma = (gamma * inv_gm) % p
    return None


def solve_knapsack(weights: list[int], target: int) -> list[int] | None:
    """Solve 0/1 subset-sum via CJLOSS improved density lattice + LLL."""
    n = len(weights)
    if n == 0:
        return [] if target == 0 else None
    N = max(1, math.isqrt(n) // 2 + 1)
    # Build (n+1) x (n+1) CJLOSS matrix:
    # rows 0..n-1: [0..2..0 | 2*N*w_i]
    # row n:       [1..1..1 | 2*N*target]
    basis: list[list[int]] = []
    for i in range(n):
        row = [0] * (n + 1)
        row[i] = 2
        row[n] = 2 * N * weights[i]
        basis.append(row)
    last = [1] * (n + 1)
    last[n] = 2 * N * target
    basis.append(last)

    red = lll_reduce(basis)
    for row in red:
        if row[n] != 0:
            continue
        # Candidate bits: either (row[i] + 1) // 2 or (1 - row[i]) // 2
        for sign in (1, -1):
            bits = []
            ok = True
            for i in range(n):
                val = sign * row[i]
                if val == 1:
                    bits.append(0)
                elif val == -1:
                    bits.append(1)
                else:
                    ok = False
                    break
            if ok and sum(b * w for b, w in zip(bits, weights)) == target:
                return bits
    return None


def _poly_mul(a: list[int], b: list[int]) -> list[int]:
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x == 0:
            continue
        for j, y in enumerate(b):
            out[i + j] += x * y
    return out


def _poly_pow(a: list[int], k: int) -> list[int]:
    res = [1]
    base = list(a)
    while k > 0:
        if k & 1:
            res = _poly_mul(res, base)
        k >>= 1
        if k:
            base = _poly_mul(base, base)
    return res



def _eval_poly_mod(coeffs_asc: list[int], x: int, N: int) -> int:
    acc = 0
    for c in reversed(coeffs_asc):
        acc = (acc * x + c) % N
    return acc


def _int_roots_of_poly(coeffs_asc: list[int], X: int) -> list[int]:
    """Find integer roots |r| <= X of integer polynomial sum(coeffs_asc[k]*x^k) == 0."""
    while len(coeffs_asc) > 1 and coeffs_asc[-1] == 0:
        coeffs_asc = coeffs_asc[:-1]
    if not coeffs_asc or (len(coeffs_asc) == 1 and coeffs_asc[0] != 0):
        return []
    if len(coeffs_asc) == 1:
        return []

    roots: set[int] = set()
    try:
        import sympy as sp  # type: ignore

        x_sym = sp.Symbol("x")
        poly = sp.Poly(list(reversed(coeffs_asc)), x_sym, domain=sp.ZZ)
        for r in poly.ground_roots().keys():
            ri = int(r)
            if abs(ri) <= X:
                roots.add(ri)
        return sorted(roots)
    except Exception:
        pass

    # Pure Python rational root theorem fallback for constant term factors or small X
    if coeffs_asc[0] == 0:
        roots.add(0)
        sub = _int_roots_of_poly(coeffs_asc[1:], X)
        roots.update(sub)
        return sorted(roots)
    if X <= 10000:
        for r in range(-X, X + 1):
            acc = 0
            for c in reversed(coeffs_asc):
                acc = acc * r + c
            if acc == 0:
                roots.add(r)
    return sorted(roots)


def small_roots_univariate(
    coeffs_asc: list[int], N: int, X: int, m: int = 3, t: int = 1
) -> dict:
    """Howgrave-Graham / Coppersmith univariate small-roots solver mod N for |x| <= X."""
    coeffs = [c % N for c in coeffs_asc]
    while len(coeffs) > 1 and coeffs[-1] == 0:
        coeffs.pop()
    d = len(coeffs) - 1
    if d < 1:
        raise ValueError("polynomial degree must be >= 1")

    lc = coeffs[-1]
    g = math.gcd(lc, N)
    if 1 < g < N:
        return {"roots": [], "factor": int(g), "note": "leading coeff shares non-trivial factor with N"}
    if g != 1:
        raise ValueError("leading coeff not invertible mod N")
    inv_lc = pow(lc, -1, N)
    f = [(c * inv_lc) % N for c in coeffs]

    dim = d * m + t
    basis: list[list[int]] = []

    def add_poly(p_coeffs: list[int], scale_pow: int) -> None:
        n_pow = N ** scale_pow
        row = [0] * dim
        xp = 1
        for k in range(dim):
            ck = p_coeffs[k] if k < len(p_coeffs) else 0
            row[k] = ck * n_pow * xp
            xp *= X
        basis.append(row)

    for i in range(m):
        fi = _poly_pow(f, i)
        for j in range(d):
            shifted = [0] * j + fi
            add_poly(shifted, m - i)
    fm = _poly_pow(f, m)
    for j in range(t):
        shifted = [0] * j + fm
        add_poly(shifted, 0)

    red = lll_reduce(basis)
    found: set[int] = set()
    for row in red[: min(6, len(red))]:
        if not any(row):
            continue
        p_int: list[int] = []
        xp = 1
        ok = True
        for k in range(dim):
            if row[k] % xp != 0:
                ok = False
                break
            p_int.append(row[k] // xp)
            xp *= X
        if not ok:
            continue
        for r in _int_roots_of_poly(p_int, X):
            if _eval_poly_mod(coeffs_asc, r, N) == 0:
                found.add(int(r))

    return {"roots": sorted(found), "dim": dim, "m": m, "t": t}


def coppersmith_known_factor(
    n: int,
    unknown_bits: int,
    prefix: int | None = None,
    suffix: int | None = None,
    known_low_bits: int | None = None,
    m: int = 4,
    t: int = 4,
    e: int | None = None,
    c: int | None = None,
) -> dict:
    """Howgrave-Graham / Coppersmith known-partial-factor RSA solver (high prefix or low suffix).

    High-bits mode: q = (prefix << unknown_bits) | x,  0 <= x < 2**unknown_bits.
    Low-bits mode:  q = suffix + (x << known_low_bits), 0 <= x < 2**unknown_bits.
    """
    if unknown_bits < 1:
        raise ValueError("unknown_bits must be >= 1")
    if (prefix is None) == (suffix is None):
        raise ValueError("provide exactly one of prefix or suffix")
    if m < 1 or t < 1:
        raise ValueError("m and t must be >= 1")

    mode = "prefix" if prefix is not None else "suffix"
    X = 1 << unknown_bits
    if mode == "prefix":
        assert prefix is not None
        constant = prefix << unknown_bits
        factor_bits_est = constant.bit_length()
        shift = 1
        cand_fn = lambda r: constant + r
    else:
        assert suffix is not None
        if known_low_bits is None or known_low_bits < 1:
            raise ValueError("known_low_bits must be >= 1 when suffix is provided")
        shift = 1 << known_low_bits
        g = math.gcd(shift, n)
        if 1 < g < n:
            p_other = n // g
            out_triv: dict = {
                "found": True,
                "mode": mode,
                "factor": int(g),
                "other_factor": int(p_other),
                "root": 0,
                "stage": "gcd",
            }
            return out_triv
        if g != 1:
            raise ValueError("2**known_low_bits is not invertible mod n")
        inv_shift = pow(shift, -1, n)
        constant = (suffix * inv_shift) % n
        factor_bits_est = known_low_bits + unknown_bits
        cand_fn = lambda r: suffix + r * shift

    n_bits = n.bit_length()
    beta = factor_bits_est / max(1, n_bits)
    bound_bits = round((beta ** 2) * n_bits, 2)
    dim = m + t

    basis: list[list[int]] = []
    for i in range(m):
        n_pow = n ** (m - i)
        row = [0] * dim
        for j in range(i + 1):
            row[j] = math.comb(i, j) * (constant ** (i - j)) * n_pow * (X ** j)
        basis.append(row)
    for k in range(t):
        row = [0] * dim
        for j in range(k, min(dim, m + k + 1)):
            row[j] = math.comb(m, j - k) * (constant ** (m - j + k)) * (X ** j)
        basis.append(row)

    reduced = lll_reduce(basis)

    polys: list[list[int]] = []
    for row in reduced:
        if not any(row):
            continue
        p_int: list[int] = []
        xp = 1
        ok = True
        for val in row:
            q_div, rem = divmod(val, xp)
            if rem != 0:
                ok = False
                break
            p_int.append(q_div)
            xp *= X
        if ok:
            while len(p_int) > 1 and p_int[-1] == 0:
                p_int.pop()
            if len(p_int) > 1:
                polys.append(p_int)

    found_factor: int | None = None
    found_root: int | None = None
    stage = ""

    def _try_root(r_val: int) -> bool:
        nonlocal found_factor, found_root
        if r_val < -X or r_val > X:
            return False
        cand = cand_fn(r_val)
        if cand <= 1:
            return False
        g_val = math.gcd(n, cand)
        if 1 < g_val < n:
            found_factor = int(g_val)
            found_root = int(r_val)
            return True
        return False

    # Stage 1: direct integer roots of the shortest reduced polynomials.
    for p_int in polys[: min(8, len(polys))]:
        for r in _int_roots_of_poly(p_int, X):
            if _try_root(r):
                stage = "direct"
                break
        if found_factor is not None:
            break

    # Stage 2: pairwise polynomial GCD over ZZ (handles shared-root short vectors).
    if found_factor is None and len(polys) >= 2:
        try:
            import sympy as sp  # type: ignore

            x_sym = sp.Symbol("x")
            sp_polys = [sp.Poly(list(reversed(p_int)), x_sym, domain=sp.ZZ) for p_int in polys[: min(12, len(polys))]]
            for idx_a in range(len(sp_polys)):
                for idx_b in range(idx_a + 1, len(sp_polys)):
                    common = sp_polys[idx_a].gcd(sp_polys[idx_b])
                    if common.degree() <= 0:
                        continue
                    for r_sym in common.ground_roots().keys():
                        if _try_root(int(r_sym)):
                            stage = "poly_gcd"
                            break
                    if found_factor is not None:
                        break
                if found_factor is not None:
                    break
        except Exception:
            pass

    res: dict = {
        "found": found_factor is not None,
        "mode": mode,
        "dim": dim,
        "m": m,
        "t": t,
        "n_bits": n_bits,
        "factor_bits_est": factor_bits_est,
        "beta": round(beta, 4),
        "coppersmith_bound_bits": bound_bits,
        "unknown_bits": unknown_bits,
        "within_bound": unknown_bits < bound_bits,
    }
    if found_factor is not None:
        p_other = n // found_factor
        res.update({
            "factor": found_factor,
            "other_factor": int(p_other),
            "root": found_root,
            "stage": stage,
        })
        if e is not None and c is not None:
            m_cand: int | None = None
            dec_mode = ""
            if math.gcd(e, found_factor - 1) == 1:
                d_q = pow(e, -1, found_factor - 1)
                m_try = pow(c, d_q, found_factor)
                if pow(m_try, e, n) == c:
                    m_cand = int(m_try)
                    dec_mode = "single_factor"
            if m_cand is None:
                phi = (p_other - 1) * (found_factor - 1)
                if math.gcd(e, phi) == 1:
                    d_full = pow(e, -1, phi)
                    m_try = pow(c, d_full, n)
                    if pow(m_try, e, n) == c:
                        m_cand = int(m_try)
                        dec_mode = "full_phi"
            if m_cand is not None:
                m_bytes = m_cand.to_bytes((m_cand.bit_length() + 7) // 8, "big") if m_cand > 0 else b"\x00"
                res.update({
                    "decrypt_mode": dec_mode,
                    "decrypted_int": m_cand,
                    "decrypted_hex": m_bytes.hex(),
                    "verified_full_modulus": True,
                })
            else:
                res["verified_full_modulus"] = False
    else:
        res["note"] = "no factor recovered; verify prefix.bit_length() (not byte length) or increase m/t"
    return res


def _poly_trim_asc(coeffs: list[int], p: int | None = None) -> list[int]:
    out = [c % p for c in coeffs] if p is not None else list(coeffs)
    while out and out[-1] == 0:
        out.pop()
    return out


def _poly_divmod_mod(num_asc: list[int], den_asc: list[int], p: int) -> tuple[list[int], list[int]]:
    """Exact polynomial division num / den over GF(p), ascending degree order."""
    rem = _poly_trim_asc(num_asc, p)
    den = _poly_trim_asc(den_asc, p)
    if not den:
        raise ValueError("division by zero polynomial")
    deg_d = len(den) - 1
    inv_lead = pow(den[-1], -1, p)
    if len(rem) < len(den):
        return [], rem
    quot = [0] * (len(rem) - deg_d)
    for k in range(len(rem) - 1, deg_d - 1, -1):
        coeff = (rem[k] * inv_lead) % p
        if coeff == 0:
            continue
        shift = k - deg_d
        quot[shift] = coeff
        for j, d_c in enumerate(den):
            rem[shift + j] = (rem[shift + j] - coeff * d_c) % p
    return _poly_trim_asc(quot, p), _poly_trim_asc(rem, p)


def lcg_crack(states: list[int], m: int | None = None, predict: int = 5) -> dict:
    """Recover LCG parameters (m, a, c) from consecutive states and predict next/prev states."""
    if len(states) < 3:
        raise ValueError("need at least 3 LCG states")
    diffs = [states[i + 1] - states[i] for i in range(len(states) - 1)]
    if m is None:
        if len(states) < 4:
            raise ValueError("need at least 4 states to recover unknown modulus m")
        dets = [diffs[i + 2] * diffs[i] - diffs[i + 1] * diffs[i + 1] for i in range(len(diffs) - 2)]
        m = abs(math.gcd(*dets))
        if m <= 1:
            raise ValueError("could not recover modulus m; provide more states or pass --m")
    if m <= 1:
        raise ValueError("modulus m must be > 1")

    a_found: int | None = None
    c_found: int | None = None

    def _check_ac(a_cand: int) -> tuple[bool, int]:
        c_cand = (states[1] - a_cand * states[0]) % m
        ok = all((a_cand * states[j] + c_cand) % m == states[j + 1] % m for j in range(len(states) - 1))
        return ok, c_cand

    for i in range(len(diffs) - 1):
        d0 = diffs[i] % m
        d1 = diffs[i + 1] % m
        if d0 == 0:
            continue
        if math.gcd(d0, m) == 1:
            a_try = (d1 * pow(d0, -1, m)) % m
            ok, c_try = _check_ac(a_try)
            if ok:
                a_found, c_found = a_try, c_try
                break

    if a_found is None:
        best_pair: tuple[int, int, int] | None = None
        for i in range(len(diffs) - 1):
            d0 = diffs[i] % m
            d1 = diffs[i + 1] % m
            if d0 == 0:
                continue
            g = math.gcd(d0, m)
            if g > 1 and d1 % g == 0:
                if best_pair is None or g < best_pair[0]:
                    best_pair = (g, d0, d1)
        if best_pair is not None:
            g, d0, d1 = best_pair
            m_red = m // g
            a0 = ((d1 // g) * pow(d0 // g, -1, m_red)) % m_red
            for k in range(min(g, 10000)):
                a_try = (a0 + k * m_red) % m
                ok, c_try = _check_ac(a_try)
                if ok:
                    a_found, c_found = a_try, c_try
                    break

    if a_found is None or c_found is None:
        raise ValueError("could not recover consistent (a, c) for given states and modulus")

    next_states: list[int] = []
    cur = states[-1] % m
    for _ in range(max(0, int(predict))):
        cur = (a_found * cur + c_found) % m
        next_states.append(int(cur))
    prev_state: int | None = None
    if math.gcd(a_found, m) == 1:
        prev_state = int(((states[0] - c_found) * pow(a_found, -1, m)) % m)

    return {
        "found": True,
        "m": int(m),
        "a": int(a_found),
        "c": int(c_found),
        "verified": True,
        "next_states": next_states,
        "prev_state": prev_state,
    }


def gf_solve(A: list[list[int]], b: list[int], p: int) -> dict:
    """Exact Gauss-Jordan RREF linear system solver over GF(p) with nullspace basis."""
    if p < 2:
        raise ValueError("p must be >= 2")
    nrows = len(A)
    if nrows != len(b):
        raise ValueError("row count of A must equal len(b)")
    ncols = len(A[0]) if nrows else 0
    aug = [[int(x) % p for x in A[r]] + [int(b[r]) % p] for r in range(nrows)]

    pivots: list[tuple[int, int]] = []
    r_cur = 0
    for col in range(ncols):
        if r_cur >= nrows:
            break
        piv_row = -1
        for r in range(r_cur, nrows):
            if aug[r][col] % p != 0:
                piv_row = r
                break
        if piv_row == -1:
            continue
        if piv_row != r_cur:
            aug[r_cur], aug[piv_row] = aug[piv_row], aug[r_cur]
        inv_p = pow(aug[r_cur][col], -1, p)
        row_cur = aug[r_cur]
        for c_i in range(col, ncols + 1):
            row_cur[c_i] = (row_cur[c_i] * inv_p) % p
        for r in range(nrows):
            if r == r_cur:
                continue
            fac = aug[r][col]
            if fac:
                row_r = aug[r]
                for c_i in range(col, ncols + 1):
                    row_r[c_i] = (row_r[c_i] - fac * row_cur[c_i]) % p
        pivots.append((r_cur, col))
        r_cur += 1

    for r in range(r_cur, nrows):
        if aug[r][ncols] % p != 0:
            return {"solvable": False, "p": int(p), "rows": nrows, "cols": ncols, "rank": len(pivots)}

    sol = [0] * ncols
    piv_cols = {c for _, c in pivots}
    for pr, pc in pivots:
        sol[pc] = aug[pr][ncols] % p

    nullspace: list[list[int]] = []
    free_cols = [c for c in range(ncols) if c not in piv_cols]
    for fc in free_cols[:32]:
        vec = [0] * ncols
        vec[fc] = 1
        for pr, pc in pivots:
            vec[pc] = (-aug[pr][fc]) % p
        nullspace.append(vec)

    for r in range(nrows):
        lhs = sum(A[r][c] * sol[c] for c in range(ncols)) % p
        if lhs != b[r] % p:
            raise ValueError(f"internal GF({p}) verification failed at row {r}")

    return {
        "solvable": True,
        "p": int(p),
        "rows": nrows,
        "cols": ncols,
        "rank": len(pivots),
        "unique": len(pivots) == ncols,
        "solution": sol,
        "nullspace": nullspace,
    }


def berlekamp_welch(points: list[tuple[int, int]], k: int, p: int, max_errors: int | None = None) -> dict:
    """Recover polynomial f (deg < k) from noisy evaluations (x_i, y_i) over GF(p)."""
    n = len(points)
    if k < 1 or n < k:
        raise ValueError("require k >= 1 and len(points) >= k")
    e_cap = (n - k) // 2
    if max_errors is not None:
        e_cap = min(int(max_errors), e_cap)

    for e in range(0, e_cap + 1):
        rows: list[list[int]] = []
        rhs: list[int] = []
        for xi_raw, yi_raw in points:
            xi = int(xi_raw) % p
            yi = int(yi_raw) % p
            q_terms = [pow(xi, j, p) for j in range(k + e)]
            e_terms = [(-yi * pow(xi, j, p)) % p for j in range(e)]
            rows.append(q_terms + e_terms)
            rhs.append((yi * pow(xi, e, p)) % p)
        sol_res = gf_solve(rows, rhs, p)
        if not sol_res.get("solvable"):
            continue
        sol = sol_res["solution"]
        q_asc = sol[: k + e]
        e_asc = sol[k + e :] + [1]
        f_asc, rem = _poly_divmod_mod(q_asc, e_asc, p)
        if any(rem) or len(f_asc) > k:
            continue
        f_asc = f_asc + [0] * (k - len(f_asc))
        err_indices = [idx for idx, (xi_r, yi_r) in enumerate(points) if _eval_poly_mod(f_asc, int(xi_r) % p, p) != int(yi_r) % p]
        if len(err_indices) <= e_cap:
            return {
                "found": True,
                "p": int(p),
                "k": int(k),
                "trial_errors": e,
                "error_count": len(err_indices),
                "error_indices": err_indices,
                "inliers": n - len(err_indices),
                "coeffs": [int(c) for c in f_asc],
            }

    return {"found": False, "p": int(p), "k": int(k), "max_errors_tried": e_cap}


def ortho_hidden_subset_sum(
    samples: list[int], n_vars: int, modulus: int | None = None, scale_bits: int | None = None
) -> dict:
    """Nguyen-Stern orthogonal lattice attack for Hidden Subset Sum (modular or integer)."""
    import sympy as sp  # type: ignore

    m = len(samples)
    if m <= n_vars or n_vars < 1:
        raise ValueError("require m = len(samples) > n_vars >= 1")

    basis: list[list[int]] = []
    if modulus is not None:
        mod_i = int(modulus)
        sb = int(scale_bits) if scale_bits is not None else max(64, mod_i.bit_length() // 2 + 16)
        C = 1 << sb
        for i, s_val in enumerate(samples):
            row = [0] * (m + 1)
            row[i] = 1
            row[m] = C * (int(s_val) % mod_i)
            basis.append(row)
        last = [0] * (m + 1)
        last[m] = C * mod_i
        basis.append(last)
    else:
        max_b = max((abs(int(s)).bit_length() for s in samples), default=1)
        sb = int(scale_bits) if scale_bits is not None else max(64, max_b + 16)
        C = 1 << sb
        for i, s_val in enumerate(samples):
            row = [0] * (m + 1)
            row[i] = 1
            row[m] = C * int(s_val)
            basis.append(row)

    red = lll_reduce(basis)
    ortho = [row[:m] for row in red if row[m] == 0 and any(row[:m])]
    ortho.sort(key=lambda r: sum(x * x for x in r))

    target_rank = m - n_vars
    ortho_use: list[list[int]] = []
    cur_rank = 0
    for vec in ortho:
        trial = ortho_use + [vec]
        r_new = sp.Matrix(trial).rank()
        if r_new > cur_rank:
            ortho_use.append(vec)
            cur_rank = r_new
            if cur_rank >= target_rank:
                break

    k_rows: list[list[int]] = []
    if ortho_use:
        ns = sp.Matrix(ortho_use).nullspace()
        for col_v in ns:
            dens = [int(sp.fraction(x)[1]) for x in col_v]
            lcm_d = 1
            for d_v in dens:
                lcm_d = math.lcm(lcm_d, abs(d_v))
            irow = [int(x * lcm_d) for x in col_v]
            g_row = math.gcd(*[abs(x) for x in irow if x != 0]) if any(irow) else 1
            if g_row > 1:
                irow = [x // g_row for x in irow]
            k_rows.append(irow)

    k_red = lll_reduce(k_rows) if k_rows else []
    binary_vectors: list[list[int]] = []
    seen: set[tuple[int, ...]] = set()

    def _try_bin(vec: list[int]) -> None:
        if any(vec) and all(v in (0, 1) for v in vec):
            t = tuple(int(v) for v in vec)
            if t not in seen:
                seen.add(t)
                binary_vectors.append(list(t))

    for row in k_red:
        _try_bin(row)
        _try_bin([-x for x in row])
    if len(k_red) <= 16:
        for i in range(len(k_red)):
            for j in range(i + 1, len(k_red)):
                for sign in (1, -1):
                    comb = [k_red[i][c] + sign * k_red[j][c] for c in range(m)]
                    _try_bin(comb)
                    _try_bin([-x for x in comb])

    return {
        "found": bool(binary_vectors),
        "m": m,
        "n_vars": n_vars,
        "scale_bits": sb,
        "ortho_count": len(ortho),
        "ortho_rank": cur_rank,
        "kernel_dim": len(k_red),
        "binary_vectors": binary_vectors,
        "kernel_reduced": k_red[:16],
    }


# --------------------------------------------------------------------------- #
# v2026.15.0: ECC/SM2, HNP, Berlekamp-Massey LFSR, Franklin-Reiter, CPA-AES
# --------------------------------------------------------------------------- #

def _ec_add_affine(p1: tuple[int, int] | None, p2: tuple[int, int] | None, a: int, p: int) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if p1 == p2:
        lam = ((3 * x1 * x1 + a) * pow((2 * y1) % p, -1, p)) % p
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % p, -1, p)) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def _ec_mul_affine(k: int, pt: tuple[int, int] | None, a: int, p: int) -> tuple[int, int] | None:
    if k < 0 and pt is not None:
        return _ec_mul_affine(-k, (pt[0], (-pt[1]) % p), a, p)
    res = None
    cur = pt
    while k > 0:
        if k & 1:
            res = _ec_add_affine(res, cur, a, p)
        cur = _ec_add_affine(cur, cur, a, p)
        k >>= 1
    return res


def _rcb_add(p1: tuple[int, int, int], p2: tuple[int, int, int], A: int, b3: int, M: int) -> tuple[int, int, int]:
    """Complete homogeneous projective addition (Renes-Costello-Batina 2016) over Z/MZ."""
    X1, Y1, Z1 = p1
    X2, Y2, Z2 = p2
    t0 = (X1 * X2) % M
    t1 = (Y1 * Y2) % M
    t2 = (Z1 * Z2) % M
    t3 = ((X1 + Y1) * (X2 + Y2) - (t0 + t1)) % M
    t4 = ((X1 + Z1) * (X2 + Z2) - (t0 + t2)) % M
    t5 = ((Y1 + Z1) * (Y2 + Z2) - (t1 + t2)) % M
    Z3 = (A * t4 + b3 * t2) % M
    X3 = (t1 - Z3) % M
    Z3 = (t1 + Z3) % M
    Y3 = (X3 * Z3) % M
    t1 = (3 * t0) % M
    t2 = (A * t2) % M
    t4 = (b3 * t4) % M
    t1 = (t1 + t2) % M
    t2 = (A * (t0 - t2)) % M
    t4 = (t4 + t2) % M
    Y3 = (Y3 + t1 * t4) % M
    X3 = (t3 * X3 - t5 * t4) % M
    Z3 = (t5 * Z3 + t3 * t1) % M
    return (X3, Y3, Z3)


def _rcb_mul(k: int, pt: tuple[int, int, int], A: int, b3: int, M: int) -> tuple[int, int, int]:
    res = (0, 1, 0)
    cur = pt
    while k > 0:
        if k & 1:
            res = _rcb_add(res, cur, A, b3, M)
        cur = _rcb_add(cur, cur, A, b3, M)
        k >>= 1
    return res


def _smart_attack(p: int, a: int, b: int, G: tuple[int, int], Q: tuple[int, int]) -> dict:
    M = p * p
    candidates = [((a % p), (b + p) % M), ((a + p) % M, (b % p)), ((a + p) % M, (b + p) % M)]
    for A_lift, B_lift in candidates:
        b3 = (3 * B_lift) % M

        def _hensel_lift(pt: tuple[int, int]) -> tuple[int, int, int] | None:
            x, y = pt[0] % p, pt[1] % p
            if (2 * y) % p == 0:
                return None
            f = (y * y - x * x * x - A_lift * x - B_lift) % M
            if f % p != 0:
                return None
            t = (-(f // p) * pow((2 * y) % p, -1, p)) % p
            y_lift = (y + t * p) % M
            return (x, y_lift, 1)

        GL = _hensel_lift(G)
        QL = _hensel_lift(Q)
        if GL is None or QL is None:
            continue
        pG = _rcb_mul(p, GL, A_lift, b3, M)
        pQ = _rcb_mul(p, QL, A_lift, b3, M)
        if pG[1] % p == 0 or pQ[1] % p == 0:
            continue
        phiG = (((-pG[0] * pow(pG[1], -1, M)) % M) // p) % p
        phiQ = (((-pQ[0] * pow(pQ[1], -1, M)) % M) // p) % p
        if phiG == 0:
            continue
        d = (phiQ * pow(phiG, -1, p)) % p
        if _ec_mul_affine(d, G, a % p, p) == (Q[0] % p, Q[1] % p):
            return {"found": True, "method": "smart_anomalous", "d": d, "verified": True}
    return {"found": False, "method": "smart_anomalous", "verified": False}


def _ec_bsgs(G: tuple[int, int], Q: tuple[int, int], a: int, p: int, order: int) -> int | None:
    if Q == (None, None):
        return 0
    m = math.isqrt(order) + 1
    table: dict[tuple[int, int] | None, int] = {}
    cur: tuple[int, int] | None = None
    for j in range(m):
        table[cur] = j
        cur = _ec_add_affine(cur, G, a, p)
    mG = _ec_mul_affine(m, G, a, p)
    neg_mG = (mG[0], (-mG[1]) % p) if mG is not None else None
    gamma: tuple[int, int] | None = Q
    for i in range(m + 1):
        if gamma in table:
            d = (i * m + table[gamma]) % order
            if _ec_mul_affine(d, G, a, p) == Q:
                return d
        gamma = _ec_add_affine(gamma, neg_mG, a, p)
    return None


def _pohlig_hellman_ec(p: int, a: int, G: tuple[int, int], Q: tuple[int, int], order: int) -> dict:
    import sympy as sp

    factors = sp.factorint(order)
    if max(factors.keys()) > (1 << 28):
        return {"found": False, "method": "pohlig_hellman", "error": f"largest prime factor exceeds 2^28: {max(factors)}"}
    pairs: list[tuple[int, int]] = []
    for l_p, e_p in sorted(factors.items()):
        pe = l_p ** e_p
        cof = order // pe
        G_sub = _ec_mul_affine(cof, G, a, p)
        Q_sub = _ec_mul_affine(cof, Q, a, p)
        if G_sub is None:
            return {"found": False, "method": "pohlig_hellman", "error": "degenerate subgroup generator"}
        gamma = _ec_mul_affine(l_p ** (e_p - 1), G_sub, a, p)
        if gamma is None:
            return {"found": False, "method": "pohlig_hellman", "error": "degenerate prime subgroup"}
        x_k = 0
        for k_i in range(e_p):
            neg_xG = _ec_mul_affine(x_k, (G_sub[0], (-G_sub[1]) % p), a, p) if x_k else None
            rem_pt = _ec_add_affine(Q_sub, neg_xG, a, p)
            hk = _ec_mul_affine(l_p ** (e_p - 1 - k_i), rem_pt, a, p)
            dk = 0 if hk is None else _ec_bsgs(gamma, hk, a, p, l_p)
            if dk is None:
                return {"found": False, "method": "pohlig_hellman", "error": f"BSGS failed for factor {l_p}"}
            x_k += dk * (l_p ** k_i)
        pairs.append((x_k, pe))
    d, mod_v = crt(pairs)
    ok = _ec_mul_affine(d, G, a, p) == Q
    return {"found": ok, "method": "pohlig_hellman", "d": d, "modulus": mod_v, "verified": ok, "factors": {str(k): int(v) for k, v in factors.items()}}


def ecc_solve(
    *,
    p: int | None = None,
    a: int | None = None,
    b: int | None = None,
    gx: int | None = None,
    gy: int | None = None,
    qx: int | None = None,
    qy: int | None = None,
    order: int | None = None,
    sig1: tuple[int, int, int] | None = None,
    sig2: tuple[int, int, int] | None = None,
    n: int | None = None,
    sm2: bool = False,
) -> dict:
    if sig1 is not None and sig2 is not None and n is not None:
        r1, s1, z1 = (x % n for x in sig1)
        r2, s2, z2 = (x % n for x in sig2)
        if sm2:
            denom = (s1 - s2 + r1 - r2) % n
            if math.gcd(denom, n) != 1:
                return {"found": False, "mode": "sm2_nonce_reuse", "error": "non-invertible denominator"}
            d = ((s2 - s1) * pow(denom, -1, n)) % n
            k = (s1 * (1 + d) + r1 * d) % n
            inv_1d = pow((1 + d) % n, -1, n)
            v1 = ((k - r1 * d) * inv_1d) % n == s1
            v2 = ((k - r2 * d) * inv_1d) % n == s2
            return {"found": v1 and v2, "mode": "sm2_nonce_reuse", "d": d, "k": k, "verified": v1 and v2}
        denom = (s1 - s2) % n
        if math.gcd(denom, n) != 1 or math.gcd(r1, n) != 1:
            return {"found": False, "mode": "ecdsa_nonce_reuse", "error": "non-invertible denominator or r1"}
        k = ((z1 - z2) * pow(denom, -1, n)) % n
        d = ((s1 * k - z1) * pow(r1, -1, n)) % n
        v1 = (k * s1 - z1 - r1 * d) % n == 0
        v2 = (k * s2 - z2 - r2 * d) % n == 0
        return {"found": v1 and v2, "mode": "ecdsa_nonce_reuse", "d": d, "k": k, "verified": v1 and v2}

    if None in (p, a, b, gx, gy, qx, qy):
        raise ValueError("provide either (--sig1 --sig2 --n) or (--p --a --b --gx --gy --qx --qy)")
    assert p is not None and a is not None and b is not None and gx is not None and gy is not None and qx is not None and qy is not None
    a_m, b_m = a % p, b % p
    G = (gx % p, gy % p)
    Q = (qx % p, qy % p)
    disc = (-16 * (4 * pow(a_m, 3, p) + 27 * pow(b_m, 2, p))) % p
    on_g = (G[1] * G[1] - (pow(G[0], 3, p) + a_m * G[0] + b_m)) % p == 0
    on_q = (Q[1] * Q[1] - (pow(Q[0], 3, p) + a_m * Q[0] + b_m)) % p == 0
    if not (on_g and on_q):
        return {"found": False, "singular": disc == 0, "on_curve_G": on_g, "on_curve_Q": on_q, "error": "point not on curve"}
    if disc == 0:
        return {"found": False, "singular": True, "note": "singular curve: map cusp/node to additive or multiplicative group mod p"}
    if order == p or order is None:
        sm = _smart_attack(p, a_m, b_m, G, Q)
        if sm.get("found"):
            sm["singular"] = False
            return sm
        if order == p:
            return sm
    if order is not None and order > 0:
        return _pohlig_hellman_ec(p, a_m, G, Q, order)
    return {"found": False, "singular": False, "error": "curve not anomalous and no --order provided"}


def hnp_solve(
    n: int,
    *,
    leak_bits: int | None = None,
    bound: int | None = None,
    sigs: list[list[int]] | None = None,
    samples: list[list[int]] | None = None,
    known_msb: int = 0,
) -> dict:
    if bound is None:
        if leak_bits is None or leak_bits <= 0:
            raise ValueError("provide --bound or positive --leak-bits")
        bound = 1 << (n.bit_length() - leak_bits)
    B = int(bound)
    tu: list[tuple[int, int]] = []
    if sigs:
        for r_v, s_v, z_v in sigs:
            inv_s = pow(int(s_v) % n, -1, n)
            t_i = (int(r_v) * inv_s) % n
            u_i = (int(z_v) * inv_s - int(known_msb) * B) % n
            tu.append((t_i, u_i))
    elif samples:
        tu = [(int(t) % n, int(u) % n) for t, u in samples]
    else:
        raise ValueError("provide --sigs or --samples")

    m = len(tu)
    if m < 2:
        raise ValueError("need at least 2 HNP samples/signatures")
    # Kannan embedding (m+2) x (m+2)
    mat = [[0] * (m + 2) for _ in range(m + 2)]
    for i in range(m):
        mat[i][i] = n * n
        mat[m][i] = n * tu[i][0]
        mat[m + 1][i] = n * tu[i][1] - n * (B // 2)
    mat[m][m] = B
    mat[m + 1][m + 1] = n * B

    red = lll_reduce(mat)
    target_last = n * B
    for row in red:
        if abs(row[-1]) == target_last:
            sign = 1 if row[-1] > 0 else -1
            for sgn2 in (sign, -sign):
                if row[-2] % B == 0:
                    d_cand = ((sgn2 * row[-2]) // B) % n
                    if d_cand != 0 and all(0 <= (t_i * d_cand + u_i) % n < B for t_i, u_i in tu):
                        return {"found": True, "d": d_cand, "samples": m, "bound": B, "verified": True}
    return {"found": False, "samples": m, "bound": B, "verified": False}


def berlekamp_massey_gfp(seq: list[int], p: int = 2, predict: int = 16) -> dict:
    s = [int(x) % p for x in seq]
    n = len(s)
    C = [1]
    B = [1]
    L = 0
    m = 1
    b = 1
    for i in range(n):
        d = s[i]
        for j in range(1, L + 1):
            if j < len(C):
                d = (d + C[j] * s[i - j]) % p
        if d == 0:
            m += 1
        else:
            T = list(C)
            coef = (d * pow(b, -1, p)) % p
            need = len(B) + m
            if len(C) < need:
                C.extend([0] * (need - len(C)))
            for j, bv in enumerate(B):
                C[j + m] = (C[j + m] - coef * bv) % p
            if 2 * L <= i:
                L = i + 1 - L
                B = T
                b = d
                m = 1
            else:
                m += 1
    while len(C) > 1 and C[-1] == 0:
        C.pop()
    taps = [j for j in range(1, len(C)) if C[j] != 0]
    # Verify recurrence s[i] = -sum(C[j] * s[i-j]) mod p
    verified = all((sum(C[j] * s[i - j] for j in range(len(C))) % p) == 0 for i in range(L, n))
    ext = list(s)
    for _ in range(max(0, predict)):
        nxt = (-sum(C[j] * ext[-j] for j in range(1, len(C)))) % p
        ext.append(nxt)
    return {
        "p": p,
        "L": L,
        "poly": C,
        "taps": taps,
        "verified": verified,
        "next_outputs": ext[n:],
    }


def _poly_trim_mod(poly: list[int], n: int) -> list[int]:
    out = [x % n for x in poly]
    while len(out) > 1 and out[-1] == 0:
        out.pop()
    return out


def _poly_gcd_zn(f: list[int], g: list[int], n: int) -> tuple[list[int] | None, int | None]:
    f = _poly_trim_mod(f, n)
    g = _poly_trim_mod(g, n)
    while not (len(g) == 1 and g[0] == 0):
        lc = g[-1] % n
        gv = math.gcd(lc, n)
        if 1 < gv < n:
            return None, gv
        if gv == n:
            g = g[:-1] if len(g) > 1 else [0]
            continue
        inv_lc = pow(lc, -1, n)
        g_monic = [(x * inv_lc) % n for x in g]
        rem = list(f)
        dg = len(g_monic) - 1
        while len(rem) - 1 >= dg and not (len(rem) == 1 and rem[0] == 0):
            shift = len(rem) - 1 - dg
            coef = rem[-1] % n
            for j in range(dg + 1):
                rem[j + shift] = (rem[j + shift] - coef * g_monic[j]) % n
            rem = _poly_trim_mod(rem, n)
        f, g = g_monic, rem
    if f[-1] % n != 0 and math.gcd(f[-1] % n, n) == 1:
        inv_f = pow(f[-1] % n, -1, n)
        f = [(x * inv_f) % n for x in f]
    return f, None


def franklin_reiter(n: int, e: int, c1: int, c2: int, b: int, a: int = 1) -> dict:
    if e < 2 or e > 65:
        raise ValueError("Franklin-Reiter supports small e (2..65)")
    f1 = [(-c1) % n] + [0] * (e - 1) + [1]
    f2 = [(math.comb(e, k) * pow(a, k, n) * pow(b, e - k, n)) % n for k in range(e + 1)]
    f2[0] = (f2[0] - c2) % n
    g, factor = _poly_gcd_zn(f1, f2, n)
    if factor is not None:
        return {"found": True, "factor": factor, "other_factor": n // factor, "method": "non_invertible_lc_gcd"}
    if g is not None and len(g) == 2 and math.gcd(g[1], n) == 1:
        m1 = (-g[0] * pow(g[1], -1, n)) % n
        m2 = (a * m1 + b) % n
        ok = pow(m1, e, n) == (c1 % n) and pow(m2, e, n) == (c2 % n)
        return {"found": ok, "m1": m1, "m2": m2, "verified": ok}
    return {"found": False, "gcd_degree": (len(g) - 1) if g else -1}


_AES_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)


def cpa_aes128(traces_path: str, plaintexts_path: str | None = None) -> dict:
    import numpy as np

    if traces_path.lower().endswith(".npz"):
        with np.load(traces_path, allow_pickle=False) as nz:
            traces = nz["traces"].astype(np.float64)
            pts = nz["plaintexts"].astype(np.uint8)
    else:
        if not plaintexts_path:
            raise ValueError("provide --plaintexts when --traces is a .npy file")
        traces = np.load(traces_path, allow_pickle=False).astype(np.float64)
        pts = np.load(plaintexts_path, allow_pickle=False).astype(np.uint8)

    n_tr, n_smp = traces.shape
    sbox = np.array(_AES_SBOX, dtype=np.uint8)
    hw_tab = np.array([bin(i).count("1") for i in range(256)], dtype=np.float64)
    tc = traces - traces.mean(axis=0, keepdims=True)
    t_norm = np.sqrt(np.sum(tc * tc, axis=0))
    t_norm[t_norm == 0] = 1e-12

    key = bytearray(16)
    max_corr: list[float] = []
    margins: list[float] = []
    k_cands = np.arange(256, dtype=np.uint8)[None, :]  # (1, 256)

    for bi in range(16):
        pt_col = pts[:, bi][:, None]  # (n_tr, 1)
        H = hw_tab[sbox[pt_col ^ k_cands]]  # (n_tr, 256)
        hc = H - H.mean(axis=0, keepdims=True)
        h_norm = np.sqrt(np.sum(hc * hc, axis=0))
        h_norm[h_norm == 0] = 1e-12
        corr = np.abs((hc.T @ tc) / (h_norm[:, None] * t_norm[None, :]))
        best_per_k = corr.max(axis=1)
        order = np.argsort(best_per_k)[::-1]
        kb = int(order[0])
        key[bi] = kb
        max_corr.append(round(float(best_per_k[kb]), 5))
        margins.append(round(float(best_per_k[kb] - best_per_k[order[1]]), 5))

    return {
        "traces": n_tr,
        "samples": n_smp,
        "key_hex": key.hex(),
        "key_bytes": list(key),
        "max_corr": max_corr,
        "margin": margins,
    }


def _mt_unshift_right(y: int, shift: int) -> int:
    res = y
    for _ in range(32 // shift + 1):
        res = y ^ (res >> shift)
    return res & 0xFFFFFFFF


def _mt_unshift_left(y: int, shift: int, mask: int) -> int:
    res = y
    for _ in range(32 // shift + 1):
        res = y ^ ((res << shift) & mask)
    return res & 0xFFFFFFFF


def _mt_untemper(y: int) -> int:
    y &= 0xFFFFFFFF
    y = _mt_unshift_right(y, 18)
    y = _mt_unshift_left(y, 15, 0xEFC60000)
    y = _mt_unshift_left(y, 7, 0x9D2C5680)
    y = _mt_unshift_right(y, 11)
    return y & 0xFFFFFFFF


def mt19937_crack(outputs: list[int], predict: int = 5) -> dict:
    """Recover Python MT19937 state from >=624 consecutive 32-bit outputs."""
    import random

    if len(outputs) < 624:
        return {"recovered": False, "error": f"need >= 624 32-bit outputs, got {len(outputs)}"}
    state = [_mt_untemper(int(v)) for v in outputs[:624]]
    rng = random.Random()
    rng.setstate((3, tuple(state + [624]), None))
    # Verify any extra outputs provided beyond 624.
    verified_extra = 0
    for extra in outputs[624:]:
        if rng.getrandbits(32) != (int(extra) & 0xFFFFFFFF):
            return {"recovered": False, "error": f"mismatch at extra output index {624 + verified_extra}"}
        verified_extra += 1
    preds = [rng.getrandbits(32) for _ in range(max(0, int(predict)))]
    return {
        "recovered": True,
        "outputs_used": len(outputs),
        "verified_extra": verified_extra,
        "state_head": state[:8],
        "predicted": preds,
    }


def _mat_mul_mod(A: list[list[int]], B: list[list[int]], q: int) -> list[list[int]]:
    r = len(A)
    k = len(B)
    c = len(B[0]) if k else 0
    out = [[0] * c for _ in range(r)]
    for i in range(r):
        ai = A[i]
        oi = out[i]
        for t in range(k):
            v = ai[t] % q
            if v == 0:
                continue
            bt = B[t]
            for j in range(c):
                oi[j] = (oi[j] + v * bt[j]) % q
    return out


def _invert_mat_mod(mat: list[list[int]], q: int) -> list[list[int]] | None:
    n = len(mat)
    aug = [[mat[i][j] % q for j in range(n)] + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for col in range(n):
        piv = None
        for r in range(col, n):
            if aug[r][col] != 0 and math.gcd(aug[r][col], q) == 1:
                piv = r
                break
        if piv is None:
            return None
        if piv != col:
            aug[col], aug[piv] = aug[piv], aug[col]
        inv_p = pow(aug[col][col], -1, q)
        aug[col] = [(v * inv_p) % q for v in aug[col]]
        for r in range(n):
            if r == col:
                continue
            fac = aug[r][col]
            if fac:
                aug[r] = [(aug[r][j] - fac * aug[col][j]) % q for j in range(2 * n)]
    return [row[n:] for row in aug]


def lwe_kannan_solve(A: list[list[int]], b: list[int], q: int, weight: int | None = None) -> dict:
    """Primal Kannan-embedding LLL solver for small-noise LWE: b = A*s + e (mod q)."""
    m = len(A)
    if m == 0 or len(b) != m:
        return {"solved": False, "error": "dimension mismatch between A and b"}
    n = len(A[0])
    if n == 0 or m <= n:
        return {"solved": False, "error": f"need m > n samples (got m={m}, n={n})"}
    if q <= 2:
        return {"solved": False, "error": "modulus q must be > 2"}

    # Select n linearly independent pivot rows over Z_q.
    piv_rows: list[int] = []
    basis_cols: list[list[int]] = []
    work = [[v % q for v in row] for row in A]
    chosen_set: set[int] = set()
    for col in range(n):
        found = None
        for r in range(m):
            if r in chosen_set:
                continue
            if work[r][col] != 0 and math.gcd(work[r][col], q) == 1:
                found = r
                break
        if found is None:
            return {"solved": False, "error": f"matrix A is not full-rank mod {q} at col {col}"}
        chosen_set.add(found)
        piv_rows.append(found)
        inv_p = pow(work[found][col], -1, q)
        prow = [(v * inv_p) % q for v in work[found]]
        for r in range(m):
            if r in chosen_set:
                continue
            fac = work[r][col]
            if fac:
                work[r] = [(work[r][j] - fac * prow[j]) % q for j in range(n)]
        basis_cols.append(prow)
    rem_rows = [r for r in range(m) if r not in chosen_set]

    A_P = [[A[r][j] % q for j in range(n)] for r in piv_rows]
    A_P_inv = _invert_mat_mod(A_P, q)
    if A_P_inv is None:
        return {"solved": False, "error": f"selected pivot submatrix not invertible mod {q}"}
    A_R = [[A[r][j] % q for j in range(n)] for r in rem_rows]
    M = _mat_mul_mod(A_R, A_P_inv, q)  # (m-n) x n
    b_P = [b[r] % q for r in piv_rows]
    b_R = [b[r] % q for r in rem_rows]
    perm = piv_rows + rem_rows

    dim = m + 1
    weights = [max(1, int(weight))] if weight is not None else [1, 2]
    for W in weights:
        basis: list[list[int]] = []
        for i in range(n):
            row = [0] * dim
            row[i] = 1
            for j in range(m - n):
                row[n + j] = M[j][i]
            basis.append(row)
        for j in range(m - n):
            row = [0] * dim
            row[n + j] = q
            basis.append(row)
        last = b_P + b_R + [W]
        basis.append(last)

        red = lll_reduce(basis)
        for rv in red:
            if abs(rv[-1]) != W:
                continue
            cand = [-x for x in rv[:-1]] if rv[-1] < 0 else list(rv[:-1])
            e_P = cand[:n]
            e = [0] * m
            for idx_p, orig_r in enumerate(perm):
                e[orig_r] = cand[idx_p]
            diff = [(b_P[i] - e_P[i]) % q for i in range(n)]
            s = [sum(A_P_inv[i][j] * diff[j] for j in range(n)) % q for i in range(n)]
            verified = all((sum(A[r][j] * s[j] for j in range(n)) + e[r]) % q == (b[r] % q) for r in range(m))
            if verified:
                return {
                    "solved": True,
                    "verified": True,
                    "q": q,
                    "m": m,
                    "n": n,
                    "weight": W,
                    "s": s,
                    "e": e,
                    "e_linf": max(abs(x) for x in e),
                }
    return {"solved": False, "verified": False, "q": q, "m": m, "n": n, "error": "short error vector not recovered by LLL"}


def _sieve_primes(limit: int) -> list[int]:
    if limit < 2:
        return []
    sieve = bytearray(b"\x01") * (limit + 1)
    sieve[0:2] = b"\x00\x00"
    for i in range(2, int(math.isqrt(limit)) + 1):
        if sieve[i]:
            sieve[i * i : limit + 1 : i] = b"\x00" * ((limit - i * i) // i + 1)
    return [i for i, flag in enumerate(sieve) if flag]


def pollard_pm1_factor(n: int, B1: int = 100000, B2: int = 0) -> dict:
    """Pollard p-1 factorization (Stage 1 up to B1, optional Stage 2 up to B2)."""
    if n < 4 or n % 2 == 0:
        return {"n": n, "B1": B1, "B2": B2, "factors": [2, n // 2] if n % 2 == 0 and n > 2 else None}
    B1 = max(2, int(B1))
    B2 = max(0, int(B2))
    primes = _sieve_primes(max(B1, B2) if B2 > B1 else B1)
    a = 2
    acc = 1
    step = 0
    _powmod = (lambda x, e, mod: int(gmpy2.powmod(x, e, mod))) if _HAS_GMPY2 else pow
    _gcd = (lambda x, y: int(gmpy2.gcd(x, y))) if _HAS_GMPY2 else math.gcd

    for p in primes:
        if p > B1:
            break
        pk = p
        while pk * p <= B1:
            pk *= p
        a = _powmod(a, pk, n)
        acc = (acc * (a - 1)) % n
        step += 1
        if step % 64 == 0:
            g = _gcd(acc, n)
            if 1 < g < n:
                return {"n": n, "B1": B1, "B2": B2, "stage": 1, "factors": sorted([g, n // g])}
            if g == n:
                break
    g = _gcd(a - 1, n)
    if 1 < g < n:
        return {"n": n, "B1": B1, "B2": B2, "stage": 1, "factors": sorted([g, n // g])}

    if B2 > B1:
        b1_primes = [p for p in primes if p > B1]
        if b1_primes:
            prev_p = b1_primes[0]
            q_pow = _powmod(a, prev_p, n)
            diff_cache: dict[int, int] = {}
            acc2 = (q_pow - 1) % n
            for i_idx, p in enumerate(b1_primes[1:], 1):
                d = p - prev_p
                if d not in diff_cache:
                    diff_cache[d] = _powmod(a, d, n)
                q_pow = (q_pow * diff_cache[d]) % n
                acc2 = (acc2 * (q_pow - 1)) % n
                prev_p = p
                if i_idx % 64 == 0:
                    g2 = _gcd(acc2, n)
                    if 1 < g2 < n:
                        return {"n": n, "B1": B1, "B2": B2, "stage": 2, "factors": sorted([g2, n // g2])}
                    if g2 == n:
                        break
            g2 = _gcd(acc2, n)
            if 1 < g2 < n:
                return {"n": n, "B1": B1, "B2": B2, "stage": 2, "factors": sorted([g2, n // g2])}

    return {"n": n, "B1": B1, "B2": B2, "factors": None}


def _is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small_primes:
        if n == p:
            return True
        if n % p == 0:
            return False
    if _HAS_GMPY2:
        return bool(gmpy2.is_prime(n))
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _brent_rho_once(n: int, max_steps: int = 200_000, seed: int = 2) -> int | None:
    if n % 2 == 0:
        return 2
    if n % 3 == 0:
        return 3
    c = (seed % (n - 1)) or 1
    y = ((seed * 3 + 1) % (n - 1)) or 1
    m = 128
    g = 1
    r = 1
    q = 1
    steps = 0
    x = y
    ys = y
    while g == 1 and steps < max_steps:
        x = y
        for _ in range(r):
            y = (pow(y, 2, n) + c) % n
        k = 0
        while k < r and g == 1 and steps < max_steps:
            ys = y
            lim = min(m, r - k)
            for _ in range(lim):
                y = (pow(y, 2, n) + c) % n
                q = (q * abs(x - y)) % n
                steps += 1
            g = math.gcd(q, n)
            k += m
        r *= 2
    if g == n:
        g = 1
        while g == 1 and steps < max_steps * 2:
            ys = (pow(ys, 2, n) + c) % n
            g = math.gcd(abs(x - ys), n)
            steps += 1
    if 1 < g < n:
        return g
    return None


def _int_iroot(x: int, e: int) -> tuple[int, bool]:
    if x < 0:
        raise ValueError("negative radicand")
    if _HAS_GMPY2:
        r, exact = gmpy2.iroot(x, e)
        return int(r), bool(exact)
    if x in (0, 1):
        return x, True
    hi = 1 << ((x.bit_length() + e - 1) // e + 1)
    lo = 0
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if pow(mid, e) <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo, pow(lo, e) == x


def small_order_element(p: int, order: int | None = None) -> dict:
    """Find an element g in Z_p* of exact small multiplicative order dividing p-1."""
    if p < 5 or not _is_probable_prime(p):
        return {"ok": False, "error": "p must be a prime >= 5"}
    pm1 = p - 1
    chosen = int(order) if order is not None else None
    if chosen is None:
        for cand in (4, 3, 5, 6, 8, 7, 10, 12, 16, 9, 11, 13, 14, 15, 20, 24):
            if pm1 % cand == 0:
                chosen = cand
                break
    if chosen is None or chosen <= 2 or pm1 % chosen != 0:
        return {"ok": False, "p": p, "order": chosen, "error": "order must be > 2 and divide p - 1"}
    fac = pollard_rho_factor(chosen)
    prime_qs = sorted({int(f) for f in (fac.get("factors") or []) if f > 1})
    exp = pm1 // chosen
    for a in range(2, 5000):
        g = pow(a, exp, p)
        if g <= 1 or pow(g, 2, p) == 1:
            continue
        if pow(g, chosen, p) != 1:
            continue
        if any(pow(g, chosen // q, p) == 1 for q in prime_qs):
            continue
        powers = {str(i): str(pow(g, i, p)) for i in range(1, min(chosen, 32) + 1)}
        return {
            "ok": True,
            "p": str(p),
            "order": chosen,
            "base": a,
            "g": str(g),
            "powers": powers,
            "verified": True,
        }
    return {"ok": False, "p": str(p), "order": chosen, "error": "no generator found in base range"}


def rsa_pad_root(n: int, e: int, c: int, tail_bytes: int = 0, scale: int | None = None) -> dict:
    """Eliminate known trailing-zero or explicit multiplicative scaling factor mod n, then take exact e-th root."""
    if n <= 1 or e < 2:
        return {"ok": False, "error": "invalid n or e"}
    if scale is not None:
        s_val = int(scale) % n
    elif tail_bytes > 0:
        s_val = pow(256, e * int(tail_bytes), n)
    else:
        s_val = 1
    if math.gcd(s_val, n) != 1:
        return {"ok": False, "error": "scale factor not invertible mod n"}
    inv_s = pow(s_val, -1, n)
    x = (c * inv_s) % n
    root, exact = _int_iroot(x, e)
    verified = exact and ((pow(root, e, n) * s_val) % n == c % n)
    raw = root.to_bytes((root.bit_length() + 7) // 8, "big") if root > 0 else b""
    preview = ""
    if raw:
        try:
            preview = raw.decode("utf-8")
        except UnicodeDecodeError:
            preview = raw.decode("latin1", errors="replace")
    return {
        "ok": True,
        "exact_root": bool(exact),
        "verified": bool(verified),
        "tail_bytes": int(tail_bytes),
        "scale_mod_n": str(s_val),
        "root": str(root),
        "root_hex": raw.hex(),
        "root_text": preview,
    }


def _read_bytes_or_pyrepr(fp: Path) -> bytes:
    import ast

    raw = fp.read_bytes()
    stripped = raw.strip()
    if stripped.startswith((b"b'", b'b"')) and stripped.endswith((b"'", b'"')):
        try:
            val = ast.literal_eval(stripped.decode("ascii"))
            if isinstance(val, (bytes, bytearray)):
                return bytes(val)
        except Exception:
            pass
    return raw


def ckks_inspect(
    context_file: str,
    ciphertext_file: str | None = None,
    matrix_file: str | None = None,
    offset_file: str | None = None,
) -> dict:
    """Inspect/decrypt a serialized TenSEAL CKKS context & optional vector, plus linear solve A.T @ m = y - r."""
    try:
        import tenseal as ts
    except Exception as exc:
        return {"ok": False, "error": f"tenseal unavailable: {exc}"}
    cp = Path(context_file)
    if not cp.is_file():
        return {"ok": False, "error": f"context file not found: {cp}"}
    ctx_bytes = _read_bytes_or_pyrepr(cp)
    ctx = ts.context_from(ctx_bytes)
    has_sk = bool(ctx.has_secret_key())
    out: dict = {
        "ok": True,
        "context_bytes": len(ctx_bytes),
        "has_secret_key": has_sk,
        "is_private": bool(ctx.is_private()),
        "global_scale": float(ctx.global_scale) if hasattr(ctx, "global_scale") else None,
    }
    if ciphertext_file:
        ctp = Path(ciphertext_file)
        if not ctp.is_file():
            return {"ok": False, "error": f"ciphertext file not found: {ctp}"}
        ct_bytes = _read_bytes_or_pyrepr(ctp)
        out["ciphertext_bytes"] = len(ct_bytes)
        if not has_sk:
            out["warning"] = "context has no secret key; cannot decrypt ciphertext"
            return out
        vec = ts.ckks_vector_from(ctx, ct_bytes)
        y_vals = [float(v) for v in vec.decrypt()]
        out["decrypted_len"] = len(y_vals)
        out["decrypted"] = y_vals[:64]
        if matrix_file and offset_file:
            import numpy as np

            A = np.asarray(json.loads(Path(matrix_file).read_text(encoding="utf-8")), dtype=float)
            r = np.asarray(json.loads(Path(offset_file).read_text(encoding="utf-8")), dtype=float)
            y = np.asarray(y_vals, dtype=float)
            m_sol = np.linalg.solve(A.T, y - r)
            m_round = np.rint(m_sol).astype(int)
            max_err = float(np.max(np.abs(m_sol - m_round)))
            out["linear_solve"] = {
                "max_rounding_error": round(max_err, 6),
                "values": m_round.tolist(),
                "ascii_preview": bytes(int(v) for v in m_round if 0 <= int(v) <= 255).decode("utf-8", errors="replace"),
            }
    return out


def pollard_rho_factor(n: int, max_steps: int = 200_000, seed: int = 2) -> dict:
    """Factor integer using trial division + Miller-Rabin + recursive Brent Pollard-Rho."""
    if n <= 1:
        return {"n": n, "factors": [], "verified": n == 1}
    rem = n
    factors: list[int] = []
    for p in range(2, 1000):
        while rem % p == 0:
            factors.append(p)
            rem //= p
    stack = [rem] if rem > 1 else []
    cur_seed = seed
    while stack:
        val = stack.pop()
        if val <= 1:
            continue
        if _is_probable_prime(val):
            factors.append(val)
            continue
        d = None
        for attempt in range(8):
            d = _brent_rho_once(val, max_steps=max_steps, seed=cur_seed + attempt * 17)
            if d is not None:
                break
        cur_seed += 31
        if d is None:
            factors.append(val)
            break
        stack.append(d)
        stack.append(val // d)
    factors.sort()
    prod = 1
    for f in factors:
        prod *= f
    all_prime = all(_is_probable_prime(f) for f in factors)
    return {"n": n, "factors": factors, "all_prime": all_prime, "verified": (prod == n and all_prime)}


def rsa_dp_leak_solve(n: int, e: int, dp: int | None = None, d: int | None = None, c: int | None = None) -> dict:
    """Recover RSA factors (p, q) from leaked dp (CRT exponent) or private exponent d."""
    p_found = None
    q_found = None
    mode = ""
    if dp is not None:
        mode = "dp_leak"
        edp = e * dp - 1
        for k in range(1, min(e, 2_000_000)):
            if edp % k == 0:
                cand = edp // k + 1
                if 1 < cand < n and n % cand == 0:
                    p_found = cand
                    q_found = n // cand
                    break
    elif d is not None:
        mode = "d_leak"
        k = e * d - 1
        t = k
        s = 0
        while t % 2 == 0:
            t //= 2
            s += 1
        for g in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47):
            x = pow(g, t, n)
            if x in (1, n - 1):
                continue
            for _ in range(s):
                y = pow(x, 2, n)
                if y == 1 and x not in (1, n - 1):
                    cand = math.gcd(x - 1, n)
                    if 1 < cand < n:
                        p_found = cand
                        q_found = n // cand
                        break
                x = y
            if p_found is not None:
                break
    else:
        raise ValueError("must provide either --dp or --d")

    res: dict = {"mode": mode, "n": n, "e": e, "factors": None, "verified": False}
    if p_found is not None and q_found is not None:
        p_s, q_s = sorted((p_found, q_found))
        res["factors"] = [p_s, q_s]
        res["phi"] = (p_s - 1) * (q_s - 1)
        res["verified"] = (p_s * q_s == n)
        if math.gcd(e, res["phi"]) == 1:
            d_rec = pow(e, -1, res["phi"])
            res["d"] = d_rec
            if c is not None:
                m = pow(c, d_rec, n)
                res["m"] = m
                blen = max(1, (m.bit_length() + 7) // 8)
                mb = m.to_bytes(blen, "big")
                res["m_hex"] = mb.hex()
                try:
                    res["m_utf8"] = mb.decode("utf-8")
                except UnicodeDecodeError:
                    res["m_utf8"] = mb.decode("latin-1", errors="replace")
    return res


def dlog_pohlig_hellman(
    g: int,
    h: int,
    p: int,
    *,
    factors_str: str | None = None,
    max_steps: int = 200_000,
) -> dict:
    """Solve g^x ≡ h (mod p) via Pohlig-Hellman when p-1 is smooth."""
    if p <= 2:
        raise ValueError("modulus p must be an odd prime > 2")
    order = p - 1
    g_mod = g % p
    h_mod = h % p
    if h_mod == 1:
        return {"ok": True, "g": g, "h": h, "p": p, "x": 0, "order_mod": order, "factors": [], "verified": True}

    factor_map: dict[int, int] = {}
    if factors_str:
        for tok in factors_str.split(","):
            tok = tok.strip()
            if not tok:
                continue
            if ":" in tok:
                qs, es = tok.split(":", 1)
                q_v, e_v = int(qs.strip(), 0), int(es.strip(), 0)
            else:
                q_v, e_v = int(tok, 0), 1
            if q_v > 1 and e_v > 0:
                factor_map[q_v] = factor_map.get(q_v, 0) + e_v
    else:
        rem = order
        for small_q in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31):
            while rem % small_q == 0:
                factor_map[small_q] = factor_map.get(small_q, 0) + 1
                rem //= small_q
        q_try = 37
        limit_td = min(100_000, _isqrt(rem) + 1)
        while q_try <= limit_td and rem > 1:
            if rem % q_try == 0:
                while rem % q_try == 0:
                    factor_map[q_try] = factor_map.get(q_try, 0) + 1
                    rem //= q_try
                limit_td = min(100_000, _isqrt(rem) + 1)
            q_try += 2
        if rem > 1:
            pr = pollard_rho_factor(rem, max_steps=max_steps)
            for f_v in pr.get("factors") or [rem]:
                factor_map[int(f_v)] = factor_map.get(int(f_v), 0) + 1

    fac_list = sorted(factor_map.items())
    prod_chk = 1
    for q_v, e_v in fac_list:
        prod_chk *= q_v ** e_v
    if prod_chk != order:
        return {
            "ok": False,
            "error": "factorization does not multiply to p-1",
            "factors": [[q_v, e_v] for q_v, e_v in fac_list],
        }

    congs: list[tuple[int, int]] = []
    for q_v, e_v in fac_list:
        qe = q_v ** e_v
        cofactor = order // qe
        g_q = pow(g_mod, cofactor, p)
        h_q = pow(h_mod, cofactor, p)
        if g_q == 1:
            if h_q == 1:
                continue
            return {
                "ok": False,
                "error": f"target not in subgroup generated by g for factor {q_v}^{e_v}",
                "factors": [[a, b] for a, b in fac_list],
            }
        # Compute exact subgroup order q^r of g_q (handles non-primitive roots g)
        r_ord = 0
        tmp_g = g_q
        while tmp_g != 1 and r_ord < e_v:
            r_ord += 1
            if tmp_g == 1:
                break
            tmp_g = pow(tmp_g, q_v, p)
        if r_ord == 0:
            if h_q == 1:
                continue
            return {"ok": False, "error": f"subgroup mismatch for factor {q_v}"}
        sub_mod = q_v ** r_ord
        # Lift x_q mod q^r digit by digit in base q
        gamma = pow(g_q, q_v ** (r_ord - 1), p)
        x_q = 0
        q_pow = 1
        for k in range(r_ord):
            inv_g_xk = pow(pow(g_q, x_q, p), -1, p) if x_q > 0 else 1
            hk = pow((h_q * inv_g_xk) % p, q_v ** (r_ord - 1 - k), p)
            dk = bsgs(gamma, hk, p, order=q_v, max_steps=max(max_steps, 1 << 16))
            if dk is None:
                return {
                    "ok": False,
                    "error": f"BSGS exceeded budget for prime factor q={q_v}",
                    "factors": [[a, b] for a, b in fac_list],
                }
            x_q += dk * q_pow
            q_pow *= q_v
        congs.append((x_q, sub_mod))

    x_sol, mod_sol = crt(congs) if congs else (0, 1)
    ok_ver = pow(g_mod, x_sol, p) == h_mod
    return {
        "ok": ok_ver,
        "g": g,
        "h": h,
        "p": p,
        "x": x_sol,
        "order_mod": mod_sol,
        "factors": [[q_v, e_v] for q_v, e_v in fac_list],
        "verified": ok_ver,
    }


def stream_xor_analyze(
    *,
    ciphers_hex: str | None = None,
    file_path: str | None = None,
    known_ascii: str | None = None,
    known_hex: str | None = None,
    known_index: int = 0,
) -> dict:
    """Analyze reused-keystream stream-cipher ciphertexts via known-plaintext or pairwise XOR cribs."""
    raw_items: list[str] = []
    if ciphers_hex:
        raw_items.extend(s.strip() for s in ciphers_hex.split(",") if s.strip())
    if file_path:
        fp = Path(file_path)
        if not fp.is_file():
            return {"ok": False, "error": f"file not found: {file_path}"}
        for ln in fp.read_text(encoding="utf-8", errors="replace").splitlines():
            ls = ln.strip()
            if ls and not ls.startswith("#"):
                raw_items.append(ls)
    if not raw_items:
        return {"ok": False, "error": "provide --ciphers-hex or --file"}

    cts = [bytes.fromhex(re.sub(r"\s+", "", h)) for h in raw_items]
    out: dict = {"ok": True, "cipher_count": len(cts), "lengths": [len(c) for c in cts]}

    kp: bytes | None = None
    if known_hex:
        kp = bytes.fromhex(re.sub(r"\s+", "", known_hex))
    elif known_ascii is not None:
        kp = known_ascii.encode("utf-8")

    if kp is not None:
        if not (0 <= known_index < len(cts)):
            return {"ok": False, "error": f"known_index {known_index} out of range"}
        ref_ct = cts[known_index]
        ks = bytes(a ^ b for a, b in zip(ref_ct, kp))
        out["known_index"] = known_index
        out["keystream_len"] = len(ks)
        out["keystream_hex"] = ks.hex()
        decrypted: list[dict] = []
        for idx, ct in enumerate(cts):
            pt = bytes(a ^ b for a, b in zip(ct, ks))
            printable = sum(1 for ch in pt if 32 <= ch <= 126 or ch in (9, 10, 13))
            decrypted.append({
                "index": idx,
                "len": len(pt),
                "printable_ratio": round(printable / max(1, len(pt)), 4),
                "hex": pt.hex(),
                "text": pt.decode("utf-8", errors="replace"),
            })
        out["decrypted"] = decrypted
        return out

    # No known plaintext: report pairwise XOR hints and space-crib printable score
    pairs: list[dict] = []
    for i in range(len(cts)):
        for j in range(i + 1, len(cts)):
            xr = bytes(a ^ b for a, b in zip(cts[i], cts[j]))
            alpha_hits = sum(1 for b in xr if (65 <= b <= 90) or (97 <= b <= 122))
            pairs.append({
                "pair": [i, j],
                "overlap_len": len(xr),
                "xor_hex_prefix": xr[:64].hex(),
                "ascii_letter_ratio": round(alpha_hits / max(1, len(xr)), 4),
            })
    out["pairwise_xor"] = pairs[:20]
    return out


# --------------------------------------------------------------------------- #
# Batch GCD & Modular Square Root (Tonelli-Shanks + Hensel + Rabin CRT)
# --------------------------------------------------------------------------- #

def _parse_int_list(raw_text: str) -> list[int]:
    txt = raw_text.strip()
    if not txt:
        return []
    if txt.startswith("["):
        arr = json.loads(txt)
        return [int(str(x), 0) for x in arr if str(x).strip()]
    tokens = [t.strip() for t in re.split(r"[\s,;]+", txt) if t.strip()]
    out_vals: list[int] = []
    for tok in tokens:
        if "=" in tok:
            tok = tok.split("=", 1)[1].strip()
        if tok:
            out_vals.append(int(tok, 0))
    return out_vals


def _product_tree(xs: list[int]) -> list[list[int]]:
    tree = [list(xs)]
    while len(tree[-1]) > 1:
        prev = tree[-1]
        nxt: list[int] = []
        for i in range(0, len(prev), 2):
            if i + 1 < len(prev):
                nxt.append(prev[i] * prev[i + 1])
            else:
                nxt.append(prev[i])
        tree.append(nxt)
    return tree


def _remainder_tree_gcds(xs: list[int]) -> list[int]:
    """Bernstein's batch GCD algorithm via product & remainder trees."""
    n = len(xs)
    if n < 2:
        return [1] * n
    tree = _product_tree(xs)
    rems = tree[-1]
    for level in range(len(tree) - 2, -1, -1):
        nodes = tree[level]
        nxt: list[int] = []
        for i, node in enumerate(nodes):
            sq = node * node
            nxt.append(rems[i // 2] % sq if sq else 0)
        rems = nxt
    out_g: list[int] = []
    for x, r in zip(xs, rems):
        if x <= 1:
            out_g.append(1)
        else:
            out_g.append(math.gcd(x, r // x))
    return out_g


def batch_gcd_factor(moduli: list[int], trial_limit: int = 10000) -> dict:
    """Factor multiple RSA moduli sharing a prime factor or small prime divisor."""
    k = len(moduli)
    if k == 0:
        return {"ok": False, "error": "no moduli provided"}
    factored: list[dict] = []
    seen_hits: set[int] = set()

    if k >= 32:
        gcds = _remainder_tree_gcds(moduli)
        for i, (n, g) in enumerate(zip(moduli, gcds)):
            if 1 < g < n:
                seen_hits.add(i)
                factored.append({
                    "index": i,
                    "n_bits": n.bit_length(),
                    "p": str(g),
                    "q": str(n // g),
                    "method": "shared_prime",
                })
    else:
        for i in range(k):
            ni = moduli[i]
            if ni <= 1:
                continue
            for j in range(i + 1, k):
                nj = moduli[j]
                if ni == nj or nj <= 1:
                    continue
                g = math.gcd(ni, nj)
                if 1 < g < ni and i not in seen_hits:
                    seen_hits.add(i)
                    factored.append({
                        "index": i,
                        "n_bits": ni.bit_length(),
                        "p": str(g),
                        "q": str(ni // g),
                        "paired_with": j,
                        "method": "shared_prime",
                    })
                if 1 < g < nj and j not in seen_hits:
                    seen_hits.add(j)
                    factored.append({
                        "index": j,
                        "n_bits": nj.bit_length(),
                        "p": str(g),
                        "q": str(nj // g),
                        "paired_with": i,
                        "method": "shared_prime",
                    })

    if trial_limit >= 2:
        primes = _sieve_primes(min(trial_limit, 200_000))
        for i, n in enumerate(moduli):
            if i in seen_hits or n <= 1:
                continue
            for pr in primes:
                if pr * pr > n:
                    break
                if n % pr == 0 and pr < n:
                    seen_hits.add(i)
                    factored.append({
                        "index": i,
                        "n_bits": n.bit_length(),
                        "p": str(pr),
                        "q": str(n // pr),
                        "method": "small_factor",
                    })
                    break

    factored.sort(key=lambda r: r["index"])
    return {
        "ok": True,
        "count": k,
        "algorithm": "product_tree" if k >= 32 else "pairwise_gcd",
        "factored_count": len(factored),
        "factored": factored,
    }


def _tonelli_shanks_roots(a: int, p: int) -> list[int]:
    a %= p
    if a == 0:
        return [0]
    if p == 2:
        return [a]
    if pow(a, (p - 1) // 2, p) != 1:
        return []
    if p % 4 == 3:
        r = pow(a, (p + 1) // 4, p)
        return sorted({r, p - r})
    q = p - 1
    s = 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m = s
    c = pow(z, q, p)
    t = pow(a, q, p)
    r = pow(a, (q + 1) // 2, p)
    while t != 1:
        i = 1
        t2 = (t * t) % p
        while t2 != 1:
            t2 = (t2 * t2) % p
            i += 1
            if i >= m:
                return []
        b = pow(c, 1 << (m - i - 1), p)
        m = i
        c = (b * b) % p
        t = (t * c) % p
        r = (r * b) % p
    return sorted({r, p - r})


def _hensel_lift_sqrt(r: int, a: int, p: int, exp: int) -> list[int]:
    if exp <= 1:
        return [r % p]
    if p == 2:
        cur = {r % 2}
        for k in range(1, exp):
            mod_next = 1 << (k + 1)
            nxt: set[int] = set()
            for x in cur:
                for cand in (x, x + (1 << k)):
                    if (cand * cand - a) % mod_next == 0:
                        nxt.add(cand)
            cur = nxt
            if not cur:
                return []
        return sorted(cur)
    cur_r = r % p
    mod = p
    for _ in range(1, exp):
        mod_next = mod * p
        if cur_r % p == 0:
            if a % mod_next != 0:
                return []
            return []
        diff = (a - cur_r * cur_r) // mod
        t = (diff * pow(2 * cur_r, -1, p)) % p
        cur_r = (cur_r + t * mod) % mod_next
        mod = mod_next
    return [cur_r]


def _sqrt_mod_prime_power(a: int, p: int, exp: int) -> list[int]:
    base_roots = _tonelli_shanks_roots(a, p)
    if not base_roots:
        return []
    if exp == 1:
        return base_roots
    mod_pk = p ** exp
    if a % mod_pk == 0:
        half = (exp + 1) // 2
        step = p ** half
        return [k * step for k in range(min(16, mod_pk // step))]
    lifted: set[int] = set()
    for r0 in base_roots:
        for r in _hensel_lift_sqrt(r0, a, p, exp):
            if (r * r - a) % mod_pk == 0:
                lifted.add(r)
    return sorted(lifted)


def mod_sqrt_solve(
    a: int,
    p: int | None = None,
    exp: int = 1,
    factors_str: str | None = None,
) -> dict:
    """Solve x^2 ≡ a (mod p^exp) via Tonelli-Shanks, or mod N via CRT Rabin roots."""
    if factors_str:
        comps: list[tuple[int, int]] = []
        for item in re.split(r"[,;\s]+", factors_str.strip()):
            if not item:
                continue
            if ":" in item:
                ps, es = item.split(":", 1)
                comps.append((int(ps, 0), max(1, int(es, 0))))
            elif "^" in item:
                ps, es = item.split("^", 1)
                comps.append((int(ps, 0), max(1, int(es, 0))))
            else:
                comps.append((int(item, 0), 1))
        if not comps:
            return {"ok": False, "error": "empty --factors"}
        per_factor: list[tuple[int, list[int]]] = []
        N = 1
        for fp, fe in comps:
            if not _is_probable_prime(fp):
                return {"ok": False, "error": f"factor is not prime: {fp}"}
            mod_i = fp ** fe
            N *= mod_i
            rts = _sqrt_mod_prime_power(a, fp, fe)
            if not rts:
                return {"ok": True, "modulus": str(N), "solvable": False, "roots": []}
            per_factor.append((mod_i, rts))
        combos: list[int] = []
        total_combos = 1
        for _, rts in per_factor:
            total_combos *= len(rts)
        if total_combos > 256:
            return {"ok": False, "error": f"too many CRT root combinations ({total_combos} > 256)"}
        def _combine(idx: int, pairs: list[tuple[int, int]]) -> None:
            if idx == len(per_factor):
                x_val, _ = crt(pairs)
                if (x_val * x_val - a) % N == 0:
                    combos.append(x_val)
                return
            mod_i, rts = per_factor[idx]
            for rv in rts:
                pairs.append((rv, mod_i))
                _combine(idx + 1, pairs)
                pairs.pop()
        _combine(0, [])
        uniq = sorted(set(combos))
    else:
        if p is None:
            return {"ok": False, "error": "provide --p or --factors"}
        if not _is_probable_prime(p):
            return {"ok": False, "error": f"modulus p is not prime: {p} (use --factors for composite N)"}
        exp_i = max(1, int(exp))
        N = p ** exp_i
        uniq = _sqrt_mod_prime_power(a, p, exp_i)

    ascii_hits: list[dict] = []
    for r in uniq[:64]:
        if r > 0:
            rb = r.to_bytes((r.bit_length() + 7) // 8, "big")
            pr = sum(1 for c in rb if 32 <= c <= 126) / max(1, len(rb))
            if pr >= 0.85:
                ascii_hits.append({"root": str(r), "text": rb.decode("ascii", errors="replace")[:200]})
    return {
        "ok": True,
        "a": str(a),
        "modulus": str(N),
        "solvable": bool(uniq),
        "root_count": len(uniq),
        "roots": [str(r) for r in uniq[:64]],
        "ascii_candidates": ascii_hits,
    }


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _int_arg(v: str) -> int:
    return int(v, 0)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    ap = argparse.ArgumentParser(prog="lattice_math", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("lll", help="LLL-reduce an integer basis matrix")
    p.add_argument("--matrix", required=True, help="JSON list of row vectors")
    p.add_argument("--delta-num", type=int, default=3)
    p.add_argument("--delta-den", type=int, default=4)

    p = sub.add_parser("cvp", help="Babai nearest-plane CVP")
    p.add_argument("--matrix", required=True)
    p.add_argument("--target", required=True)

    p = sub.add_parser("wiener", help="RSA small-d Wiener attack")
    p.add_argument("--e", type=_int_arg, required=True)
    p.add_argument("--n", type=_int_arg, required=True)

    p = sub.add_parser("common-mod", help="RSA common modulus attack")
    p.add_argument("--n", type=_int_arg, required=True)
    p.add_argument("--e1", type=_int_arg, required=True)
    p.add_argument("--c1", type=_int_arg, required=True)
    p.add_argument("--e2", type=_int_arg, required=True)
    p.add_argument("--c2", type=_int_arg, required=True)

    p = sub.add_parser("hastad", help="RSA Hastad broadcast attack")
    p.add_argument("--e", type=_int_arg, required=True)
    p.add_argument("--pairs", required=True, help="JSON [[n1,c1],[n2,c2],...]")

    p = sub.add_parser("fermat", help="RSA Fermat factorization")
    p.add_argument("--n", type=_int_arg, required=True)
    p.add_argument("--steps", type=int, default=200_000)

    p = sub.add_parser("crt", help="Chinese Remainder Theorem")
    p.add_argument("--pairs", required=True, help="JSON [[r1,m1],[r2,m2],...]")

    p = sub.add_parser("bsgs", help="Baby-step Giant-step discrete log")
    p.add_argument("--g", type=_int_arg, required=True)
    p.add_argument("--h", type=_int_arg, required=True)
    p.add_argument("--p", type=_int_arg, required=True)
    p.add_argument("--order", type=_int_arg)

    p = sub.add_parser("knapsack", help="LLL subset-sum solver")
    p.add_argument("--weights", required=True, help="JSON list of weights")
    p.add_argument("--target", type=_int_arg, required=True)

    p = sub.add_parser("coppersmith", help="Univariate small-roots solver mod N")
    p.add_argument("--coeffs", required=True, help="JSON ascending [a0,a1,...,ad]")
    p.add_argument("--n", type=_int_arg, required=True)
    p.add_argument("--x", type=_int_arg, required=True)
    p.add_argument("--m", type=int, default=3)
    p.add_argument("--t", type=int, default=1)

    p = sub.add_parser("known-factor", help="Coppersmith known-partial-factor RSA solver (high prefix or low suffix)")
    p.add_argument("--n", type=_int_arg, required=True)
    p.add_argument("--unknown-bits", type=int, required=True)
    p.add_argument("--prefix", type=_int_arg)
    p.add_argument("--suffix", type=_int_arg)
    p.add_argument("--known-low-bits", type=int)
    p.add_argument("--m", type=int, default=4)
    p.add_argument("--t", type=int, default=4)
    p.add_argument("--e", type=_int_arg)
    p.add_argument("--c", type=_int_arg)

    p = sub.add_parser("lcg-crack", help="Recover LCG (m, a, c) from consecutive states")
    p.add_argument("--states", required=True, help="JSON list of consecutive LCG outputs")
    p.add_argument("--m", type=_int_arg)
    p.add_argument("--predict", type=int, default=5)

    p = sub.add_parser("gf-solve", help="Exact Gauss-Jordan linear system solver over GF(p)")
    p.add_argument("--matrix", required=True, help="JSON 2D coefficient matrix")
    p.add_argument("--rhs", required=True, help="JSON RHS vector")
    p.add_argument("--p", type=_int_arg, required=True)

    p = sub.add_parser("berlekamp-welch", help="Noisy polynomial recovery (deg < k) over GF(p)")
    p.add_argument("--points", required=True, help="JSON [[x0,y0],...]")
    p.add_argument("--k", type=int, required=True, help="number of polynomial coefficients (deg < k)")
    p.add_argument("--p", type=_int_arg, required=True)
    p.add_argument("--max-errors", type=int)

    p = sub.add_parser("ortho-hss", help="Nguyen-Stern orthogonal lattice Hidden Subset Sum solver")
    p.add_argument("--samples", required=True, help="JSON list of subset-sum samples")
    p.add_argument("--n-vars", type=int, required=True)
    p.add_argument("--modulus", type=_int_arg)
    p.add_argument("--scale-bits", type=int)

    p = sub.add_parser("ecc-solve", help="ECC/SM2 nonce reuse, Smart anomalous curve, Pohlig-Hellman DLP")
    p.add_argument("--p", type=_int_arg)
    p.add_argument("--a", type=_int_arg)
    p.add_argument("--b", type=_int_arg)
    p.add_argument("--gx", type=_int_arg)
    p.add_argument("--gy", type=_int_arg)
    p.add_argument("--qx", type=_int_arg)
    p.add_argument("--qy", type=_int_arg)
    p.add_argument("--order", type=_int_arg)
    p.add_argument("--sig1", help="r1,s1,z1 (dec or 0x hex)")
    p.add_argument("--sig2", help="r2,s2,z2 (dec or 0x hex)")
    p.add_argument("--n", type=_int_arg)
    p.add_argument("--sm2", action="store_true")

    p = sub.add_parser("hnp-solve", help="Kannan-embedding Hidden Number Problem / biased-nonce ECDSA")
    p.add_argument("--n", type=_int_arg, required=True)
    p.add_argument("--leak-bits", type=int)
    p.add_argument("--bound", type=_int_arg)
    p.add_argument("--sigs", help="JSON [[r,s,z],...]")
    p.add_argument("--samples", help="JSON [[t,u],...]")
    p.add_argument("--known-msb", type=_int_arg, default=0)

    p = sub.add_parser("bm-lfsr", help="Exact GF(p) Berlekamp-Massey LFSR recovery")
    p.add_argument("--seq", required=True, help="JSON list of ints or 01 bitstring")
    p.add_argument("--p", type=_int_arg, default=2)
    p.add_argument("--predict", type=int, default=16)

    p = sub.add_parser("franklin-reiter", help="Franklin-Reiter related-message RSA attack")
    p.add_argument("--n", type=_int_arg, required=True)
    p.add_argument("--e", type=_int_arg, required=True)
    p.add_argument("--c1", type=_int_arg, required=True)
    p.add_argument("--c2", type=_int_arg, required=True)
    p.add_argument("--a", type=_int_arg, default=1)
    p.add_argument("--b", type=_int_arg, required=True)

    p = sub.add_parser("cpa-aes", help="Vectorized Round-1 AES-128 S-box HW CPA attack")
    p.add_argument("--traces", required=True, help=".npy or .npz path")
    p.add_argument("--plaintexts", help=".npy path (optional when --traces is .npz)")

    p = sub.add_parser("mt19937", help="Untemper MT19937 or clone Python random state from >=624 32-bit outputs")
    p.add_argument("--untemper", type=_int_arg, help="single 32-bit output to untemper")
    p.add_argument("--outputs", help="JSON list of >=624 32-bit outputs")
    p.add_argument("--outputs-file", help="path to JSON file or newline-separated 32-bit outputs")
    p.add_argument("--predict", type=int, default=5)

    p = sub.add_parser("lwe-solve", help="Primal Kannan-embedding LLL solver for small-noise LWE (b = A*s + e mod q)")
    p.add_argument("--A", required=True, help="JSON 2D integer matrix (m x n)")
    p.add_argument("--b", required=True, help="JSON 1D integer vector (len m)")
    p.add_argument("--q", type=_int_arg, required=True)
    p.add_argument("--weight", type=int)

    p = sub.add_parser("pollard-p1", help="Pollard p-1 factorization for smooth p-1 moduli")
    p.add_argument("--n", type=_int_arg, required=True)
    p.add_argument("--B1", type=int, default=100000)
    p.add_argument("--B2", type=int, default=0)

    p = sub.add_parser("pollard-rho", help="Brent Pollard-Rho recursive factorization with Miller-Rabin verification")
    p.add_argument("--n", type=_int_arg, required=True)
    p.add_argument("--max-steps", type=int, default=200000)
    p.add_argument("--seed", type=int, default=2)

    p = sub.add_parser("rsa-dp-leak", help="Factor RSA modulus n from leaked CRT exponent dp or private exponent d")
    p.add_argument("--n", type=_int_arg, required=True)
    p.add_argument("--e", type=_int_arg, required=True)
    p.add_argument("--dp", type=_int_arg)
    p.add_argument("--d", type=_int_arg)
    p.add_argument("--c", type=_int_arg)

    p = sub.add_parser("small-order", help="Find a small-order element g mod prime p (order divides p-1)")
    p.add_argument("--p", type=_int_arg, required=True)
    p.add_argument("--order", type=_int_arg)

    p = sub.add_parser("rsa-pad-root", help="Remove known multiplicative/trailing-zero RSA factor and take exact integer e-th root")
    p.add_argument("--n", type=_int_arg, required=True)
    p.add_argument("--e", type=_int_arg, required=True)
    p.add_argument("--c", type=_int_arg, required=True)
    p.add_argument("--tail-bytes", type=int, default=0)
    p.add_argument("--scale", type=_int_arg)

    p = sub.add_parser("ckks-inspect", help="Inspect/decrypt serialized TenSEAL CKKS context + vector and optionally solve A.T @ m = y - r")
    p.add_argument("--context", required=True, help="raw bytes or Python b'...' repr file")
    p.add_argument("--ciphertext", help="raw bytes or Python b'...' repr file")
    p.add_argument("--matrix", help="optional JSON 2D matrix A")
    p.add_argument("--offset", help="optional JSON 1D vector r")

    p = sub.add_parser("dlog-ph", help="Pohlig-Hellman discrete logarithm solver in Z_p* for smooth p-1")
    p.add_argument("--g", type=_int_arg, required=True)
    p.add_argument("--h", type=_int_arg, required=True)
    p.add_argument("--p", type=_int_arg, required=True)
    p.add_argument("--factors", help="optional prime factorization of p-1 as 'q1:e1,q2:e2'")
    p.add_argument("--max-factor-steps", type=int, default=200000)

    p = sub.add_parser("stream-xor", help="Stream-cipher keystream-reuse analyzer (known-plaintext XOR or pairwise crib hints)")
    p.add_argument("--ciphers-hex", help="comma-separated hex ciphertexts")
    p.add_argument("--file", help="file with one hex ciphertext per line")
    p.add_argument("--known-ascii", help="known plaintext ASCII string")
    p.add_argument("--known-hex", help="known plaintext hex string")
    p.add_argument("--known-index", type=int, default=0)

    p = sub.add_parser("batch-gcd", help="Batch GCD shared-prime RSA factorization across multiple moduli (product tree or pairwise)")
    p.add_argument("--moduli", help="JSON list or comma/whitespace-separated RSA moduli")
    p.add_argument("--file", help="path containing RSA moduli (JSON list or one per line)")
    p.add_argument("--trial-limit", type=int, default=10000, help="small-prime trial division bound")

    p = sub.add_parser("mod-sqrt", help="Modular square root (Tonelli-Shanks + Hensel lift + composite Rabin/Blum CRT)")
    p.add_argument("--a", type=_int_arg, required=True)
    p.add_argument("--p", type=_int_arg, help="prime modulus")
    p.add_argument("--exp", type=int, default=1, help="exponent for prime-power modulus p^exp")
    p.add_argument("--factors", help="comma-separated prime factors 'p,q' or 'p:e,q:e' for composite CRT Rabin roots")

    args = ap.parse_args(argv)
    out: dict = {"gmpy2": _HAS_GMPY2}

    if args.cmd == "lll":
        mat = [[int(v) for v in r] for r in json.loads(args.matrix)]
        out["reduced"] = lll_reduce(mat, args.delta_num, args.delta_den)
    elif args.cmd == "cvp":
        mat = [[int(v) for v in r] for r in json.loads(args.matrix)]
        tgt = [int(v) for v in json.loads(args.target)]
        out["closest"] = babai_cvp(mat, tgt)
    elif args.cmd == "wiener":
        out["result"] = wiener_attack(args.e, args.n)
    elif args.cmd == "common-mod":
        out["m"] = common_modulus_attack(args.n, args.e1, args.c1, args.e2, args.c2)
    elif args.cmd == "hastad":
        pairs = [(int(a), int(b)) for a, b in json.loads(args.pairs)]
        out["m"] = hastad_broadcast(args.e, pairs)
    elif args.cmd == "fermat":
        res = fermat_factor(args.n, args.steps)
        out["factors"] = list(res) if res else None
    elif args.cmd == "crt":
        pairs = [(int(a), int(b)) for a, b in json.loads(args.pairs)]
        x_val, mod_val = crt(pairs)
        out["x"] = x_val
        out["modulus"] = mod_val
    elif args.cmd == "bsgs":
        out["x"] = bsgs(args.g, args.h, args.p, order=args.order)
    elif args.cmd == "knapsack":
        w = [int(v) for v in json.loads(args.weights)]
        out["bits"] = solve_knapsack(w, args.target)
    elif args.cmd == "coppersmith":
        coeffs = [int(v) for v in json.loads(args.coeffs)]
        out.update(small_roots_univariate(coeffs, args.n, args.x, m=args.m, t=args.t))
    elif args.cmd == "known-factor":
        out.update(
            coppersmith_known_factor(
                args.n,
                args.unknown_bits,
                prefix=args.prefix,
                suffix=args.suffix,
                known_low_bits=args.known_low_bits,
                m=args.m,
                t=args.t,
                e=args.e,
                c=args.c,
            )
        )
    elif args.cmd == "lcg-crack":
        sts = [int(v) for v in json.loads(args.states)]
        out.update(lcg_crack(sts, m=args.m, predict=args.predict))
    elif args.cmd == "gf-solve":
        mat = [[int(v) for v in r] for r in json.loads(args.matrix)]
        rhs = [int(v) for v in json.loads(args.rhs)]
        out.update(gf_solve(mat, rhs, args.p))
    elif args.cmd == "berlekamp-welch":
        pts = [(int(a), int(b)) for a, b in json.loads(args.points)]
        out.update(berlekamp_welch(pts, args.k, args.p, max_errors=args.max_errors))
    elif args.cmd == "ortho-hss":
        smps = [int(v) for v in json.loads(args.samples)]
        out.update(ortho_hidden_subset_sum(smps, args.n_vars, modulus=args.modulus, scale_bits=args.scale_bits))
    elif args.cmd == "ecc-solve":
        def _parse_sig(s: str | None) -> tuple[int, int, int] | None:
            if not s:
                return None
            parts = [int(x.strip(), 0) for x in s.split(",")]
            if len(parts) != 3:
                raise ValueError("signature must be 'r,s,z'")
            return (parts[0], parts[1], parts[2])
        out.update(ecc_solve(
            p=args.p, a=args.a, b=args.b, gx=args.gx, gy=args.gy, qx=args.qx, qy=args.qy,
            order=args.order, sig1=_parse_sig(args.sig1), sig2=_parse_sig(args.sig2),
            n=args.n, sm2=bool(args.sm2),
        ))
    elif args.cmd == "hnp-solve":
        sg = [[int(str(x), 0) if isinstance(x, str) else int(x) for x in row] for row in json.loads(args.sigs)] if args.sigs else None
        sp = [[int(str(x), 0) if isinstance(x, str) else int(x) for x in row] for row in json.loads(args.samples)] if args.samples else None
        out.update(hnp_solve(args.n, leak_bits=args.leak_bits, bound=args.bound, sigs=sg, samples=sp, known_msb=args.known_msb))
    elif args.cmd == "bm-lfsr":
        sq_s = args.seq.strip()
        sq = json.loads(sq_s) if sq_s.startswith("[") else [int(ch) for ch in sq_s if ch in "0123456789"]
        out.update(berlekamp_massey_gfp(sq, p=args.p, predict=args.predict))
    elif args.cmd == "franklin-reiter":
        out.update(franklin_reiter(args.n, args.e, args.c1, args.c2, b=args.b, a=args.a))
    elif args.cmd == "cpa-aes":
        out.update(cpa_aes128(args.traces, args.plaintexts))
    elif args.cmd == "mt19937":
        if args.untemper is not None:
            out["untempered"] = _mt_untemper(args.untemper)
        else:
            raw_outs: list[int] = []
            if args.outputs:
                raw_outs = [int(v, 0) if isinstance(v, str) else int(v) for v in json.loads(args.outputs)]
            elif args.outputs_file:
                txt_o = Path(args.outputs_file).read_text(encoding="utf-8", errors="replace").strip()
                if txt_o.startswith("["):
                    raw_outs = [int(v, 0) if isinstance(v, str) else int(v) for v in json.loads(txt_o)]
                else:
                    raw_outs = [int(ln.strip(), 0) for ln in txt_o.splitlines() if ln.strip()]
            out.update(mt19937_crack(raw_outs, predict=args.predict))
    elif args.cmd == "lwe-solve":
        mat_a = [[int(v) for v in r] for r in json.loads(args.A)]
        vec_b = [int(v) for v in json.loads(args.b)]
        out.update(lwe_kannan_solve(mat_a, vec_b, args.q, weight=args.weight))
    elif args.cmd == "pollard-p1":
        out.update(pollard_pm1_factor(args.n, B1=args.B1, B2=args.B2))
    elif args.cmd == "pollard-rho":
        out.update(pollard_rho_factor(args.n, max_steps=args.max_steps, seed=args.seed))
    elif args.cmd == "rsa-dp-leak":
        out.update(rsa_dp_leak_solve(args.n, args.e, dp=args.dp, d=args.d, c=args.c))
    elif args.cmd == "small-order":
        out.update(small_order_element(args.p, order=args.order))
    elif args.cmd == "rsa-pad-root":
        out.update(rsa_pad_root(args.n, args.e, args.c, tail_bytes=args.tail_bytes, scale=args.scale))
    elif args.cmd == "ckks-inspect":
        out.update(ckks_inspect(args.context, ciphertext_file=args.ciphertext, matrix_file=args.matrix, offset_file=args.offset))
    elif args.cmd == "dlog-ph":
        out.update(dlog_pohlig_hellman(args.g, args.h, args.p, factors_str=args.factors, max_steps=args.max_factor_steps))
    elif args.cmd == "stream-xor":
        out.update(stream_xor_analyze(ciphers_hex=args.ciphers_hex, file_path=args.file, known_ascii=args.known_ascii, known_hex=args.known_hex, known_index=args.known_index))
    elif args.cmd == "batch-gcd":
        raw_mods = Path(args.file).read_text(encoding="utf-8", errors="replace") if args.file else (args.moduli or "")
        out.update(batch_gcd_factor(_parse_int_list(raw_mods), trial_limit=args.trial_limit))
    elif args.cmd == "mod-sqrt":
        out.update(mod_sqrt_solve(args.a, p=args.p, exp=args.exp, factors_str=args.factors))

    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
