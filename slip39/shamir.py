"""Shamir Secret Sharing over GF(2^8), applied byte-by-byte (SLIP-39 style).

For a threshold T, each byte of the secret becomes the constant term c0 of an
independent degree (T-1) polynomial

    f(x) = c0 + c1*x + c2*x^2 + ... + c_{T-1}*x^{T-1}   (all math in GF(256))

with c1..c_{T-1} chosen uniformly at random.  Share number `x` (1..255) is the
tuple (x, [f_byte(x) for each byte]).  The secret is f(0) = c0, recovered by
Lagrange interpolation at x = 0.  Any T shares reconstruct it; any T-1 shares
reveal nothing (every candidate secret remains equally consistent).

SECURITY: coefficient randomness comes from `secrets.token_bytes` (a CSPRNG),
never the `random` module.  This code is for education, is not constant-time,
and must not guard real funds.
"""

import secrets

from . import gf256


def _eval_poly(coeffs, x: int) -> int:
    """Evaluate a GF(256) polynomial at x using Horner's method."""
    acc = 0
    for c in reversed(coeffs):
        acc = gf256.add(gf256.mul(acc, x), c)
    return acc


def split_secret(secret: bytes, threshold: int, count: int, randfunc=secrets.token_bytes):
    """Split `secret` into `count` shares; any `threshold` reconstruct it.

    Returns a list of (x, value_bytes) tuples with x in 1..count.
    `randfunc(n)` must return n cryptographically-random bytes.
    """
    if not (1 <= threshold <= count <= 255):
        raise ValueError("require 1 <= threshold <= count <= 255")

    shares = [(x, bytearray(len(secret))) for x in range(1, count + 1)]
    for j, secret_byte in enumerate(secret):
        # constant term = the secret byte; higher coefficients are random.
        coeffs = [secret_byte] + list(randfunc(threshold - 1))
        for idx, x in enumerate(range(1, count + 1)):
            shares[idx][1][j] = _eval_poly(coeffs, x)
    return [(x, bytes(val)) for x, val in shares]


def recover_secret(shares) -> bytes:
    """Reconstruct the secret by Lagrange interpolation at x = 0.

    `shares` is an iterable of (x, value_bytes).  Providing exactly `threshold`
    correct shares yields the true secret; providing FEWER points silently
    interpolates a lower-degree polynomial and returns a *different* value --
    which is precisely why a sub-threshold set cannot recover the secret.
    """
    shares = list(shares)
    if not shares:
        raise ValueError("no shares provided")
    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate share indices")

    length = len(shares[0][1])
    if any(len(v) != length for _, v in shares):
        raise ValueError("shares have differing lengths")

    secret = bytearray(length)
    for j in range(length):
        acc = 0
        for i, (xi, yi) in enumerate(shares):
            num = 1  # product of (0 - xm) == product of xm
            den = 1  # product of (xi - xm) == product of (xi XOR xm)
            for m, (xm, _) in enumerate(shares):
                if m == i:
                    continue
                num = gf256.mul(num, xm)
                den = gf256.mul(den, gf256.add(xi, xm))
            lagrange = gf256.div(num, den)
            acc = gf256.add(acc, gf256.mul(yi[j], lagrange))
        secret[j] = acc
    return bytes(secret)
