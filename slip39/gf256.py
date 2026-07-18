"""Arithmetic in the finite field GF(2^8).

SLIP-39 (and this educational clone) performs Shamir Secret Sharing one byte
at a time over GF(2^8), the same 256-element field used by AES.  Field
elements are bytes (0..255); the reducing polynomial is

    x^8 + x^4 + x^3 + x + 1   ==   0x11B

Addition/subtraction in a characteristic-2 field is just XOR.  Multiplication
is done with precomputed log/exp tables using 3 (0x03) as a generator of the
multiplicative group, which is a known primitive element for this polynomial.

This is a reference implementation for learning: it is NOT constant-time and
must not be used for production key handling.
"""

# exp table is doubled in length (0..510) so multiplication never needs a mod.
_EXP = [0] * 512
_LOG = [0] * 256


def _build_tables() -> None:
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        # Multiply x by the generator 3 = (x * 2) XOR x, reduced mod 0x11B.
        x2 = x << 1
        if x2 & 0x100:
            x2 ^= 0x11B
        x = x2 ^ x
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]


_build_tables()


def add(a: int, b: int) -> int:
    """Addition == subtraction == XOR in GF(2^8)."""
    return a ^ b


def mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("GF(256) division by zero")
    if a == 0:
        return 0
    return _EXP[_LOG[a] - _LOG[b] + 255]


def inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("GF(256) has no inverse of 0")
    return _EXP[255 - _LOG[a]]
