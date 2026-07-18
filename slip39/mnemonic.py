"""SLIP-39-style mnemonic encoding: pack a share into 10-bit words and append
an RS1024 checksum.

Wire format of one share mnemonic:

    [ data words ...........................][ 3 checksum words ]
     ^ each word = 10 bits, big-endian, front zero-padded

The data payload is  bytes([x]) + value_bytes , where x (1..255) is the share
index.  Because x is non-zero it is always the most-significant byte, so the
original length is recovered exactly from the integer's bit-length -- no
separate length field is needed.

The checksum is RS1024, the Reed-Solomon-over-GF(1024) code specified by
SLIP-39.  It detects any run of corrupted words up to the code's distance and,
in particular, catches the single-word substitutions a human is likely to make
when transcribing a backup.  The customization string is "shamir", matching the
SLIP-39 spec.
"""

import secrets

from . import shamir
from .wordlist import WORDLIST, WORD_INDEX

_RADIX_BITS = 10
_CHECKSUM_WORDS = 3
_CUSTOMIZATION = [ord(c) for c in "shamir"]

# RS1024 generator coefficients (from the SLIP-39 specification).
_GEN = [
    0xE0E040,
    0x1C1C080,
    0x3838100,
    0x7070200,
    0xE0E0009,
    0x1C0C2412,
    0x38086C24,
    0x3090FC48,
    0x21B1F890,
    0x3F3F120,
]


class Slip39Error(Exception):
    """Base class for mnemonic decoding errors."""


class Slip39ChecksumError(Slip39Error):
    """Raised when a mnemonic fails RS1024 checksum verification."""


# --------------------------------------------------------------------------- #
# RS1024 checksum
# --------------------------------------------------------------------------- #
def _rs1024_polymod(values) -> int:
    chk = 1
    for v in values:
        b = chk >> 20
        chk = ((chk & 0xFFFFF) << 10) ^ v
        for i in range(10):
            chk ^= _GEN[i] if ((b >> i) & 1) else 0
    return chk


def _rs1024_create_checksum(data):
    values = _CUSTOMIZATION + list(data) + [0, 0, 0]
    polymod = _rs1024_polymod(values) ^ 1
    return [(polymod >> (10 * (2 - i))) & 1023 for i in range(3)]


def _rs1024_verify_checksum(data) -> bool:
    return _rs1024_polymod(_CUSTOMIZATION + list(data)) == 1


# --------------------------------------------------------------------------- #
# 10-bit word packing
# --------------------------------------------------------------------------- #
def _encode_share(x: int, value: bytes):
    if not (1 <= x <= 255):
        raise ValueError("share index must be in 1..255")
    payload = bytes([x]) + value
    value_int = int.from_bytes(payload, "big")
    n_words = (len(payload) * 8 + _RADIX_BITS - 1) // _RADIX_BITS
    data = [
        (value_int >> (_RADIX_BITS * (n_words - 1 - i))) & 1023
        for i in range(n_words)
    ]
    return data + _rs1024_create_checksum(data)


def _decode_share(indices):
    if len(indices) <= _CHECKSUM_WORDS:
        raise Slip39Error("mnemonic is too short")
    if not _rs1024_verify_checksum(indices):
        raise Slip39ChecksumError("RS1024 checksum verification failed")

    data = indices[:-_CHECKSUM_WORDS]
    value_int = 0
    for idx in data:
        value_int = (value_int << _RADIX_BITS) | idx

    payload_len = max(1, (value_int.bit_length() + 7) // 8)
    payload = value_int.to_bytes(payload_len, "big")
    x = payload[0]
    if x == 0:
        raise Slip39Error("invalid share index 0")
    return x, payload[1:]


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
def mnemonic_from_share(x: int, value: bytes) -> str:
    return " ".join(WORDLIST[i] for i in _encode_share(x, value))


def share_from_mnemonic(mnemonic: str):
    words = mnemonic.strip().lower().split()
    indices = []
    for w in words:
        if w not in WORD_INDEX:
            raise Slip39Error("unknown word: {}".format(w))
        indices.append(WORD_INDEX[w])
    return _decode_share(indices)


def split_mnemonics(secret: bytes, threshold: int, count: int,
                    randfunc=secrets.token_bytes):
    """Split `secret` into `count` share mnemonics (any `threshold` recover)."""
    shares = shamir.split_secret(secret, threshold, count, randfunc)
    return [mnemonic_from_share(x, val) for x, val in shares]


def combine_mnemonics(mnemonics) -> bytes:
    """Recover the secret from a set of share mnemonics.

    Each mnemonic's checksum is verified first (raising Slip39ChecksumError on a
    corrupted share).  Supplying at least the threshold number of correct shares
    returns the true secret; supplying fewer returns a different value.
    """
    shares = [share_from_mnemonic(m) for m in mnemonics]
    return shamir.recover_secret(shares)
