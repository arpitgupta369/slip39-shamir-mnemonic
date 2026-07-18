"""Correctness tests for the SLIP-39-style backup implementation.

Runs standalone (`python tests/test_slip39.py`) or under pytest.  A
deterministic, NON-cryptographic random function is used ONLY so the tests are
reproducible -- production code uses `secrets`.
"""

import hashlib
import os
import sys
from itertools import combinations

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from slip39 import gf256, shamir  # noqa: E402
from slip39.mnemonic import (  # noqa: E402
    Slip39ChecksumError,
    Slip39Error,
    _rs1024_create_checksum,
    _rs1024_verify_checksum,
    combine_mnemonics,
    mnemonic_from_share,
    share_from_mnemonic,
    split_mnemonics,
)
from slip39.wordlist import WORDLIST, WORD_INDEX  # noqa: E402


def make_randfunc(seed=b"slip39-tests"):
    """Deterministic byte stream -- for TEST REPRODUCIBILITY ONLY, not secure."""
    counter = [0]

    def randfunc(n: int) -> bytes:
        out = b""
        while len(out) < n:
            out += hashlib.sha256(seed + counter[0].to_bytes(8, "big")).digest()
            counter[0] += 1
        return out[:n]

    return randfunc


# --------------------------------------------------------------------------- #
# GF(256) field
# --------------------------------------------------------------------------- #
def test_gf256_inverse_and_division():
    for a in range(1, 256):
        assert gf256.mul(a, gf256.inv(a)) == 1
        assert gf256.div(a, a) == 1
        for b in range(1, 256, 17):
            assert gf256.div(gf256.mul(a, b), b) == a


def test_gf256_distributive():
    # a*(b+c) == a*b + a*c  for a spread of elements.
    for a in (1, 2, 7, 100, 255):
        for b in (3, 9, 128, 200):
            for c in (5, 11, 250):
                lhs = gf256.mul(a, gf256.add(b, c))
                rhs = gf256.add(gf256.mul(a, b), gf256.mul(a, c))
                assert lhs == rhs


# --------------------------------------------------------------------------- #
# Shamir over GF(256)
# --------------------------------------------------------------------------- #
def test_shamir_roundtrip_all_subsets():
    secret = bytes(range(16))
    shares = shamir.split_secret(secret, 3, 5, make_randfunc())
    for combo in combinations(range(5), 3):
        subset = [shares[i] for i in combo]
        assert shamir.recover_secret(subset) == secret


def test_shamir_subthreshold_fails():
    secret = bytes(range(16))
    shares = shamir.split_secret(secret, 3, 5, make_randfunc())
    # Two shares of a 3-of-5 scheme must NOT reconstruct the secret.
    assert shamir.recover_secret(shares[:2]) != secret


def test_shamir_threshold_one_is_plaintext():
    secret = b"\x2a\x99\x01"
    shares = shamir.split_secret(secret, 1, 4, make_randfunc())
    for x, val in shares:
        assert val == secret  # 1-of-n means every share IS the secret
        assert shamir.recover_secret([(x, val)]) == secret


# --------------------------------------------------------------------------- #
# RS1024 checksum
# --------------------------------------------------------------------------- #
def test_rs1024_self_consistent():
    data = [123, 4, 999, 0, 512, 77]
    checksum = _rs1024_create_checksum(data)
    assert _rs1024_verify_checksum(data + checksum)
    # Flip any single word -> verification must fail.
    corrupt = list(data) + list(checksum)
    corrupt[2] = (corrupt[2] + 1) % 1024
    assert not _rs1024_verify_checksum(corrupt)


# --------------------------------------------------------------------------- #
# Mnemonic encoding
# --------------------------------------------------------------------------- #
def test_share_encode_decode_roundtrip():
    for x in (1, 2, 7, 128, 255):
        for length in (1, 2, 15, 16, 32):
            value = make_randfunc(bytes([x, length]))(length)
            mnemonic = mnemonic_from_share(x, value)
            rx, rval = share_from_mnemonic(mnemonic)
            assert rx == x
            assert rval == value


def test_words_are_valid_and_10_bit():
    assert len(WORDLIST) == 1024
    assert len(set(WORDLIST)) == 1024
    mnemonic = mnemonic_from_share(3, bytes(range(16)))
    for w in mnemonic.split():
        assert w in WORD_INDEX


def test_corrupted_word_rejected():
    mnemonic = mnemonic_from_share(4, bytes(range(16)))
    words = mnemonic.split()
    words[1] = WORDLIST[(WORD_INDEX[words[1]] + 1) % 1024]
    try:
        share_from_mnemonic(" ".join(words))
        assert False, "corrupted mnemonic was accepted"
    except Slip39ChecksumError:
        pass


def test_unknown_word_rejected():
    mnemonic = mnemonic_from_share(1, b"\x01\x02\x03")
    words = mnemonic.split()
    words[0] = "notaword"
    try:
        share_from_mnemonic(" ".join(words))
        assert False, "unknown word was accepted"
    except Slip39Error:
        pass


# --------------------------------------------------------------------------- #
# Full pipeline
# --------------------------------------------------------------------------- #
def test_full_split_combine_all_triples():
    secret = bytes.fromhex("0f0e0d0c0b0a09080706050403020100")
    mnemonics = split_mnemonics(secret, 3, 5, make_randfunc())
    for combo in combinations(range(5), 3):
        assert combine_mnemonics([mnemonics[i] for i in combo]) == secret


def test_full_subthreshold_fails():
    secret = bytes.fromhex("0f0e0d0c0b0a09080706050403020100")
    mnemonics = split_mnemonics(secret, 3, 5, make_randfunc())
    assert combine_mnemonics(mnemonics[:2]) != secret


def _run_all():
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    passed = 0
    for t in tests:
        t()
        print("  PASS  {}".format(t.__name__))
        passed += 1
    print("\n{} / {} tests passed.".format(passed, len(tests)))
    return 0


if __name__ == "__main__":
    sys.exit(_run_all())
