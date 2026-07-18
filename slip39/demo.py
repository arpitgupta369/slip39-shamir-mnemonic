"""Runnable demonstration of the SLIP-39-style backup pipeline.

Run with:  python -m slip39 --demo
"""

from itertools import combinations

from .mnemonic import (
    Slip39ChecksumError,
    combine_mnemonics,
    share_from_mnemonic,
    split_mnemonics,
)
from .wordlist import WORDLIST, WORD_INDEX


def _rule(char="="):
    print(char * 68)


def run_demo() -> None:
    _rule()
    print("SLIP-39-style Shamir Mnemonic Backup  --  educational demo")
    _rule()

    # A fixed 16-byte master secret so the reconstruction result is stable.
    # (The mnemonic WORDS below still change every run because the Shamir
    #  coefficients come from `secrets`, a CSPRNG -- that is the point.)
    secret = bytes.fromhex("0f0e0d0c0b0a09080706050403020100")
    threshold, count = 3, 5
    print("Master secret (16 bytes) : " + secret.hex())
    print("Scheme                   : {}-of-{}".format(threshold, count))
    print()

    mnemonics = split_mnemonics(secret, threshold, count)
    print("Generated {} share mnemonics (words differ each run):".format(count))
    for i, m in enumerate(mnemonics, 1):
        print("  share {}: {}".format(i, m))
    print()

    # 1) Reconstruct from a valid threshold subset (shares 1, 3, 5).
    subset = [mnemonics[0], mnemonics[2], mnemonics[4]]
    recovered = combine_mnemonics(subset)
    ok = recovered == secret
    print("[1] Combine shares 1,3,5 (>= threshold)")
    print("    recovered : {}".format(recovered.hex()))
    print("    matches   : {}".format("YES  [OK]" if ok else "NO  [FAIL]"))
    print()

    # 2) Every 3-of-5 subset must reconstruct the same secret.
    all_ok = all(
        combine_mnemonics([mnemonics[i] for i in combo]) == secret
        for combo in combinations(range(count), threshold)
    )
    total = sum(1 for _ in combinations(range(count), threshold))
    print("[2] Try ALL {} distinct 3-of-5 subsets".format(total))
    print("    every subset recovers the secret : {}".format(
        "YES  [OK]" if all_ok else "NO  [FAIL]"))
    print()

    # 3) A sub-threshold set (2 shares) cannot recover the secret.
    wrong = combine_mnemonics([mnemonics[0], mnemonics[1]])
    print("[3] Combine ONLY shares 1,2 (below threshold)")
    print("    recovered : {}".format(wrong.hex()))
    print("    matches   : {}  (expected NO -- 2 shares reveal nothing)".format(
        "YES  [FAIL]" if wrong == secret else "NO  [OK]"))
    print()

    # 4) Corrupt a single word and let the RS1024 checksum catch it.
    words = mnemonics[3].split()
    bad = words[:]
    bad[1] = WORDLIST[(WORD_INDEX[words[1]] + 1) % 1024]  # flip one data word
    corrupt = " ".join(bad)
    print("[4] Corrupt one word of share 4 and re-read it")
    print("    original word 2 : {}".format(words[1]))
    print("    changed  word 2 : {}".format(bad[1]))
    try:
        share_from_mnemonic(corrupt)
        print("    result          : ACCEPTED  [FAIL - checksum missed it]")
    except Slip39ChecksumError:
        print("    result          : REJECTED by RS1024 checksum  [OK]")
    print()

    _rule()
    print("Done. Split, threshold recovery, sub-threshold failure, and")
    print("checksum-based corruption detection all behaved as expected.")
    _rule()
