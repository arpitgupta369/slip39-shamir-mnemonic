"""A deterministic 1024-word list for 10-bit-per-word encoding.

Each mnemonic word carries exactly 10 bits, so the list must hold 2^10 = 1024
distinct tokens.

NOTE (documented simplification): this is a SYNTHETIC, generated wordlist, NOT
the official SLIP-39 English wordlist.  Every token is a distinct four-letter
consonant-vowel-consonant-vowel string.  Because all tokens are four letters
and generated in order without repeats, they are unique in their first four
letters -- the property SLIP-39 relies on for typo tolerance.  Swapping in the
official 1024-word list would make the encoding wire-compatible with real
SLIP-39; the pipeline (Shamir + 10-bit packing + RS1024) is unchanged.
"""

_CONSONANTS = "bcdfghjklmnpqrstvwz"  # 19
_VOWELS = "aeiou"                     # 5
# 19 * 5 * 19 * 5 = 9025 possible tokens, far more than the 1024 we need.


def _generate():
    words = []
    for c1 in _CONSONANTS:
        for v1 in _VOWELS:
            for c2 in _CONSONANTS:
                for v2 in _VOWELS:
                    words.append(c1 + v1 + c2 + v2)
                    if len(words) == 1024:
                        return words
    return words


WORDLIST = _generate()
assert len(WORDLIST) == 1024, "wordlist must contain exactly 1024 words"
assert len(set(WORDLIST)) == 1024, "wordlist must be free of duplicates"

WORD_INDEX = {word: index for index, word in enumerate(WORDLIST)}
