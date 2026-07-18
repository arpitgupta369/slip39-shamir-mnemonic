# slip39-shamir-mnemonic

**Split a wallet seed into human-readable mnemonic shares and reconstruct it from any threshold - a from-scratch, SLIP-39-style Shamir backup in pure Python.**

## What this is

This is an educational reimplementation of the idea behind [SLIP-0039](https://github.com/satoshilabs/slips/blob/master/slip-0039.md) ("Shamir's Secret-Sharing for Mnemonic Codes"), the standard used by Trezor and other hardware wallets to back up a master seed. Instead of writing your 24-word BIP-39 seed on one piece of paper, you split it into *N* mnemonic shares such that any *T* of them reconstruct the seed and any *T-1* reveal nothing. It sits at the "key management / self-custody" layer of the crypto stack: the same secret-sharing math that protects exchange treasuries and multi-party wallets, shrunk to a readable reference you can audit line by line.

## How it works

The pipeline has three stages, each in its own module:

1. **Shamir Secret Sharing over GF(2^8)** (`shamir.py`). The secret is processed one byte at a time. For a threshold `T`, each secret byte `c0` becomes the constant term of a random degree-`(T-1)` polynomial over the AES field GF(256):

   ```
   f(x) = c0 + c1*x + c2*x^2 + ... + c_{T-1}*x^{T-1}      (arithmetic mod 0x11B)
   ```

   Coefficients `c1..c_{T-1}` come from a CSPRNG. Share `x` (an integer 1..255) stores `f(x)` for every byte. The secret is `f(0) = c0`, recovered from any `T` shares by **Lagrange interpolation at x = 0**. In GF(256), subtraction is XOR, so the interpolation weight for point `i` is `prod_{m!=i} x_m / (x_i XOR x_m)`. With fewer than `T` points every candidate secret stays equally consistent - that is Shamir's information-theoretic security.

2. **10-bit word encoding** (`mnemonic.py`, `wordlist.py`). Each share's bytes (`[index] + values`) are read as one big integer and repacked into 10-bit groups, big-endian, front zero-padded. Each 10-bit group (0..1023) indexes a **1024-word list**, so each word carries exactly 10 bits. Because the share index is non-zero it is always the top byte, letting the decoder recover the exact length without a separate length field.

3. **RS1024 checksum** (`mnemonic.py`). Three checksum words are appended using RS1024, the Reed-Solomon code over GF(1024) from the SLIP-39 spec (customization string `"shamir"`). It reliably catches the single-word substitutions and swaps a human makes when transcribing a backup, so a corrupted share is rejected *before* it can poison reconstruction.

## Features

- Pure Shamir Secret Sharing over GF(256), byte-wise, exactly as SLIP-39 does it.
- Configurable `T-of-N` split (any `1 <= T <= N <= 255`).
- 10-bit-per-word mnemonic encoding backed by a 1024-word list.
- RS1024 (Reed-Solomon over GF(1024)) checksum for typo/corruption detection.
- Cryptographically secure coefficient randomness via `secrets` - never the `random` module.
- Demonstrates that a sub-threshold share set produces a *wrong* secret, not the real one.
- A `--demo` command and a 12-case test suite that verify every claim above.
- Zero third-party dependencies - Python standard library only.

## Tech stack

- **Python 3.8+** (developed on 3.13), standard library only.
- `secrets` / `os.urandom` for secure randomness; `hashlib` for deterministic test vectors.
- No external packages, no build step.

## Installation

```bash
git clone https://github.com/arpitgupta369/slip39-shamir-mnemonic.git
cd slip39-shamir-mnemonic
python --version   # 3.8 or newer; no pip install needed (stdlib only)
```

## Usage

Run the end-to-end demonstration:

```bash
python -m slip39 --demo
```

Expected output (the mnemonic **words differ every run** because the Shamir coefficients come from a CSPRNG; the reconstruction results are stable):

```text
====================================================================
SLIP-39-style Shamir Mnemonic Backup  --  educational demo
====================================================================
Master secret (16 bytes) : 0f0e0d0c0b0a09080706050403020100
Scheme                   : 3-of-5

Generated 5 share mnemonics (words differ each run):
  share 1: baba boda boqi buqi dalu codo cota cufi bive cobe cewo cozo befu conu ceha buna buqi
  share 2: baba calu baze cure dacu biwa cego buva beri dasi bapo bidu ciru bewu cegi boro baha
  share 3: baba copa bohi ciza cuco bizu boha caso bedo coda cije cuvi cave cezi bura bonu biki
  share 4: babe beca cida cewo bepo boci dalo bumu cizu ceto boju bevo cocu ciqe boqi cuse bera
  share 5: babe bomi dada dare behe bodu beku cede cazu cepo daci dajo daqe bipo cihu cuwa baza

[1] Combine shares 1,3,5 (>= threshold)
    recovered : 0f0e0d0c0b0a09080706050403020100
    matches   : YES  [OK]

[2] Try ALL 10 distinct 3-of-5 subsets
    every subset recovers the secret : YES  [OK]

[3] Combine ONLY shares 1,2 (below threshold)
    recovered : ce9fc54950feec904fa40dc2a227535c
    matches   : NO  [OK]  (expected NO -- 2 shares reveal nothing)

[4] Corrupt one word of share 4 and re-read it
    original word 2 : beca
    changed  word 2 : bece
    result          : REJECTED by RS1024 checksum  [OK]

====================================================================
Done. Split, threshold recovery, sub-threshold failure, and
checksum-based corruption detection all behaved as expected.
====================================================================
```

Run the test suite:

```bash
python tests/test_slip39.py     # or:  pytest tests/
```

Use it as a library:

```python
from slip39 import split_mnemonics, combine_mnemonics

secret = bytes.fromhex("0f0e0d0c0b0a09080706050403020100")
shares = split_mnemonics(secret, threshold=3, count=5)   # 5 mnemonic strings
recovered = combine_mnemonics(shares[:3])                 # any 3 of them
assert recovered == secret
```

## Project structure

```
slip39-shamir-mnemonic/
|-- slip39/
|   |-- __init__.py        # public API exports
|   |-- __main__.py        # `python -m slip39 --demo` entry point
|   |-- gf256.py           # GF(2^8) arithmetic (log/exp tables, poly 0x11B)
|   |-- shamir.py          # Shamir split / Lagrange recover over GF(256)
|   |-- wordlist.py        # deterministic 1024-word (10-bit) list
|   |-- mnemonic.py        # 10-bit packing + RS1024 checksum + public API
|   `-- demo.py            # the --demo walkthrough
|-- tests/
|   `-- test_slip39.py     # 12 correctness tests (field, Shamir, encoding)
|-- README.md
|-- LICENSE
|-- requirements.txt
`-- .gitignore
```

## Security / Educational disclaimer

**This is an educational and reference implementation. It is NOT audited, NOT constant-time, and NOT suitable for production or for protecting real funds or real seeds.**

Documented simplifications versus the real SLIP-0039 standard:

- The 1024-word list is **synthetic** (deterministically generated four-letter tokens), not the official curated SLIP-39 English wordlist. The math and the 10-bit encoding are identical; swapping in the official list is the only change needed for wire compatibility.
- This implementation covers the core single-group pipeline. It does not implement SLIP-39's full share metadata (identifier, iteration exponent, group/member indices, extendable-backup flag) or the passphrase-based encryption of the master secret.
- Field and interpolation code is written for clarity, not side-channel resistance; it is **not constant-time** and may leak timing information.

All secret material (polynomial coefficients) is generated with Python's `secrets` module, a CSPRNG. The `random` module is never used for anything security-relevant. Do not put a real wallet seed through this code.

---

Built by **Arpit Gupta** - [GitHub](https://github.com/arpitgupta369) . [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/)
