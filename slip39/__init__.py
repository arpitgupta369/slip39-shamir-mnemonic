"""SLIP-39-style Shamir mnemonic backup (educational reference implementation)."""

from .mnemonic import (
    Slip39ChecksumError,
    Slip39Error,
    combine_mnemonics,
    mnemonic_from_share,
    share_from_mnemonic,
    split_mnemonics,
)
from .shamir import recover_secret, split_secret
from .wordlist import WORDLIST

__all__ = [
    "split_mnemonics",
    "combine_mnemonics",
    "mnemonic_from_share",
    "share_from_mnemonic",
    "split_secret",
    "recover_secret",
    "Slip39Error",
    "Slip39ChecksumError",
    "WORDLIST",
]

__version__ = "1.0.0"
