"""Command-line entry point:  python -m slip39 --demo"""

import argparse
import sys

from .demo import run_demo


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="slip39",
        description="SLIP-39-style Shamir mnemonic backup (educational).",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="run the split / reconstruct / corruption demonstration",
    )
    args = parser.parse_args(argv)

    if args.demo:
        run_demo()
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
