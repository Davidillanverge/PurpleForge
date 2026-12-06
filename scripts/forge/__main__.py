"""Entrypoint for ``python -m forge``."""

import sys

from forge.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
