"""`python -m vsac` entry point (same behavior as the `vsac` console script)."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
