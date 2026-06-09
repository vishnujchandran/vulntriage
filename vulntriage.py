#!/usr/bin/env python3
"""Backward-compatible local launcher.

Prefer installed CLI:
  vulntriage --help
"""

from vulntriage.cli import main


if __name__ == "__main__":
    raise SystemExit(main())
