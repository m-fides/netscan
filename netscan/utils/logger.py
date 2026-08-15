"""
logger.py
=========

Centralised logging configuration for NetScan.

A single ``get_logger`` helper is used everywhere so that verbosity can be
controlled from one place (the CLI ``-v`` flag) and so error handling in the
scanner modules can log context instead of silently swallowing exceptions.
"""

from __future__ import annotations

import logging
import sys

_CONFIGURED = False


def configure(verbose: bool = False) -> None:
    """Configure the root NetScan logger once, at program start."""
    global _CONFIGURED
    if _CONFIGURED:
        return
    level = logging.DEBUG if verbose else logging.INFO
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
    root = logging.getLogger("netscan")
    root.setLevel(level)
    root.addHandler(handler)
    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    """Return a child logger under the ``netscan`` namespace."""
    return logging.getLogger(f"netscan.{name}")
