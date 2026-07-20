"""
detectors/bytecode_analyzer/hexutil.py

Shared hex-string helpers for the bytecode analyzer.

Exists because `s.lstrip("0x")` is not a prefix strip — it removes *every*
leading "0" and "x" character. That silently corrupts any hex value with a
meaningful leading zero: the ERC-20 `approve` selector "095ea7b3" becomes
"95ea7b3" (odd length, unparseable), and bytecode beginning "0x00.." loses
real opcodes, shifting every downstream PC offset.

Usage:
    from detectors.bytecode_analyzer.hexutil import strip_0x
"""

from __future__ import annotations


def strip_0x(value: str) -> str:
    """Remove a single leading '0x'/'0X' prefix, preserving all leading zeros."""
    if value.startswith(("0x", "0X")):
        return value[2:]
    return value
