# detectors/bytecode_analyzer/decompiler.py
"""
EVM bytecode decompiler wrapper.

Uses panoramix-decompiler to convert raw EVM bytecode into
human-readable pseudocode (Pythonic Solidity approximation).

If panoramix output is low-confidence or fails, falls back to
a raw pyevmasm disassembly dump. In both cases, the Claude scanner
can work with the output: pseudocode is preferred (more semantic),
raw disassembly still allows pattern-level analysis.

Usage:
    from detectors.bytecode_analyzer.decompiler import BytecodeDecompiler
    d = BytecodeDecompiler()
    result = d.decompile(bytecode_hex)
    # result['pseudocode']      — human-readable pseudocode (preferred)
    # result['disassembly']     — raw opcode listing (always present)
    # result['method']          — 'panoramix' | 'disassembly_only'
    # result['success']         — bool
"""

import logging
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger(__name__)


def _raw_disassembly(hex_str: str) -> str:
    """Return a formatted disassembly string using pyevmasm."""
    from pyevmasm import disassemble_all
    try:
        instrs = list(disassemble_all(bytes.fromhex(hex_str)))
        lines = []
        for instr in instrs:
            operands = f" {hex(instr.operand)}" if instr.operand is not None else ""
            lines.append(f"0x{instr.pc:04x}: {instr.name}{operands}")
        return "\n".join(lines)
    except Exception as e:
        return f"; disassembly failed: {e}"


class BytecodeDecompiler:
    """
    Wraps panoramix to produce pseudocode from EVM bytecode.
    Falls back to raw disassembly if panoramix fails or returns
    low-quality output.
    """

    def decompile(self, bytecode_hex: str) -> Dict[str, Any]:
        """
        Decompile EVM bytecode.

        Args:
            bytecode_hex: Raw bytecode hex (with or without 0x prefix).

        Returns:
            {
                "pseudocode":     str,   # best human-readable representation
                "disassembly":    str,   # raw opcode listing
                "method":         str,   # 'panoramix' | 'disassembly_only'
                "functions":      list[str],  # detected function signatures
                "success":        bool,
                "error":          str | None
            }
        """
        hex_str = bytecode_hex.strip()
        if hex_str[:2].lower() == "0x":
            hex_str = hex_str[2:]
        hex_str = hex_str.strip()
        if not hex_str:
            return self._empty("empty bytecode")

        disasm = _raw_disassembly(hex_str)
        pseudocode, functions, method = self._try_panoramix(hex_str)

        return {
            "pseudocode": pseudocode or disasm,
            "disassembly": disasm,
            "method": method,
            "functions": functions,
            "success": bool(pseudocode),
            "error": None if pseudocode else "panoramix failed; using disassembly",
        }

    # Maximum seconds to wait for panoramix before falling back to disassembly.
    PANORAMIX_TIMEOUT = 15

    def _try_panoramix(self, hex_str: str) -> Tuple[str, List[str], str]:
        """
        Run panoramix decompiler with a timeout.
        Returns (pseudocode, functions, method).
        Returns ("", [], "disassembly_only") on failure or timeout.
        """
        import concurrent.futures
        import io
        import contextlib

        if len(hex_str) % 2 != 0:
            hex_str = hex_str + "0"

        def _run() -> Optional[dict]:
            try:
                from panoramix.decompiler import decompile_bytecode
                # Suppress panoramix's verbose stderr (AssertionErrors on obfuscated contracts)
                with contextlib.redirect_stderr(io.StringIO()):
                    return decompile_bytecode(hex_str)
            except Exception:
                return None

        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
                future = ex.submit(_run)
                result = future.result(timeout=self.PANORAMIX_TIMEOUT)
        except concurrent.futures.TimeoutError:
            log.debug(f"panoramix timed out after {self.PANORAMIX_TIMEOUT}s — using disassembly")
            return "", [], "disassembly_only"
        except Exception as e:
            log.debug(f"panoramix failed: {e}")
            return "", [], "disassembly_only"

        if not result or not isinstance(result, dict):
            return "", [], "disassembly_only"

        functions_dict = result.get("functions") or {}
        if not functions_dict:
            return "", [], "disassembly_only"

        lines: List[str] = []
        func_names: List[str] = []

        for selector, func_data in functions_dict.items():
            name = func_data.get("name") or f"func_{selector}"
            func_names.append(name)
            lines.append(f"\n# Function: {name}  (selector: {selector})")
            body = func_data.get("body") or []
            if isinstance(body, str):
                lines.append(body)
            elif isinstance(body, list):
                for stmt in body:
                    lines.append(f"  {stmt}")
            else:
                lines.append("  # (no body decoded)")

        pseudocode = "\n".join(lines)
        if len(pseudocode.strip()) < 20:
            return "", [], "disassembly_only"

        return pseudocode, func_names, "panoramix"

    @staticmethod
    def _empty(error: str) -> Dict[str, Any]:
        return {
            "pseudocode": "",
            "disassembly": "",
            "method": "disassembly_only",
            "functions": [],
            "success": False,
            "error": error,
        }
