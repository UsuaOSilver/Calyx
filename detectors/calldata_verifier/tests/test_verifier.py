"""
Unit tests for Calldata Verifier
Tests the core UI manipulation detection functionality
"""

import pytest
from detectors.calldata_verifier.verifier import CalldataVerifier


class TestCalldataVerifier:
    """Test suite for CalldataVerifier"""

    def setup_method(self):
        self.verifier = CalldataVerifier()

    # ─────────────────────────────────────────────────────────────────────
    # Valid hex addresses used across all tests
    # ─────────────────────────────────────────────────────────────────────
    # These are padded to 32 bytes as eth_abi expects.
    # Address slot = 12 zero bytes (24 hex chars) + 20-byte address (40 hex chars)

    ALICE   = "aA1ce12300000000000000000000000000000001"  # 40 hex chars = valid address
    HACKER  = "deadbeef00000000000000000000000000000002"
    SPENDER = "5pend3e000000000000000000000000000000003".replace("5", "5").replace("p","0").replace("3e","3e")

    # pre-built valid spender: just use a clean hex string
    SPENDER = "5AFD10000000000000000000000000000000cafe"

    def _make_calldata(self, selector: str, address: str, amount_hex: str) -> str:
        """
        Build a valid ABI-encoded calldata string.

        selector     : 4-byte selector, e.g. "0xa9059cbb"
        address      : 40-char hex address (no 0x), e.g. "aA1ce123..."
        amount_hex   : 64-char hex uint256, e.g. "0000...0064" for 100
        """
        # ABI encoding: address is right-aligned in a 32-byte slot
        #               first 12 bytes are zeros (24 hex chars)
        address_slot = "000000000000000000000000" + address  # 24 + 40 = 64 chars
        return selector + address_slot + amount_hex

    def _hex_uint256(self, n: int) -> str:
        """Return n as a 64-character hex string (256-bit uint)."""
        return hex(n)[2:].zfill(64)

    # ─────────────────────────────────────────────────────────────────────
    # Tests
    # ─────────────────────────────────────────────────────────────────────

    def test_bybit_attack_detection(self):
        """Bybit attack: UI shows transfer/Alice/100, calldata is approve/Hacker/1.5B"""
        result = self.verifier.verify_bybit_attack()

        assert result['match'] is False, "Should detect mismatch"
        assert result['risk_level'] == "HIGH", "Should be HIGH risk"
        assert len(result['mismatches']) >= 2, "Should find multiple mismatches"

        fields = [m['field'] for m in result['mismatches']]
        assert 'function' in fields, "Should detect function mismatch"

        fn_mismatch = next(m for m in result['mismatches'] if m['field'] == 'function')
        assert fn_mismatch['ui_shows'] == 'transfer'
        assert fn_mismatch['actually_is'] == 'approve'

    def test_legitimate_transfer(self):
        """Matching UI and calldata should return LOW risk with no mismatches"""
        calldata = self._make_calldata(
            "0xa9059cbb",       # transfer
            self.ALICE,
            self._hex_uint256(100)
        )
        ui_display = {
            "function": "transfer",
            "to": "0x" + self.ALICE,
            "amount": "100"
        }

        result = self.verifier.verify_transaction(ui_display, calldata)

        assert result['match'] is True,  "Should match"
        assert result['risk_level'] == "LOW", "Should be LOW risk"
        assert len(result['mismatches']) == 0, "Should have no mismatches"

    def test_function_selector_lookup(self):
        """Known selectors resolve to correct signatures"""
        assert self.verifier.lookup_function('0xa9059cbb') == 'transfer(address,uint256)'
        assert self.verifier.lookup_function('0x095ea7b3') == 'approve(address,uint256)'
        assert self.verifier.lookup_function('0xdeadbeef') == 'unknown'

    def test_amount_mismatch_detection(self):
        """UI shows 100 but calldata encodes 1000 — must be flagged"""
        calldata = self._make_calldata(
            "0xa9059cbb",       # transfer
            self.ALICE,
            self._hex_uint256(1000)  # actual: 1000
        )
        ui_display = {
            "function": "transfer",
            "to": "0x" + self.ALICE,
            "amount": "100"     # UI claims: 100
        }

        result = self.verifier.verify_transaction(ui_display, calldata)

        assert result['match'] is False, "10x amount difference must be flagged"
        fields = [m['field'] for m in result['mismatches']]
        assert 'amount' in fields, "Should report amount mismatch"

    def test_recipient_mismatch_detection(self):
        """UI shows Alice but calldata sends to Hacker — must be HIGH risk"""
        calldata = self._make_calldata(
            "0xa9059cbb",       # transfer
            self.HACKER,        # actual recipient
            self._hex_uint256(100)
        )
        ui_display = {
            "function": "transfer",
            "to": "0x" + self.ALICE,   # UI claims Alice
            "amount": "100"
        }

        result = self.verifier.verify_transaction(ui_display, calldata)

        assert result['match'] is False
        fields = [m['field'] for m in result['mismatches']]
        assert 'recipient' in fields, "Should report recipient mismatch"
        assert result['risk_level'] == "HIGH"

    def test_invalid_calldata(self):
        """Calldata shorter than 10 chars must return HIGH risk"""
        ui_display = {"function": "transfer", "to": "0x123", "amount": "100"}
        result = self.verifier.verify_transaction(ui_display, "0x")

        assert result['match'] is False
        assert result['risk_level'] == "HIGH"

    def test_amount_normalization(self):
        """normalize_amount handles plain ints, decimals, and scientific notation"""
        assert self.verifier.normalize_amount("100")    == 100
        assert self.verifier.normalize_amount("1.5e9")  == 1_500_000_000
        assert self.verifier.normalize_amount("123.45") == 123

    def test_approve_function_detection(self):
        """Matching approve calldata should be LOW risk"""
        calldata = self._make_calldata(
            "0x095ea7b3",       # approve
            self.SPENDER,
            self._hex_uint256(1000)
        )
        ui_display = {
            "function": "approve",
            "to": "0x" + self.SPENDER,
            "amount": "1000"
        }

        result = self.verifier.verify_transaction(ui_display, calldata)

        assert result['match'] is True
        assert result['details']['decoded_function'] == 'approve(address,uint256)'


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
