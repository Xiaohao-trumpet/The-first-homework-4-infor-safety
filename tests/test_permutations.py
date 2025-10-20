"""
Tests for S-DES permutation functions and utilities.
"""

import pytest
from src.sdes.permutations import (
    apply_permutation, sbox_lookup, xor_strings, left_shift,
    validate_binary_string, P10, P8, IP, IP_INV, EP, P4, S1, S2
)


class TestPermutations:
    """Test permutation table applications."""
    
    def test_apply_permutation_p10(self):
        """Test P10 permutation with known input."""
        # Test with key "1010000010"
        input_key = "1010000010"
        expected = "1000001100"  # Based on P10 table
        result = apply_permutation(input_key, P10)
        assert result == expected
    
    def test_apply_permutation_ip(self):
        """Test initial permutation."""
        # Test with plaintext "11010111"
        plaintext = "11010111"
        result = apply_permutation(plaintext, IP)
        # Verify it's 8 bits
        assert len(result) == 8
        assert all(c in '01' for c in result)
    
    def test_apply_permutation_invalid_input(self):
        """Test permutation with invalid input."""
        with pytest.raises(ValueError):
            apply_permutation("101", P10)  # Too short for P10
    
    def test_ip_and_ip_inv_are_inverses(self):
        """Test that IP and IP_INV are inverse operations."""
        test_data = "11010111"
        ip_result = apply_permutation(test_data, IP)
        restored = apply_permutation(ip_result, IP_INV)
        assert restored == test_data


class TestSBoxes:
    """Test S-box lookup functions."""
    
    def test_sbox_s1_lookup(self):
        """Test S1 lookups with known values."""
        # Test corner cases
        assert sbox_lookup(S1, "0000") == "01"  # Row 0, Col 0
        assert sbox_lookup(S1, "0011") == "10"  # Row 0, Col 3
        assert sbox_lookup(S1, "1100") == "11"  # Row 3, Col 0
        assert sbox_lookup(S1, "1111") == "10"  # Row 3, Col 3
    
    def test_sbox_s2_lookup(self):
        """Test S2 lookups with known values."""
        # Test corner cases
        assert sbox_lookup(S2, "0000") == "00"  # Row 0, Col 0
        assert sbox_lookup(S2, "0011") == "11"  # Row 0, Col 3
        assert sbox_lookup(S2, "1100") == "10"  # Row 3, Col 0
        assert sbox_lookup(S2, "1111") == "11"  # Row 3, Col 3
    
    def test_sbox_invalid_input(self):
        """Test S-box with invalid input length."""
        with pytest.raises(ValueError):
            sbox_lookup(S1, "101")  # Too short
        
        with pytest.raises(ValueError):
            sbox_lookup(S1, "10101")  # Too long


class TestUtilityFunctions:
    """Test utility functions."""
    
    def test_xor_strings(self):
        """Test XOR operation on binary strings."""
        assert xor_strings("1010", "1100") == "0110"
        assert xor_strings("11111111", "00000000") == "11111111"
        assert xor_strings("10101010", "10101010") == "00000000"
    
    def test_xor_strings_invalid_length(self):
        """Test XOR with mismatched lengths."""
        with pytest.raises(ValueError):
            xor_strings("101", "1010")
    
    def test_left_shift(self):
        """Test circular left shift."""
        assert left_shift("10110", 1) == "01101"
        assert left_shift("10110", 2) == "11010"
        assert left_shift("10110", 5) == "10110"  # Full rotation
        assert left_shift("10110", 0) == "10110"  # No shift
    
    def test_left_shift_empty_string(self):
        """Test left shift with empty string."""
        assert left_shift("", 1) == ""
    
    def test_validate_binary_string_valid(self):
        """Test validation with valid binary strings."""
        # Should not raise exceptions
        validate_binary_string("10101010", 8)
        validate_binary_string("1010000010", 10)
        validate_binary_string("0000", 4)
    
    def test_validate_binary_string_invalid_length(self):
        """Test validation with wrong length."""
        with pytest.raises(ValueError, match="Expected 8 bits"):
            validate_binary_string("101", 8)
    
    def test_validate_binary_string_invalid_characters(self):
        """Test validation with non-binary characters."""
        with pytest.raises(ValueError, match="must contain only"):
            validate_binary_string("1012101", 7)
    
    def test_validate_binary_string_non_string(self):
        """Test validation with non-string input."""
        with pytest.raises(ValueError, match="Expected string"):
            validate_binary_string(123, 8)


class TestPermutationTables:
    """Test that permutation tables have correct properties."""
    
    def test_p10_table_properties(self):
        """Test P10 table properties."""
        assert len(P10) == 10
        assert set(P10) == set(range(10))  # All indices 0-9 present exactly once
    
    def test_p8_table_properties(self):
        """Test P8 table properties."""
        assert len(P8) == 8
        assert all(0 <= i <= 9 for i in P8)  # All indices valid for 10-bit input
    
    def test_ip_table_properties(self):
        """Test IP table properties."""
        assert len(IP) == 8
        assert set(IP) == set(range(8))  # All indices 0-7 present exactly once
    
    def test_ip_inv_table_properties(self):
        """Test IP_INV table properties."""
        assert len(IP_INV) == 8
        assert set(IP_INV) == set(range(8))  # All indices 0-7 present exactly once
    
    def test_ep_table_properties(self):
        """Test E/P table properties."""
        assert len(EP) == 8
        assert all(0 <= i <= 3 for i in EP)  # All indices valid for 4-bit input
    
    def test_p4_table_properties(self):
        """Test P4 table properties."""
        assert len(P4) == 4
        assert set(P4) == set(range(4))  # All indices 0-3 present exactly once


class TestSBoxTables:
    """Test S-box table properties."""
    
    def test_s1_table_structure(self):
        """Test S1 table structure."""
        assert len(S1) == 4  # 4 rows
        for row in S1:
            assert len(row) == 4  # 4 columns
            for entry in row:
                assert len(entry) == 2  # 2-bit output
                assert all(c in '01' for c in entry)  # Binary digits only
    
    def test_s2_table_structure(self):
        """Test S2 table structure."""
        assert len(S2) == 4  # 4 rows
        for row in S2:
            assert len(row) == 4  # 4 columns
            for entry in row:
                assert len(entry) == 2  # 2-bit output
                assert all(c in '01' for c in entry)  # Binary digits only
    
    def test_sbox_coverage(self):
        """Test that S-boxes cover all possible 2-bit outputs."""
        # Collect all outputs from S1
        s1_outputs = set()
        for row in S1:
            for entry in row:
                s1_outputs.add(entry)
        
        # Should have all 2-bit combinations
        expected_outputs = {"00", "01", "10", "11"}
        assert s1_outputs == expected_outputs
        
        # Same for S2
        s2_outputs = set()
        for row in S2:
            for entry in row:
                s2_outputs.add(entry)
        
        assert s2_outputs == expected_outputs
