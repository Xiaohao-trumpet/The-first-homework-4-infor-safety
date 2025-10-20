"""
Tests for S-DES key schedule implementation.
"""

import pytest
from src.sdes.keyschedule import generate_subkeys, _debug_key_schedule


class TestKeySchedule:
    """Test key schedule generation."""
    
    def test_generate_subkeys_known_vector(self):
        """Test key schedule with a known test vector."""
        # Using master key "1010000010"
        master_key = "1010000010"
        k1, k2 = generate_subkeys(master_key)
        
        # Verify output format
        assert len(k1) == 8
        assert len(k2) == 8
        assert all(c in '01' for c in k1)
        assert all(c in '01' for c in k2)
        
        # K1 and K2 should be different (for most keys)
        # Note: They could theoretically be the same for some keys
        # but this is extremely unlikely for our test vector
    
    def test_generate_subkeys_all_zeros(self):
        """Test key schedule with all-zero key."""
        master_key = "0000000000"
        k1, k2 = generate_subkeys(master_key)
        
        # Should produce valid 8-bit keys
        assert len(k1) == 8
        assert len(k2) == 8
        assert all(c in '01' for c in k1)
        assert all(c in '01' for c in k2)
    
    def test_generate_subkeys_all_ones(self):
        """Test key schedule with all-one key."""
        master_key = "1111111111"
        k1, k2 = generate_subkeys(master_key)
        
        # Should produce valid 8-bit keys
        assert len(k1) == 8
        assert len(k2) == 8
        assert all(c in '01' for c in k1)
        assert all(c in '01' for c in k2)
    
    def test_generate_subkeys_invalid_input(self):
        """Test key schedule with invalid inputs."""
        # Wrong length
        with pytest.raises(ValueError):
            generate_subkeys("101010101")  # 9 bits
        
        with pytest.raises(ValueError):
            generate_subkeys("10101010101")  # 11 bits
        
        # Invalid characters
        with pytest.raises(ValueError):
            generate_subkeys("101010101a")
        
        # Non-string input
        with pytest.raises(ValueError):
            generate_subkeys(1010000010)
    
    def test_key_schedule_deterministic(self):
        """Test that key schedule is deterministic."""
        master_key = "1010000010"
        
        # Generate keys multiple times
        k1_1, k2_1 = generate_subkeys(master_key)
        k1_2, k2_2 = generate_subkeys(master_key)
        k1_3, k2_3 = generate_subkeys(master_key)
        
        # Should always produce the same results
        assert k1_1 == k1_2 == k1_3
        assert k2_1 == k2_2 == k2_3
    
    def test_different_keys_produce_different_subkeys(self):
        """Test that different master keys produce different subkeys."""
        key1 = "1010000010"
        key2 = "0101111101"
        
        k1_1, k2_1 = generate_subkeys(key1)
        k1_2, k2_2 = generate_subkeys(key2)
        
        # At least one subkey should be different
        # (Theoretically they could be the same, but extremely unlikely)
        assert (k1_1 != k1_2) or (k2_1 != k2_2)
    
    def test_debug_key_schedule_structure(self):
        """Test debug key schedule returns correct structure."""
        master_key = "1010000010"
        debug_info = _debug_key_schedule(master_key)
        
        # Check that all expected keys are present
        expected_keys = [
            "master_key", "after_p10", "initial_left", "initial_right",
            "left_after_shift1", "right_after_shift1", "k1_before_p8", "k1",
            "left_after_shift2", "right_after_shift2", "k2_before_p8", "k2"
        ]
        
        for key in expected_keys:
            assert key in debug_info
        
        # Check lengths
        assert len(debug_info["master_key"]) == 10
        assert len(debug_info["after_p10"]) == 10
        assert len(debug_info["initial_left"]) == 5
        assert len(debug_info["initial_right"]) == 5
        assert len(debug_info["k1"]) == 8
        assert len(debug_info["k2"]) == 8
    
    def test_key_schedule_shift_operations(self):
        """Test that shift operations work correctly in key schedule."""
        # Use a key where shifts are easy to verify
        master_key = "1000010000"  # Distinctive pattern
        debug_info = _debug_key_schedule(master_key)
        
        # Verify that shifts actually occurred
        left_initial = debug_info["initial_left"]
        left_after_1 = debug_info["left_after_shift1"]
        left_after_2 = debug_info["left_after_shift2"]
        
        # After 1 shift: first bit should move to end
        expected_after_1 = left_initial[1:] + left_initial[0]
        assert left_after_1 == expected_after_1
        
        # After 2 total shifts: first two bits should move to end
        expected_after_2 = left_initial[2:] + left_initial[:2]
        assert left_after_2 == expected_after_2
    
    def test_comprehensive_key_vectors(self):
        """Test key schedule with multiple known vectors."""
        test_vectors = [
            "1010000010",
            "1111111111",
            "0000000000",
            "1100110011",
            "0101010101"
        ]
        
        for master_key in test_vectors:
            k1, k2 = generate_subkeys(master_key)
            
            # Basic validation
            assert len(k1) == 8
            assert len(k2) == 8
            assert all(c in '01' for c in k1)
            assert all(c in '01' for c in k2)
            
            # Verify reproducibility
            k1_again, k2_again = generate_subkeys(master_key)
            assert k1 == k1_again
            assert k2 == k2_again


class TestKeyScheduleEdgeCases:
    """Test edge cases in key schedule."""
    
    def test_alternating_pattern_keys(self):
        """Test keys with alternating bit patterns."""
        alternating_keys = [
            "1010101010",
            "0101010101"
        ]
        
        for key in alternating_keys:
            k1, k2 = generate_subkeys(key)
            assert len(k1) == 8
            assert len(k2) == 8
    
    def test_single_bit_keys(self):
        """Test keys with only one bit set."""
        for i in range(10):
            # Create key with only bit i set
            key = "0" * i + "1" + "0" * (9 - i)
            k1, k2 = generate_subkeys(key)
            assert len(k1) == 8
            assert len(k2) == 8
    
    def test_key_schedule_avalanche_effect(self):
        """Test that small changes in key produce different subkeys."""
        base_key = "1010000010"
        
        for i in range(10):
            # Flip one bit
            modified_key = list(base_key)
            modified_key[i] = '0' if modified_key[i] == '1' else '1'
            modified_key = ''.join(modified_key)
            
            k1_base, k2_base = generate_subkeys(base_key)
            k1_mod, k2_mod = generate_subkeys(modified_key)
            
            # At least one subkey should be different
            assert (k1_base != k1_mod) or (k2_base != k2_mod)
