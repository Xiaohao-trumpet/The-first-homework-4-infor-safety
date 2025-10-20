"""
Tests for S-DES brute force attack implementation.
"""

import pytest
import tempfile
import os
from src.sdes.brute_force import (
    int_to_10bit_key, test_key_against_pairs, brute_force_chunk,
    brute_force_keys, brute_force_with_timing, find_all_keys_for_pair,
    collision_analysis, save_timing_log
)
from src.sdes.sdes_core import encrypt_block8_with_master_key


class TestKeyConversion:
    """Test key conversion utilities."""
    
    def test_int_to_10bit_key(self):
        """Test integer to 10-bit key conversion."""
        assert int_to_10bit_key(0) == "0000000000"
        assert int_to_10bit_key(1) == "0000000001"
        assert int_to_10bit_key(1023) == "1111111111"
        assert int_to_10bit_key(512) == "1000000000"
        assert int_to_10bit_key(170) == "0010101010"
    
    def test_int_to_10bit_key_invalid(self):
        """Test key conversion with invalid inputs."""
        with pytest.raises(ValueError):
            int_to_10bit_key(-1)
        
        with pytest.raises(ValueError):
            int_to_10bit_key(1024)


class TestKeyTesting:
    """Test key testing against pairs."""
    
    def test_test_key_against_pairs_valid(self):
        """Test key testing with valid pairs."""
        # Create a known pair
        plaintext = "11010111"
        key_int = 42
        key_str = int_to_10bit_key(key_int)
        ciphertext = encrypt_block8_with_master_key(plaintext, key_str)
        
        pairs = [(plaintext, ciphertext)]
        
        # This key should satisfy the pair
        assert test_key_against_pairs(key_int, pairs) == True
        
        # A different key should not (with very high probability)
        assert test_key_against_pairs(key_int + 1, pairs) == False
    
    def test_test_key_against_multiple_pairs(self):
        """Test key testing with multiple pairs."""
        key_int = 123
        key_str = int_to_10bit_key(key_int)
        
        # Create multiple pairs with the same key
        pairs = []
        plaintexts = ["11010111", "00101100", "10110001"]
        
        for plaintext in plaintexts:
            ciphertext = encrypt_block8_with_master_key(plaintext, key_str)
            pairs.append((plaintext, ciphertext))
        
        # This key should satisfy all pairs
        assert test_key_against_pairs(key_int, pairs) == True
        
        # Other keys should not
        assert test_key_against_pairs(key_int + 1, pairs) == False
        assert test_key_against_pairs(0, pairs) == False
    
    def test_test_key_against_invalid_pairs(self):
        """Test key testing with invalid pair formats."""
        # Invalid binary strings should return False, not raise exception
        invalid_pairs = [
            ("1101011", "11010111"),  # 7-bit plaintext
            ("11010111", "1101011"),  # 7-bit ciphertext
            ("1101011a", "11010111"),  # Invalid character
        ]
        
        for pairs in [[pair] for pair in invalid_pairs]:
            assert test_key_against_pairs(42, pairs) == False


class TestBruteForceChunk:
    """Test brute force chunk processing."""
    
    def test_brute_force_chunk_small_range(self):
        """Test brute force on a small key range."""
        # Create a known pair
        plaintext = "11010111"
        correct_key = 42
        key_str = int_to_10bit_key(correct_key)
        ciphertext = encrypt_block8_with_master_key(plaintext, key_str)
        
        pairs = [(plaintext, ciphertext)]
        
        # Search a range that includes the correct key
        start_key = 40
        end_key = 50
        
        found_keys = brute_force_chunk(start_key, end_key, pairs)
        
        assert correct_key in found_keys
    
    def test_brute_force_chunk_no_matches(self):
        """Test brute force chunk with no matching keys."""
        # Create a pair with a key outside the search range
        plaintext = "11010111"
        correct_key = 500
        key_str = int_to_10bit_key(correct_key)
        ciphertext = encrypt_block8_with_master_key(plaintext, key_str)
        
        pairs = [(plaintext, ciphertext)]
        
        # Search a range that doesn't include the correct key
        start_key = 0
        end_key = 10
        
        found_keys = brute_force_chunk(start_key, end_key, pairs)
        
        assert len(found_keys) == 0


class TestBruteForceKeys:
    """Test full brute force key search."""
    
    def test_brute_force_keys_single_pair(self):
        """Test brute force with a single known pair."""
        # Create a known pair
        plaintext = "11010111"
        correct_key = 42
        key_str = int_to_10bit_key(correct_key)
        ciphertext = encrypt_block8_with_master_key(plaintext, key_str)
        
        pairs = [(plaintext, ciphertext)]
        
        # Search for keys (use small worker count for testing)
        found_keys = brute_force_keys(pairs, max_workers=2)
        
        assert correct_key in found_keys
        assert len(found_keys) >= 1  # Should find at least the correct key
    
    def test_brute_force_keys_multiple_pairs(self):
        """Test brute force with multiple pairs (more restrictive)."""
        correct_key = 123
        key_str = int_to_10bit_key(correct_key)
        
        # Create multiple pairs - this should be more restrictive
        plaintexts = ["11010111", "00101100"]
        pairs = []
        
        for plaintext in plaintexts:
            ciphertext = encrypt_block8_with_master_key(plaintext, key_str)
            pairs.append((plaintext, ciphertext))
        
        found_keys = brute_force_keys(pairs, max_workers=2)
        
        assert correct_key in found_keys
        # With multiple pairs, we expect fewer collisions
        assert len(found_keys) >= 1
    
    def test_brute_force_keys_no_valid_pairs(self):
        """Test brute force with impossible pairs."""
        # Create pairs that are impossible (same plaintext, different ciphertext with same key)
        pairs = [
            ("11010111", "00000000"),
            ("11010111", "11111111")  # Same plaintext, different ciphertext
        ]
        
        found_keys = brute_force_keys(pairs, max_workers=2)
        
        assert len(found_keys) == 0
    
    def test_brute_force_keys_invalid_input(self):
        """Test brute force with invalid inputs."""
        # Empty pairs list
        with pytest.raises(ValueError):
            brute_force_keys([], max_workers=2)
        
        # Invalid binary strings
        with pytest.raises(ValueError):
            brute_force_keys([("1101011", "11010111")], max_workers=2)


class TestBruteForceWithTiming:
    """Test brute force with timing information."""
    
    def test_brute_force_with_timing_structure(self):
        """Test that timing function returns correct structure."""
        # Create a simple pair
        plaintext = "11010111"
        correct_key = 42
        key_str = int_to_10bit_key(correct_key)
        ciphertext = encrypt_block8_with_master_key(plaintext, key_str)
        
        pairs = [(plaintext, ciphertext)]
        
        # Run with timing
        result = brute_force_with_timing(pairs, max_workers=2)
        
        # Check structure
        expected_keys = [
            "start_time", "end_time", "start_timestamp", "end_timestamp",
            "duration", "valid_keys", "pairs_tested", "workers_used"
        ]
        
        for key in expected_keys:
            assert key in result
        
        # Check types and values
        assert isinstance(result["duration"], float)
        assert result["duration"] >= 0
        assert isinstance(result["valid_keys"], list)
        assert correct_key in result["valid_keys"]
        assert result["pairs_tested"] == 1
        assert result["workers_used"] == 2


class TestCollisionAnalysis:
    """Test key collision analysis."""
    
    def test_find_all_keys_for_pair(self):
        """Test finding all keys for a specific pair."""
        # Use a simple plaintext
        plaintext = "00000000"
        
        # Pick a random key and encrypt
        test_key = 100
        key_str = int_to_10bit_key(test_key)
        ciphertext = encrypt_block8_with_master_key(plaintext, key_str)
        
        # Find all keys that produce this pair
        all_keys = find_all_keys_for_pair(plaintext, ciphertext)
        
        # Should include our test key
        assert test_key in all_keys
        assert len(all_keys) >= 1
        
        # Verify all found keys actually work
        for key_int in all_keys:
            key_str = int_to_10bit_key(key_int)
            actual_ciphertext = encrypt_block8_with_master_key(plaintext, key_str)
            assert actual_ciphertext == ciphertext
    
    def test_collision_analysis_structure(self):
        """Test collision analysis returns correct structure."""
        # Run with small sample size for testing
        result = collision_analysis(num_samples=5, max_workers=2)
        
        expected_keys = [
            "total_samples", "collision_distribution", "average_collisions",
            "max_collisions", "min_collisions", "sample_pairs"
        ]
        
        for key in expected_keys:
            assert key in result
        
        assert result["total_samples"] == 5
        assert isinstance(result["collision_distribution"], dict)
        assert isinstance(result["average_collisions"], float)
        assert result["average_collisions"] >= 1.0  # At least one key per pair


class TestTimingLog:
    """Test timing log functionality."""
    
    def test_save_timing_log(self):
        """Test saving timing log to file."""
        # Create mock timing info
        timing_info = {
            "start_timestamp": "2023-01-01 12:00:00",
            "end_timestamp": "2023-01-01 12:00:01",
            "duration": 1.234,
            "pairs_tested": 1,
            "workers_used": 2,
            "valid_keys": [42, 123]
        }
        
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
            filename = f.name
        
        try:
            save_timing_log(timing_info, filename)
            
            # Check that file was created and has content
            assert os.path.exists(filename)
            
            with open(filename, 'r') as f:
                content = f.read()
            
            # Check that key information is in the log
            assert "Start Time" in content
            assert "End Time" in content
            assert "Duration" in content
            assert "1.234 seconds" in content
            assert "42" in content  # First key
            
        finally:
            if os.path.exists(filename):
                os.unlink(filename)
    
    def test_save_timing_log_no_keys(self):
        """Test saving timing log when no keys are found."""
        timing_info = {
            "start_timestamp": "2023-01-01 12:00:00",
            "end_timestamp": "2023-01-01 12:00:01",
            "duration": 1.234,
            "pairs_tested": 1,
            "workers_used": 2,
            "valid_keys": []
        }
        
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
            filename = f.name
        
        try:
            save_timing_log(timing_info, filename)
            
            with open(filename, 'r') as f:
                content = f.read()
            
            assert "No valid keys found" in content
            
        finally:
            if os.path.exists(filename):
                os.unlink(filename)


class TestBruteForceEdgeCases:
    """Test edge cases in brute force implementation."""
    
    def test_brute_force_all_zero_pair(self):
        """Test brute force with all-zero plaintext and key."""
        plaintext = "00000000"
        key_str = "0000000000"
        ciphertext = encrypt_block8_with_master_key(plaintext, key_str)
        
        pairs = [(plaintext, ciphertext)]
        found_keys = brute_force_keys(pairs, max_workers=2)
        
        assert 0 in found_keys  # Key 0 should be found
    
    def test_brute_force_max_key(self):
        """Test brute force with maximum key value."""
        plaintext = "11111111"
        key_str = "1111111111"  # Key 1023
        ciphertext = encrypt_block8_with_master_key(plaintext, key_str)
        
        pairs = [(plaintext, ciphertext)]
        found_keys = brute_force_keys(pairs, max_workers=2)
        
        assert 1023 in found_keys  # Key 1023 should be found
    
    def test_brute_force_single_worker(self):
        """Test brute force with single worker."""
        plaintext = "11010111"
        correct_key = 42
        key_str = int_to_10bit_key(correct_key)
        ciphertext = encrypt_block8_with_master_key(plaintext, key_str)
        
        pairs = [(plaintext, ciphertext)]
        found_keys = brute_force_keys(pairs, max_workers=1)
        
        assert correct_key in found_keys
