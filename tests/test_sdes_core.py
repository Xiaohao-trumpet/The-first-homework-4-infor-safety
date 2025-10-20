"""
Tests for S-DES core encryption and decryption functions.
"""

import pytest
from src.sdes.sdes_core import (
    encrypt_block8, decrypt_block8, 
    encrypt_block8_with_master_key, decrypt_block8_with_master_key,
    _debug_encrypt_block8
)
from src.sdes.keyschedule import generate_subkeys


class TestSDESCore:
    """Test core S-DES encryption and decryption."""
    
    def test_encrypt_decrypt_roundtrip(self):
        """Test that encryption followed by decryption returns original."""
        plaintext = "11010111"
        master_key = "1010000010"
        
        # Encrypt then decrypt
        ciphertext = encrypt_block8_with_master_key(plaintext, master_key)
        decrypted = decrypt_block8_with_master_key(ciphertext, master_key)
        
        assert decrypted == plaintext
    
    def test_encrypt_decrypt_with_subkeys(self):
        """Test encryption/decryption using explicit subkeys."""
        plaintext = "11010111"
        master_key = "1010000010"
        
        k1, k2 = generate_subkeys(master_key)
        
        # Encrypt with subkeys
        ciphertext = encrypt_block8(plaintext, k1, k2)
        
        # Decrypt with subkeys (note: reversed order)
        decrypted = decrypt_block8(ciphertext, k1, k2)
        
        assert decrypted == plaintext
    
    def test_multiple_roundtrips(self):
        """Test multiple different plaintext-key combinations."""
        test_cases = [
            ("11010111", "1010000010"),
            ("00000000", "1111111111"),
            ("11111111", "0000000000"),
            ("10101010", "1100110011"),
            ("01010101", "0011001100")
        ]
        
        for plaintext, master_key in test_cases:
            ciphertext = encrypt_block8_with_master_key(plaintext, master_key)
            decrypted = decrypt_block8_with_master_key(ciphertext, master_key)
            assert decrypted == plaintext
    
    def test_encryption_deterministic(self):
        """Test that encryption is deterministic."""
        plaintext = "11010111"
        master_key = "1010000010"
        
        # Encrypt multiple times
        ciphertext1 = encrypt_block8_with_master_key(plaintext, master_key)
        ciphertext2 = encrypt_block8_with_master_key(plaintext, master_key)
        ciphertext3 = encrypt_block8_with_master_key(plaintext, master_key)
        
        assert ciphertext1 == ciphertext2 == ciphertext3
    
    def test_different_keys_produce_different_ciphertexts(self):
        """Test that different keys produce different ciphertexts."""
        plaintext = "11010111"
        key1 = "1010000010"
        key2 = "0101111101"
        
        ciphertext1 = encrypt_block8_with_master_key(plaintext, key1)
        ciphertext2 = encrypt_block8_with_master_key(plaintext, key2)
        
        # Should be different (extremely high probability)
        assert ciphertext1 != ciphertext2
    
    def test_different_plaintexts_produce_different_ciphertexts(self):
        """Test that different plaintexts produce different ciphertexts."""
        key = "1010000010"
        plaintext1 = "11010111"
        plaintext2 = "00101000"
        
        ciphertext1 = encrypt_block8_with_master_key(plaintext1, key)
        ciphertext2 = encrypt_block8_with_master_key(plaintext2, key)
        
        # Should be different (extremely high probability)
        assert ciphertext1 != ciphertext2
    
    def test_invalid_input_lengths(self):
        """Test error handling for invalid input lengths."""
        valid_key = "1010000010"
        valid_k1, valid_k2 = generate_subkeys(valid_key)
        
        # Invalid plaintext length
        with pytest.raises(ValueError):
            encrypt_block8_with_master_key("1101011", valid_key)  # 7 bits
        
        with pytest.raises(ValueError):
            encrypt_block8_with_master_key("110101111", valid_key)  # 9 bits
        
        # Invalid key length
        with pytest.raises(ValueError):
            encrypt_block8_with_master_key("11010111", "101000001")  # 9 bits
        
        # Invalid subkey lengths
        with pytest.raises(ValueError):
            encrypt_block8("11010111", "1010000", valid_k2)  # 7-bit k1
        
        with pytest.raises(ValueError):
            encrypt_block8("11010111", valid_k1, "1010000")  # 7-bit k2
    
    def test_invalid_characters(self):
        """Test error handling for non-binary characters."""
        # Invalid plaintext
        with pytest.raises(ValueError):
            encrypt_block8_with_master_key("1101a111", "1010000010")
        
        # Invalid key
        with pytest.raises(ValueError):
            encrypt_block8_with_master_key("11010111", "101000001x")
    
    def test_all_zero_inputs(self):
        """Test with all-zero inputs."""
        plaintext = "00000000"
        key = "0000000000"
        
        ciphertext = encrypt_block8_with_master_key(plaintext, key)
        decrypted = decrypt_block8_with_master_key(ciphertext, key)
        
        assert len(ciphertext) == 8
        assert all(c in '01' for c in ciphertext)
        assert decrypted == plaintext
    
    def test_all_one_inputs(self):
        """Test with all-one inputs."""
        plaintext = "11111111"
        key = "1111111111"
        
        ciphertext = encrypt_block8_with_master_key(plaintext, key)
        decrypted = decrypt_block8_with_master_key(ciphertext, key)
        
        assert len(ciphertext) == 8
        assert all(c in '01' for c in ciphertext)
        assert decrypted == plaintext
    
    def test_debug_encrypt_structure(self):
        """Test debug encryption returns correct structure."""
        plaintext = "11010111"
        master_key = "1010000010"
        k1, k2 = generate_subkeys(master_key)
        
        debug_info = _debug_encrypt_block8(plaintext, k1, k2)
        
        # Check all expected keys are present
        expected_keys = [
            "plaintext", "k1", "k2", "after_ip", "initial_left", "initial_right",
            "round1_left", "round1_f_output", "round1_right",
            "round2_left", "round2_f_output", "round2_right",
            "before_ip_inv", "ciphertext"
        ]
        
        for key in expected_keys:
            assert key in debug_info
        
        # Check lengths
        assert len(debug_info["plaintext"]) == 8
        assert len(debug_info["ciphertext"]) == 8
        assert len(debug_info["initial_left"]) == 4
        assert len(debug_info["initial_right"]) == 4
    
    def test_feistel_structure(self):
        """Test that the Feistel structure is correctly implemented."""
        plaintext = "11010111"
        master_key = "1010000010"
        k1, k2 = generate_subkeys(master_key)
        
        debug_info = _debug_encrypt_block8(plaintext, k1, k2)
        
        # In Feistel: L1 = R0, R1 = L0 XOR F(R0, K1)
        assert debug_info["round1_left"] == debug_info["initial_right"]
        
        # In round 2: L2 = R1, R2 = L1 XOR F(R1, K2)
        assert debug_info["round2_left"] == debug_info["round1_right"]
    
    def test_comprehensive_test_vectors(self):
        """Test with a comprehensive set of test vectors."""
        # Generate test vectors covering different bit patterns
        test_vectors = []
        
        # Corner cases
        test_vectors.extend([
            ("00000000", "0000000000"),
            ("11111111", "1111111111"),
            ("10101010", "1010101010"),
            ("01010101", "0101010101")
        ])
        
        # Some random-looking cases
        test_vectors.extend([
            ("11010111", "1010000010"),
            ("00101100", "1100110011"),
            ("10110001", "0011001100"),
            ("01001110", "1001100110")
        ])
        
        for plaintext, master_key in test_vectors:
            # Test roundtrip
            ciphertext = encrypt_block8_with_master_key(plaintext, master_key)
            decrypted = decrypt_block8_with_master_key(ciphertext, master_key)
            
            assert len(ciphertext) == 8
            assert all(c in '01' for c in ciphertext)
            assert decrypted == plaintext
    
    def test_avalanche_effect_plaintext(self):
        """Test avalanche effect: small plaintext change affects many ciphertext bits."""
        base_plaintext = "11010111"
        key = "1010000010"
        
        base_ciphertext = encrypt_block8_with_master_key(base_plaintext, key)
        
        for i in range(8):
            # Flip one bit in plaintext
            modified_plaintext = list(base_plaintext)
            modified_plaintext[i] = '0' if modified_plaintext[i] == '1' else '1'
            modified_plaintext = ''.join(modified_plaintext)
            
            modified_ciphertext = encrypt_block8_with_master_key(modified_plaintext, key)
            
            # Count different bits
            diff_bits = sum(1 for a, b in zip(base_ciphertext, modified_ciphertext) if a != b)
            
            # Should have at least some difference (ideally around 4 bits for good avalanche)
            assert diff_bits > 0
    
    def test_avalanche_effect_key(self):
        """Test avalanche effect: small key change affects many ciphertext bits."""
        plaintext = "11010111"
        base_key = "1010000010"
        
        base_ciphertext = encrypt_block8_with_master_key(plaintext, base_key)
        
        for i in range(10):
            # Flip one bit in key
            modified_key = list(base_key)
            modified_key[i] = '0' if modified_key[i] == '1' else '1'
            modified_key = ''.join(modified_key)
            
            modified_ciphertext = encrypt_block8_with_master_key(plaintext, modified_key)
            
            # Count different bits
            diff_bits = sum(1 for a, b in zip(base_ciphertext, modified_ciphertext) if a != b)
            
            # Should have at least some difference
            assert diff_bits > 0


class TestSDESDecryption:
    """Specific tests for decryption functionality."""
    
    def test_decrypt_is_encrypt_with_reversed_keys(self):
        """Test that decrypt(c, k1, k2) = encrypt(c, k2, k1)."""
        ciphertext = "10111101"
        k1 = "10100100"
        k2 = "01000011"
        
        # Decrypt using decrypt function
        plaintext1 = decrypt_block8(ciphertext, k1, k2)
        
        # Decrypt using encrypt with reversed keys
        plaintext2 = encrypt_block8(ciphertext, k2, k1)
        
        assert plaintext1 == plaintext2
    
    def test_decrypt_with_master_key_consistency(self):
        """Test consistency between decrypt functions."""
        ciphertext = "10111101"
        master_key = "1010000010"
        
        # Method 1: Use master key directly
        plaintext1 = decrypt_block8_with_master_key(ciphertext, master_key)
        
        # Method 2: Generate subkeys and use them
        k1, k2 = generate_subkeys(master_key)
        plaintext2 = decrypt_block8(ciphertext, k1, k2)
        
        assert plaintext1 == plaintext2
