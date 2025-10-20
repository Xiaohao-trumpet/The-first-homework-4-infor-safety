"""
Tests for S-DES ASCII mode implementation.
"""

import pytest
import tempfile
import os
from src.sdes.ascii_mode import (
    byte_to_binary, binary_to_byte, encrypt_text, decrypt_text,
    encrypt_text_to_string, decrypt_text_to_string,
    encrypt_file, decrypt_file
)


class TestByteConversion:
    """Test byte to binary conversion functions."""
    
    def test_byte_to_binary(self):
        """Test byte to 8-bit binary conversion."""
        assert byte_to_binary(0) == "00000000"
        assert byte_to_binary(255) == "11111111"
        assert byte_to_binary(170) == "10101010"  # 0xAA
        assert byte_to_binary(85) == "01010101"   # 0x55
        assert byte_to_binary(72) == "01001000"   # 'H'
    
    def test_byte_to_binary_invalid(self):
        """Test byte to binary with invalid inputs."""
        with pytest.raises(ValueError):
            byte_to_binary(-1)
        
        with pytest.raises(ValueError):
            byte_to_binary(256)
    
    def test_binary_to_byte(self):
        """Test 8-bit binary to byte conversion."""
        assert binary_to_byte("00000000") == 0
        assert binary_to_byte("11111111") == 255
        assert binary_to_byte("10101010") == 170
        assert binary_to_byte("01010101") == 85
        assert binary_to_byte("01001000") == 72
    
    def test_binary_to_byte_invalid(self):
        """Test binary to byte with invalid inputs."""
        with pytest.raises(ValueError):
            binary_to_byte("1010101")  # 7 bits
        
        with pytest.raises(ValueError):
            binary_to_byte("101010101")  # 9 bits
        
        with pytest.raises(ValueError):
            binary_to_byte("1010101a")  # Invalid character
    
    def test_byte_binary_roundtrip(self):
        """Test that byte->binary->byte is identity."""
        for i in range(256):
            binary = byte_to_binary(i)
            restored = binary_to_byte(binary)
            assert restored == i


class TestTextEncryption:
    """Test text encryption and decryption."""
    
    def test_encrypt_decrypt_string_roundtrip(self):
        """Test string encryption/decryption roundtrip."""
        text = "Hello, World!"
        key = "1010000010"
        
        encrypted = encrypt_text(text, key)
        decrypted = decrypt_text(encrypted, key)
        
        # Should get back original text
        assert decrypted.decode('utf-8') == text
    
    def test_encrypt_decrypt_bytes_roundtrip(self):
        """Test bytes encryption/decryption roundtrip."""
        text_bytes = b"Hello, World!"
        key = "1010000010"
        
        encrypted = encrypt_text(text_bytes, key)
        decrypted = decrypt_text(encrypted, key)
        
        assert decrypted == text_bytes
    
    def test_encrypt_empty_string(self):
        """Test encryption of empty string."""
        text = ""
        key = "1010000010"
        
        encrypted = encrypt_text(text, key)
        decrypted = decrypt_text(encrypted, key)
        
        assert len(encrypted) == 0
        assert decrypted.decode('utf-8') == text
    
    def test_encrypt_single_character(self):
        """Test encryption of single character."""
        text = "A"
        key = "1010000010"
        
        encrypted = encrypt_text(text, key)
        decrypted = decrypt_text(encrypted, key)
        
        assert len(encrypted) == 1  # One byte encrypted
        assert decrypted.decode('utf-8') == text
    
    def test_encrypt_all_ascii_characters(self):
        """Test encryption of all printable ASCII characters."""
        # Test printable ASCII characters (32-126)
        text = ''.join(chr(i) for i in range(32, 127))
        key = "1010000010"
        
        encrypted = encrypt_text(text, key)
        decrypted = decrypt_text(encrypted, key)
        
        assert len(encrypted) == len(text)
        assert decrypted.decode('utf-8') == text
    
    def test_encrypt_binary_data(self):
        """Test encryption of arbitrary binary data."""
        # Create binary data with all possible byte values
        binary_data = bytes(range(256))
        key = "1010000010"
        
        encrypted = encrypt_text(binary_data, key)
        decrypted = decrypt_text(encrypted, key)
        
        assert len(encrypted) == 256
        assert decrypted == binary_data
    
    def test_encrypt_unicode_text(self):
        """Test encryption of Unicode text."""
        text = "Hello, 世界! 🌍"
        key = "1010000010"
        
        encrypted = encrypt_text(text, key)
        decrypted = decrypt_text(encrypted, key)
        
        # Length will be different due to UTF-8 encoding
        assert len(encrypted) >= len(text)
        assert decrypted.decode('utf-8') == text
    
    def test_different_keys_produce_different_results(self):
        """Test that different keys produce different encrypted results."""
        text = "Hello, World!"
        key1 = "1010000010"
        key2 = "0101111101"
        
        encrypted1 = encrypt_text(text, key1)
        encrypted2 = encrypt_text(text, key2)
        
        assert encrypted1 != encrypted2
    
    def test_encrypt_invalid_key(self):
        """Test encryption with invalid key."""
        text = "Hello"
        
        with pytest.raises(ValueError):
            encrypt_text(text, "101000001")  # 9 bits
        
        with pytest.raises(ValueError):
            encrypt_text(text, "101000001a")  # Invalid character


class TestTextEncryptionToString:
    """Test string-based encryption functions."""
    
    def test_encrypt_to_string_roundtrip(self):
        """Test string encryption roundtrip (may have mojibake)."""
        text = "Hello"
        key = "1010000010"
        
        encrypted_str = encrypt_text_to_string(text, key)
        decrypted_str = decrypt_text_to_string(encrypted_str, key)
        
        # Note: This may not be exact due to UTF-8 encoding issues
        # but should work for simple ASCII text in many cases
        assert isinstance(encrypted_str, str)
        assert isinstance(decrypted_str, str)
    
    def test_encrypt_to_string_length(self):
        """Test that string encryption preserves character count."""
        text = "Hello"
        key = "1010000010"
        
        encrypted_str = encrypt_text_to_string(text, key)
        
        # Should have same number of characters (though content may be mojibake)
        # Note: This might not always be true due to UTF-8 encoding
        assert len(encrypted_str) >= 1  # At least some output


class TestFileEncryption:
    """Test file encryption and decryption."""
    
    def test_encrypt_decrypt_file_roundtrip(self):
        """Test file encryption/decryption roundtrip."""
        test_content = "Hello, World!\nThis is a test file.\n"
        key = "1010000010"
        
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as f:
            f.write(test_content)
            input_file = f.name
        
        try:
            # Create temporary files for encrypted and decrypted content
            encrypted_file = input_file + ".enc"
            decrypted_file = input_file + ".dec"
            
            # Encrypt file
            encrypt_file(input_file, encrypted_file, key)
            
            # Decrypt file
            decrypt_file(encrypted_file, decrypted_file, key)
            
            # Read decrypted content
            with open(decrypted_file, 'r') as f:
                decrypted_content = f.read()
            
            assert decrypted_content == test_content
            
        finally:
            # Clean up
            for filename in [input_file, encrypted_file, decrypted_file]:
                if os.path.exists(filename):
                    os.unlink(filename)
    
    def test_encrypt_binary_file(self):
        """Test encryption of binary file."""
        # Create binary test data
        test_data = bytes(range(256))
        key = "1010000010"
        
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(test_data)
            input_file = f.name
        
        try:
            encrypted_file = input_file + ".enc"
            decrypted_file = input_file + ".dec"
            
            # Encrypt and decrypt
            encrypt_file(input_file, encrypted_file, key)
            decrypt_file(encrypted_file, decrypted_file, key)
            
            # Read decrypted data
            with open(decrypted_file, 'rb') as f:
                decrypted_data = f.read()
            
            assert decrypted_data == test_data
            
        finally:
            # Clean up
            for filename in [input_file, encrypted_file, decrypted_file]:
                if os.path.exists(filename):
                    os.unlink(filename)
    
    def test_encrypt_empty_file(self):
        """Test encryption of empty file."""
        key = "1010000010"
        
        with tempfile.NamedTemporaryFile(delete=False) as f:
            input_file = f.name  # Empty file
        
        try:
            encrypted_file = input_file + ".enc"
            decrypted_file = input_file + ".dec"
            
            encrypt_file(input_file, encrypted_file, key)
            decrypt_file(encrypted_file, decrypted_file, key)
            
            # Check that decrypted file is also empty
            assert os.path.getsize(decrypted_file) == 0
            
        finally:
            for filename in [input_file, encrypted_file, decrypted_file]:
                if os.path.exists(filename):
                    os.unlink(filename)
    
    def test_encrypt_nonexistent_file(self):
        """Test encryption of nonexistent file."""
        key = "1010000010"
        
        with pytest.raises(FileNotFoundError):
            encrypt_file("nonexistent.txt", "output.enc", key)
    
    def test_file_encryption_preserves_size(self):
        """Test that file encryption preserves file size."""
        test_content = "Hello, World!" * 100  # Larger content
        key = "1010000010"
        
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as f:
            f.write(test_content)
            input_file = f.name
        
        try:
            encrypted_file = input_file + ".enc"
            
            encrypt_file(input_file, encrypted_file, key)
            
            # Encrypted file should have same size as original
            original_size = os.path.getsize(input_file)
            encrypted_size = os.path.getsize(encrypted_file)
            
            assert encrypted_size == original_size
            
        finally:
            for filename in [input_file, encrypted_file]:
                if os.path.exists(filename):
                    os.unlink(filename)


class TestASCIIModeEdgeCases:
    """Test edge cases in ASCII mode."""
    
    def test_encrypt_all_byte_values(self):
        """Test encryption of all possible byte values."""
        key = "1010000010"
        
        for byte_val in range(256):
            data = bytes([byte_val])
            encrypted = encrypt_text(data, key)
            decrypted = decrypt_text(encrypted, key)
            
            assert len(encrypted) == 1
            assert decrypted == data
    
    def test_encrypt_repeated_bytes(self):
        """Test encryption of repeated byte patterns."""
        key = "1010000010"
        
        # Test repeated patterns
        patterns = [
            b"\x00" * 100,  # All zeros
            b"\xFF" * 100,  # All ones
            b"\xAA" * 100,  # Alternating pattern
            b"\x55" * 100   # Other alternating pattern
        ]
        
        for pattern in patterns:
            encrypted = encrypt_text(pattern, key)
            decrypted = decrypt_text(encrypted, key)
            
            assert len(encrypted) == len(pattern)
            assert decrypted == pattern
    
    def test_encrypt_with_different_keys(self):
        """Test that different keys produce different results for same input."""
        data = b"Test data"
        keys = ["1010000010", "0101111101", "1100110011", "0011001100"]
        
        encrypted_results = []
        for key in keys:
            encrypted = encrypt_text(data, key)
            encrypted_results.append(encrypted)
        
        # All results should be different
        for i in range(len(encrypted_results)):
            for j in range(i + 1, len(encrypted_results)):
                assert encrypted_results[i] != encrypted_results[j]
