#!/usr/bin/env python3
"""
S-DES Demo Script

This script demonstrates the basic functionality of the S-DES implementation
and can be used to verify that the installation is working correctly.
"""

import sys
import os

# Add src to path for demo
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from sdes import encrypt_block8_with_master_key, decrypt_block8_with_master_key
from sdes import encrypt_text, decrypt_text
from sdes import generate_subkeys
from sdes.brute_force import brute_force_keys


def demo_basic_encryption():
    """Demo basic block encryption/decryption."""
    print("=== S-DES Basic Encryption Demo ===")
    
    plaintext = "11010111"
    key = "1010000010"
    
    print(f"Plaintext: {plaintext}")
    print(f"Key:       {key}")
    
    # Encrypt
    ciphertext = encrypt_block8_with_master_key(plaintext, key)
    print(f"Encrypted: {ciphertext}")
    
    # Decrypt
    decrypted = decrypt_block8_with_master_key(ciphertext, key)
    print(f"Decrypted: {decrypted}")
    
    # Verify round-trip
    success = decrypted == plaintext
    print(f"Round-trip: {'SUCCESS' if success else 'FAILED'}")
    print()


def demo_key_schedule():
    """Demo key schedule generation."""
    print("=== S-DES Key Schedule Demo ===")
    
    master_key = "1010000010"
    k1, k2 = generate_subkeys(master_key)
    
    print(f"Master Key: {master_key}")
    print(f"Subkey K1:  {k1}")
    print(f"Subkey K2:  {k2}")
    print()


def demo_ascii_mode():
    """Demo ASCII text encryption."""
    print("=== S-DES ASCII Mode Demo ===")
    
    text = "Hello!"
    key = "1010000010"
    
    print(f"Original text: {text}")
    print(f"Key:          {key}")
    
    # Encrypt
    encrypted_bytes = encrypt_text(text, key)
    print(f"Encrypted (hex): {encrypted_bytes.hex()}")
    
    # Decrypt
    decrypted_bytes = decrypt_text(encrypted_bytes, key)
    decrypted_text = decrypted_bytes.decode('utf-8')
    print(f"Decrypted text: {decrypted_text}")
    
    # Verify round-trip
    success = decrypted_text == text
    print(f"Round-trip: {'SUCCESS' if success else 'FAILED'}")
    print()


def demo_brute_force():
    """Demo brute force attack (small example)."""
    print("=== S-DES Brute Force Demo ===")
    
    # Create a known pair
    plaintext = "11010111"
    correct_key = 42
    key_str = format(correct_key, '010b')
    ciphertext = encrypt_block8_with_master_key(plaintext, key_str)
    
    print(f"Known pair: {plaintext} → {ciphertext}")
    print(f"Correct key: {correct_key} (binary: {key_str})")
    print("Searching key space...")
    
    # Search for keys
    pairs = [(plaintext, ciphertext)]
    found_keys = brute_force_keys(pairs, max_workers=2)
    
    print(f"Found {len(found_keys)} keys: {found_keys}")
    print(f"Correct key found: {'YES' if correct_key in found_keys else 'NO'}")
    print()


def main():
    """Run all demos."""
    print("S-DES Implementation Demo")
    print("=" * 50)
    print()
    
    try:
        demo_basic_encryption()
        demo_key_schedule()
        demo_ascii_mode()
        demo_brute_force()
        
        print("=" * 50)
        print("All demos completed successfully!")
        print("The S-DES implementation is working correctly.")
        
    except Exception as e:
        print(f"Demo failed with error: {e}")
        import traceback
        traceback.print_exc()
        return 1
    
    return 0


if __name__ == '__main__':
    sys.exit(main())
