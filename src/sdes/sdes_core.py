"""
S-DES Core Algorithm Implementation

This module implements the main S-DES encryption and decryption functions
for 8-bit blocks using the Feistel network structure.
"""

from typing import Tuple
from .permutations import IP, IP_INV, apply_permutation, xor_strings, validate_binary_string
from .keyschedule import generate_subkeys
from .ffunc import f_function


def encrypt_block8(plain8: str, k1: str, k2: str) -> str:
    """
    Encrypt an 8-bit plaintext block using S-DES with given subkeys.
    
    The encryption process:
    1. Apply initial permutation (IP)
    2. Split into 4-bit left and right halves
    3. Round 1: L1 = R0, R1 = L0 XOR F(R0, K1)
    4. Round 2: L2 = R1, R2 = L1 XOR F(R1, K2)
    5. Concatenate L2||R2
    6. Apply inverse initial permutation (IP^-1)
    
    Args:
        plain8: 8-bit plaintext binary string
        k1: 8-bit subkey K1 binary string
        k2: 8-bit subkey K2 binary string
        
    Returns:
        8-bit ciphertext binary string
        
    Raises:
        ValueError: If inputs are not valid binary strings of correct length
    """
    validate_binary_string(plain8, 8)
    validate_binary_string(k1, 8)
    validate_binary_string(k2, 8)
    
    # Step 1: Initial permutation
    ip_result = apply_permutation(plain8, IP)
    
    # Step 2: Split into halves
    left0 = ip_result[:4]
    right0 = ip_result[4:]
    
    # Step 3: Round 1 with K1
    left1 = right0  # L1 = R0
    f1_output = f_function(right0, k1)
    right1 = xor_strings(left0, f1_output)  # R1 = L0 XOR F(R0, K1)
    
    # Step 4: Round 2 with K2
    left2 = right1  # L2 = R1
    f2_output = f_function(right1, k2)
    right2 = xor_strings(left1, f2_output)  # R2 = L1 XOR F(R1, K2)
    
    # Step 5: Concatenate (note: S-DES swaps L2 and R2 before final permutation)
    pre_final = right2 + left2
    
    # Step 6: Inverse initial permutation
    ciphertext = apply_permutation(pre_final, IP_INV)
    
    return ciphertext


def decrypt_block8(cipher8: str, k1: str, k2: str) -> str:
    """
    Decrypt an 8-bit ciphertext block using S-DES with given subkeys.
    
    Decryption is the same as encryption but with subkeys applied in reverse order.
    
    Args:
        cipher8: 8-bit ciphertext binary string
        k1: 8-bit subkey K1 binary string
        k2: 8-bit subkey K2 binary string
        
    Returns:
        8-bit plaintext binary string
        
    Raises:
        ValueError: If inputs are not valid binary strings of correct length
    """
    validate_binary_string(cipher8, 8)
    validate_binary_string(k1, 8)
    validate_binary_string(k2, 8)
    
    # Decryption is encryption with subkeys in reverse order
    return encrypt_block8(cipher8, k2, k1)


def encrypt_block8_with_master_key(plain8: str, master_key_10bits: str) -> str:
    """
    Encrypt an 8-bit block using a 10-bit master key.
    
    This is a convenience function that generates subkeys and encrypts.
    
    Args:
        plain8: 8-bit plaintext binary string
        master_key_10bits: 10-bit master key binary string
        
    Returns:
        8-bit ciphertext binary string
    """
    validate_binary_string(plain8, 8)
    validate_binary_string(master_key_10bits, 10)
    
    k1, k2 = generate_subkeys(master_key_10bits)
    return encrypt_block8(plain8, k1, k2)


def decrypt_block8_with_master_key(cipher8: str, master_key_10bits: str) -> str:
    """
    Decrypt an 8-bit block using a 10-bit master key.
    
    This is a convenience function that generates subkeys and decrypts.
    
    Args:
        cipher8: 8-bit ciphertext binary string
        master_key_10bits: 10-bit master key binary string
        
    Returns:
        8-bit plaintext binary string
    """
    validate_binary_string(cipher8, 8)
    validate_binary_string(master_key_10bits, 10)
    
    k1, k2 = generate_subkeys(master_key_10bits)
    return decrypt_block8(cipher8, k1, k2)


def _debug_encrypt_block8(plain8: str, k1: str, k2: str) -> dict:
    """
    Debug version of encryption that returns all intermediate values.
    
    Args:
        plain8: 8-bit plaintext binary string
        k1: 8-bit subkey K1 binary string
        k2: 8-bit subkey K2 binary string
        
    Returns:
        Dictionary with all intermediate values
    """
    validate_binary_string(plain8, 8)
    validate_binary_string(k1, 8)
    validate_binary_string(k2, 8)
    
    result = {
        "plaintext": plain8,
        "k1": k1,
        "k2": k2
    }
    
    # Initial permutation
    ip_result = apply_permutation(plain8, IP)
    result["after_ip"] = ip_result
    
    # Initial split
    left0 = ip_result[:4]
    right0 = ip_result[4:]
    result["initial_left"] = left0
    result["initial_right"] = right0
    
    # Round 1
    left1 = right0
    f1_output = f_function(right0, k1)
    right1 = xor_strings(left0, f1_output)
    result["round1_left"] = left1
    result["round1_f_output"] = f1_output
    result["round1_right"] = right1
    
    # Round 2
    left2 = right1
    f2_output = f_function(right1, k2)
    right2 = xor_strings(left1, f2_output)
    result["round2_left"] = left2
    result["round2_f_output"] = f2_output
    result["round2_right"] = right2
    
    # Pre-final (with swap)
    pre_final = right2 + left2
    result["before_ip_inv"] = pre_final
    
    # Final
    ciphertext = apply_permutation(pre_final, IP_INV)
    result["ciphertext"] = ciphertext
    
    return result
