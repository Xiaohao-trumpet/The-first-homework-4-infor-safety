"""
S-DES Key Schedule Implementation

This module implements the key schedule algorithm for S-DES, which generates
two 8-bit subkeys (K1 and K2) from a 10-bit master key.
"""

from typing import Tuple
from .permutations import P10, P8, apply_permutation, left_shift, validate_binary_string


def generate_subkeys(master_key_10bits: str) -> Tuple[str, str]:
    """
    Generate K1 and K2 subkeys from a 10-bit master key.
    
    The key schedule process:
    1. Apply P10 permutation to master key
    2. Split into two 5-bit halves (L0, R0)
    3. Left shift both halves by 1 position -> (L1, R1)
    4. Concatenate and apply P8 to get K1
    5. Left shift L1, R1 by 1 more position -> (L2, R2)
    6. Concatenate and apply P8 to get K2
    
    Args:
        master_key_10bits: 10-bit binary string (e.g., "1010000010")
        
    Returns:
        Tuple of (K1, K2) where each is an 8-bit binary string
        
    Raises:
        ValueError: If master key is not a valid 10-bit binary string
    """
    validate_binary_string(master_key_10bits, 10)
    
    # Step 1: Apply P10 permutation
    p10_result = apply_permutation(master_key_10bits, P10)
    
    # Step 2: Split into 5-bit halves
    left_half = p10_result[:5]
    right_half = p10_result[5:]
    
    # Step 3: Left shift by 1 for K1
    left1 = left_shift(left_half, 1)
    right1 = left_shift(right_half, 1)
    
    # Step 4: Generate K1
    k1_input = left1 + right1
    k1 = apply_permutation(k1_input, P8)
    
    # Step 5: Left shift by 1 more (total 2) for K2
    left2 = left_shift(left1, 1)
    right2 = left_shift(right1, 1)
    
    # Step 6: Generate K2
    k2_input = left2 + right2
    k2 = apply_permutation(k2_input, P8)
    
    return k1, k2


def _debug_key_schedule(master_key_10bits: str) -> dict:
    """
    Debug version of key schedule that returns intermediate values.
    Useful for testing and verification.
    
    Args:
        master_key_10bits: 10-bit binary string
        
    Returns:
        Dictionary with all intermediate values
    """
    validate_binary_string(master_key_10bits, 10)
    
    result = {"master_key": master_key_10bits}
    
    # P10 permutation
    p10_result = apply_permutation(master_key_10bits, P10)
    result["after_p10"] = p10_result
    
    # Split into halves
    left_half = p10_result[:5]
    right_half = p10_result[5:]
    result["initial_left"] = left_half
    result["initial_right"] = right_half
    
    # First shift (for K1)
    left1 = left_shift(left_half, 1)
    right1 = left_shift(right_half, 1)
    result["left_after_shift1"] = left1
    result["right_after_shift1"] = right1
    
    # K1 generation
    k1_input = left1 + right1
    k1 = apply_permutation(k1_input, P8)
    result["k1_before_p8"] = k1_input
    result["k1"] = k1
    
    # Second shift (for K2)
    left2 = left_shift(left1, 1)
    right2 = left_shift(right1, 1)
    result["left_after_shift2"] = left2
    result["right_after_shift2"] = right2
    
    # K2 generation
    k2_input = left2 + right2
    k2 = apply_permutation(k2_input, P8)
    result["k2_before_p8"] = k2_input
    result["k2"] = k2
    
    return result
