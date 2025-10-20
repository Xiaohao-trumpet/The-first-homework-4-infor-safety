"""
S-DES F-Function Implementation

This module implements the F-function used in the Feistel rounds of S-DES.
The F-function takes a 4-bit input and an 8-bit subkey and produces a 4-bit output.
"""

from .permutations import EP, P4, S1, S2, apply_permutation, sbox_lookup, xor_strings, validate_binary_string


def f_function(right_4bits: str, subkey_8bits: str) -> str:
    """
    Apply the F-function to 4-bit right half with 8-bit subkey.
    
    The F-function process:
    1. Expand 4-bit input to 8 bits using E/P
    2. XOR with 8-bit subkey
    3. Split result into two 4-bit parts
    4. Apply S1 to left 4 bits, S2 to right 4 bits
    5. Concatenate S-box outputs (4 bits total)
    6. Apply P4 permutation
    
    Args:
        right_4bits: 4-bit binary string (right half of data)
        subkey_8bits: 8-bit binary string (subkey K1 or K2)
        
    Returns:
        4-bit binary string (F-function output)
        
    Raises:
        ValueError: If inputs are not valid binary strings of correct length
    """
    validate_binary_string(right_4bits, 4)
    validate_binary_string(subkey_8bits, 8)
    
    # Step 1: Expand 4 bits to 8 bits using E/P
    expanded = apply_permutation(right_4bits, EP)
    
    # Step 2: XOR with subkey
    xor_result = xor_strings(expanded, subkey_8bits)
    
    # Step 3: Split into two 4-bit parts for S-boxes
    left_4bits = xor_result[:4]
    right_4bits_sbox = xor_result[4:]
    
    # Step 4: Apply S-boxes
    s1_output = sbox_lookup(S1, left_4bits)
    s2_output = sbox_lookup(S2, right_4bits_sbox)
    
    # Step 5: Concatenate S-box outputs
    sbox_result = s1_output + s2_output
    
    # Step 6: Apply P4 permutation
    f_output = apply_permutation(sbox_result, P4)
    
    return f_output


def _debug_f_function(right_4bits: str, subkey_8bits: str) -> dict:
    """
    Debug version of F-function that returns all intermediate values.
    Useful for testing and verification.
    
    Args:
        right_4bits: 4-bit binary string
        subkey_8bits: 8-bit binary string
        
    Returns:
        Dictionary with all intermediate values
    """
    validate_binary_string(right_4bits, 4)
    validate_binary_string(subkey_8bits, 8)
    
    result = {
        "input_4bits": right_4bits,
        "subkey_8bits": subkey_8bits
    }
    
    # Expansion
    expanded = apply_permutation(right_4bits, EP)
    result["after_expansion"] = expanded
    
    # XOR with subkey
    xor_result = xor_strings(expanded, subkey_8bits)
    result["after_xor"] = xor_result
    
    # Split for S-boxes
    left_4bits = xor_result[:4]
    right_4bits_sbox = xor_result[4:]
    result["s1_input"] = left_4bits
    result["s2_input"] = right_4bits_sbox
    
    # S-box lookups
    s1_output = sbox_lookup(S1, left_4bits)
    s2_output = sbox_lookup(S2, right_4bits_sbox)
    result["s1_output"] = s1_output
    result["s2_output"] = s2_output
    
    # Concatenate
    sbox_result = s1_output + s2_output
    result["sbox_concat"] = sbox_result
    
    # P4 permutation
    f_output = apply_permutation(sbox_result, P4)
    result["final_output"] = f_output
    
    return result
