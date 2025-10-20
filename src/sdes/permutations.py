"""
S-DES Permutation Tables and Functions

This module contains all the permutation tables used in S-DES and utility
functions for applying permutations and S-box operations.
"""

from typing import List

# Permutation tables (converted from 1-based to 0-based indexing)
# P10: [3,5,2,7,4,10,1,9,8,6] -> [2,4,1,6,3,9,0,8,7,5]
P10 = [2, 4, 1, 6, 3, 9, 0, 8, 7, 5]

# P8: [6,3,7,4,8,5,10,9] -> [5,2,6,3,7,4,9,8]
P8 = [5, 2, 6, 3, 7, 4, 9, 8]

# IP: [2,6,3,1,4,8,5,7] -> [1,5,2,0,3,7,4,6]
IP = [1, 5, 2, 0, 3, 7, 4, 6]

# IP_INV: [4,1,3,5,7,2,8,6] -> [3,0,2,4,6,1,7,5]
IP_INV = [3, 0, 2, 4, 6, 1, 7, 5]

# E/P (Expansion/Permutation): [4,1,2,3,2,3,4,1] -> [3,0,1,2,1,2,3,0]
EP = [3, 0, 1, 2, 1, 2, 3, 0]

# P4: [2,4,3,1] -> [1,3,2,0]
P4 = [1, 3, 2, 0]

# S-boxes (as specified in the requirements)
S1 = [
    ["01", "00", "11", "10"],
    ["11", "10", "01", "00"],
    ["00", "10", "01", "11"],
    ["11", "01", "00", "10"]
]

S2 = [
    ["00", "01", "10", "11"],
    ["10", "11", "01", "00"],
    ["11", "00", "01", "10"],
    ["10", "01", "00", "11"]
]


def apply_permutation(data: str, perm_table: List[int]) -> str:
    """
    Apply a permutation table to a binary string.
    
    Args:
        data: Binary string to permute
        perm_table: List of 0-based indices for permutation
        
    Returns:
        Permuted binary string
    """
    if len(data) < max(perm_table) + 1:
        raise ValueError(f"Data length {len(data)} insufficient for permutation table")
    
    return ''.join(data[i] for i in perm_table)


def sbox_lookup(sbox: List[List[str]], input_4bits: str) -> str:
    """
    Perform S-box lookup for 4-bit input.
    
    Args:
        sbox: S-box table (4x4 matrix of 2-bit binary strings)
        input_4bits: 4-bit binary string
        
    Returns:
        2-bit binary string output
    """
    if len(input_4bits) != 4:
        raise ValueError(f"S-box input must be 4 bits, got {len(input_4bits)}")
    
    # Row determined by outer bits (bits 0 and 3)
    row = int(input_4bits[0] + input_4bits[3], 2)
    
    # Column determined by inner bits (bits 1 and 2)
    col = int(input_4bits[1] + input_4bits[2], 2)
    
    return sbox[row][col]


def xor_strings(a: str, b: str) -> str:
    """
    XOR two binary strings of equal length.
    
    Args:
        a: First binary string
        b: Second binary string
        
    Returns:
        XOR result as binary string
    """
    if len(a) != len(b):
        raise ValueError(f"Strings must be equal length: {len(a)} != {len(b)}")
    
    return ''.join('1' if x != y else '0' for x, y in zip(a, b))


def left_shift(data: str, positions: int) -> str:
    """
    Perform circular left shift on a binary string.
    
    Args:
        data: Binary string to shift
        positions: Number of positions to shift left
        
    Returns:
        Left-shifted binary string
    """
    if not data:
        return data
    
    positions = positions % len(data)
    return data[positions:] + data[:positions]


def validate_binary_string(data: str, expected_length: int) -> None:
    """
    Validate that a string contains only binary digits and has expected length.
    
    Args:
        data: String to validate
        expected_length: Expected length of the string
        
    Raises:
        ValueError: If string is invalid
    """
    if not isinstance(data, str):
        raise ValueError(f"Expected string, got {type(data)}")
    
    if len(data) != expected_length:
        raise ValueError(f"Expected {expected_length} bits, got {len(data)}")
    
    if not all(c in '01' for c in data):
        raise ValueError(f"String must contain only '0' and '1', got: {data}")
