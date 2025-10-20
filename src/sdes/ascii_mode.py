"""
S-DES ASCII Mode Implementation

This module provides functions to encrypt and decrypt ASCII text using S-DES.
Each byte of the input text is treated as a separate 8-bit block and encrypted
independently.
"""

from typing import Union
from .sdes_core import encrypt_block8_with_master_key, decrypt_block8_with_master_key
from .permutations import validate_binary_string


def byte_to_binary(byte_val: int) -> str:
    """
    Convert a byte value (0-255) to an 8-bit binary string.
    
    Args:
        byte_val: Integer value from 0 to 255
        
    Returns:
        8-bit binary string representation
        
    Raises:
        ValueError: If byte_val is not in range 0-255
    """
    if not 0 <= byte_val <= 255:
        raise ValueError(f"Byte value must be 0-255, got {byte_val}")
    
    return format(byte_val, '08b')


def binary_to_byte(binary_str: str) -> int:
    """
    Convert an 8-bit binary string to a byte value (0-255).
    
    Args:
        binary_str: 8-bit binary string
        
    Returns:
        Integer value from 0 to 255
        
    Raises:
        ValueError: If binary_str is not a valid 8-bit binary string
    """
    validate_binary_string(binary_str, 8)
    return int(binary_str, 2)


def encrypt_text(text: Union[str, bytes], master_key_10bits: str) -> bytes:
    """
    Encrypt text using S-DES in ASCII mode.
    
    Each byte of the input is treated as a separate 8-bit block and encrypted
    independently using the same master key.
    
    Args:
        text: Input text as string or bytes
        master_key_10bits: 10-bit master key binary string
        
    Returns:
        Encrypted data as bytes
        
    Raises:
        ValueError: If master key is not a valid 10-bit binary string
    """
    validate_binary_string(master_key_10bits, 10)
    
    # Convert string to bytes if necessary
    if isinstance(text, str):
        text_bytes = text.encode('utf-8')
    else:
        text_bytes = text
    
    encrypted_bytes = bytearray()
    
    for byte_val in text_bytes:
        # Convert byte to 8-bit binary
        binary_block = byte_to_binary(byte_val)
        
        # Encrypt the block
        encrypted_block = encrypt_block8_with_master_key(binary_block, master_key_10bits)
        
        # Convert back to byte and append
        encrypted_byte = binary_to_byte(encrypted_block)
        encrypted_bytes.append(encrypted_byte)
    
    return bytes(encrypted_bytes)


def decrypt_text(encrypted_data: bytes, master_key_10bits: str) -> bytes:
    """
    Decrypt data using S-DES in ASCII mode.
    
    Each byte of the encrypted data is treated as a separate 8-bit block and
    decrypted independently using the same master key.
    
    Args:
        encrypted_data: Encrypted data as bytes
        master_key_10bits: 10-bit master key binary string
        
    Returns:
        Decrypted data as bytes
        
    Raises:
        ValueError: If master key is not a valid 10-bit binary string
    """
    validate_binary_string(master_key_10bits, 10)
    
    decrypted_bytes = bytearray()
    
    for byte_val in encrypted_data:
        # Convert byte to 8-bit binary
        binary_block = byte_to_binary(byte_val)
        
        # Decrypt the block
        decrypted_block = decrypt_block8_with_master_key(binary_block, master_key_10bits)
        
        # Convert back to byte and append
        decrypted_byte = binary_to_byte(decrypted_block)
        decrypted_bytes.append(decrypted_byte)
    
    return bytes(decrypted_bytes)


def encrypt_text_to_string(text: str, master_key_10bits: str) -> str:
    """
    Encrypt text and return result as UTF-8 string (may contain mojibake).
    
    This is a convenience function for GUI/CLI usage where string output is needed.
    Note that the encrypted bytes may not represent valid UTF-8, so the result
    may contain replacement characters or mojibake.
    
    Args:
        text: Input text as string
        master_key_10bits: 10-bit master key binary string
        
    Returns:
        Encrypted data as string (may contain mojibake)
    """
    encrypted_bytes = encrypt_text(text, master_key_10bits)
    return encrypted_bytes.decode('utf-8', errors='replace')


def decrypt_text_to_string(encrypted_text: str, master_key_10bits: str) -> str:
    """
    Decrypt text from string representation.
    
    This function assumes the encrypted text was produced by encrypt_text_to_string.
    
    Args:
        encrypted_text: Encrypted text as string
        master_key_10bits: 10-bit master key binary string
        
    Returns:
        Decrypted text as string
    """
    # Convert string back to bytes (this may lose information due to UTF-8 encoding issues)
    encrypted_bytes = encrypted_text.encode('utf-8', errors='replace')
    decrypted_bytes = decrypt_text(encrypted_bytes, master_key_10bits)
    return decrypted_bytes.decode('utf-8', errors='replace')


def encrypt_file(input_file: str, output_file: str, master_key_10bits: str) -> None:
    """
    Encrypt a file using S-DES in ASCII mode.
    
    Args:
        input_file: Path to input file
        output_file: Path to output file
        master_key_10bits: 10-bit master key binary string
        
    Raises:
        FileNotFoundError: If input file doesn't exist
        ValueError: If master key is invalid
    """
    validate_binary_string(master_key_10bits, 10)
    
    with open(input_file, 'rb') as f_in:
        data = f_in.read()
    
    encrypted_data = encrypt_text(data, master_key_10bits)
    
    with open(output_file, 'wb') as f_out:
        f_out.write(encrypted_data)


def decrypt_file(input_file: str, output_file: str, master_key_10bits: str) -> None:
    """
    Decrypt a file using S-DES in ASCII mode.
    
    Args:
        input_file: Path to encrypted input file
        output_file: Path to decrypted output file
        master_key_10bits: 10-bit master key binary string
        
    Raises:
        FileNotFoundError: If input file doesn't exist
        ValueError: If master key is invalid
    """
    validate_binary_string(master_key_10bits, 10)
    
    with open(input_file, 'rb') as f_in:
        encrypted_data = f_in.read()
    
    decrypted_data = decrypt_text(encrypted_data, master_key_10bits)
    
    with open(output_file, 'wb') as f_out:
        f_out.write(decrypted_data)
