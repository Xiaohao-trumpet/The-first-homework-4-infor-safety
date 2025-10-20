"""
S-DES (Simplified Data Encryption Standard) Implementation

A complete implementation of the S-DES algorithm with GUI, CLI, ASCII mode,
and brute force capabilities for educational purposes.
"""

__version__ = "1.0.0"
__author__ = "S-DES Lab"

from .sdes_core import encrypt_block8, decrypt_block8, encrypt_block8_with_master_key, decrypt_block8_with_master_key
from .keyschedule import generate_subkeys
from .ascii_mode import encrypt_text, decrypt_text
from .brute_force import brute_force_keys

__all__ = [
    "encrypt_block8",
    "decrypt_block8",
    "encrypt_block8_with_master_key",
    "decrypt_block8_with_master_key",
    "generate_subkeys",
    "encrypt_text",
    "decrypt_text",
    "brute_force_keys"
]
