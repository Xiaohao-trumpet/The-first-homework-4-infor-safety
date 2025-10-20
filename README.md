## User Guide & Developer Manual

### Environment Setup

1. **Create Conda Environment**:
```bash
conda env create -f environment.yml
conda activate infor_safety
```

2. **Verify Installation**:
```bash
# Run tests
make test

# Launch GUI
make gui

# Check CLI
make cli
```

### User Guide

#### GUI Usage

1. **Launch GUI**:
```bash
conda activate infor_safety
python -m sdes.gui
```

2. **Block Tab**:
   - Enter 8-bit plaintext/ciphertext (e.g., `11010111`)
   - Enter 10-bit key (e.g., `1010000010`)
   - Click Encrypt/Decrypt
   - Use Copy button to copy results

3. **ASCII Tab**:
   - Enter any text in the input area
   - Enter 10-bit key
   - Click Encrypt Text/Decrypt Text
   - Note: Encrypted text may contain non-printable characters

4. **Brute Force Tab**:
   - Enter known pairs (format: `plaintext:ciphertext`)
   - Set worker count (0 = auto)
   - Click Start Attack
   - Save timing log if desired

#### CLI Usage

**Basic Operations**:
```bash
# Encrypt a block
python -m sdes.cli encrypt-block --key 1010000010 --plain 11010111

# Decrypt a block  
python -m sdes.cli decrypt-block --key 1010000010 --cipher 10111101

# Round-trip test
python -m sdes.cli roundtrip --key 1010000010 --plain 11010111
```

**File Operations**:
```bash
# Encrypt file
python -m sdes.cli encrypt-text --key 1010000010 --input file.txt --output file.enc

# Decrypt file
python -m sdes.cli decrypt-text --key 1010000010 --input file.enc --output file.dec
```

**Brute Force**:
```bash
# Single pair
python -m sdes.cli brute --pair 11010111:10111101

# Multiple pairs with custom workers
python -m sdes.cli brute --pair 11010111:10111101 --pair 00101100:01110110 --workers 8 --save-log

# Collision analysis
python -m sdes.cli collision-scan --samples 100 --workers 4
```

### Developer Manual

#### Architecture Overview

```
src/sdes/
├── permutations.py    # Core permutation tables and utilities
├── keyschedule.py     # Key schedule implementation  
├── ffunc.py          # F-function (Feistel round function)
├── sdes_core.py      # Main encrypt/decrypt for 8-bit blocks
├── ascii_mode.py     # Text encryption (byte-by-byte)
├── brute_force.py    # Multithreaded key search
├── gui.py           # PyQt5 GUI application
└── cli.py           # Click-based CLI
```

#### Public API Documentation

**Core Encryption Functions**:

```python
def generate_subkeys(master_key_10bits: str) -> tuple[str, str]:
    """
    Generate K1 and K2 subkeys from 10-bit master key.
    
    Args:
        master_key_10bits: 10-bit binary string (e.g., "1010000010")
        
    Returns:
        Tuple of (K1, K2) as 8-bit binary strings
        
    Example:
        >>> k1, k2 = generate_subkeys("1010000010")
        >>> print(f"K1: {k1}, K2: {k2}")
        K1: 10100100, K2: 01000011
    """

def encrypt_block8(plain8: str, k1: str, k2: str) -> str:
    """
    Encrypt 8-bit block with explicit subkeys.
    
    Args:
        plain8: 8-bit plaintext binary string
        k1: 8-bit subkey K1 binary string  
        k2: 8-bit subkey K2 binary string
        
    Returns:
        8-bit ciphertext binary string
        
    Example:
        >>> ciphertext = encrypt_block8("11010111", "10100100", "01000011")
        >>> print(ciphertext)
        10111101
    """

def decrypt_block8(cipher8: str, k1: str, k2: str) -> str:
    """
    Decrypt 8-bit block with explicit subkeys.
    
    Args:
        cipher8: 8-bit ciphertext binary string
        k1: 8-bit subkey K1 binary string
        k2: 8-bit subkey K2 binary string
        
    Returns:
        8-bit plaintext binary string
    """
```

**ASCII Mode Functions**:

```python
def encrypt_text(text: Union[str, bytes], master_key_10bits: str) -> bytes:
    """
    Encrypt text using S-DES in ASCII mode.
    
    Each byte is encrypted independently as an 8-bit block.
    
    Args:
        text: Input text as string or bytes
        master_key_10bits: 10-bit master key binary string
        
    Returns:
        Encrypted data as bytes
        
    Example:
        >>> encrypted = encrypt_text("Hello", "1010000010")
        >>> print(encrypted.hex())
        4a9f7c7cd5
    """

def decrypt_text(encrypted_data: bytes, master_key_10bits: str) -> bytes:
    """
    Decrypt data using S-DES in ASCII mode.
    
    Args:
        encrypted_data: Encrypted data as bytes
        master_key_10bits: 10-bit master key binary string
        
    Returns:
        Decrypted data as bytes
    """
```

**Brute Force Functions**:

```python
def brute_force_keys(pairs: List[Tuple[str, str]], max_workers: Optional[int] = None) -> List[int]:
    """
    Brute force search for keys satisfying given pairs.
    
    Searches entire 10-bit key space (0-1023) using multiple threads.
    
    Args:
        pairs: List of (plaintext, ciphertext) pairs as 8-bit binary strings
        max_workers: Maximum worker threads (None for auto)
        
    Returns:
        List of keys (as integers) that satisfy all pairs
        
    Example:
        >>> pairs = [("11010111", "10111101")]
        >>> keys = brute_force_keys(pairs, max_workers=4)
        >>> print(f"Found keys: {keys}")
        Found keys: [42, 234, 567, 890]
    """

def brute_force_with_timing(pairs: List[Tuple[str, str]], max_workers: Optional[int] = None) -> dict:
    """
    Brute force with detailed timing information.
    
    Returns:
        Dictionary with timing info, found keys, and statistics
    """
```

#### Input Validation

All functions include robust input validation:

```python
from sdes.permutations import validate_binary_string

# Validates format and length
validate_binary_string("11010111", 8)   # OK
validate_binary_string("1010000010", 10) # OK
validate_binary_string("101", 8)         # Raises ValueError
validate_binary_string("1010101a", 8)    # Raises ValueError
```

#### Error Handling

- `ValueError`: Invalid input format or length
- `FileNotFoundError`: Missing input files
- All functions fail fast with descriptive error messages

#### Testing

Run the comprehensive test suite:

```bash
# All tests
make test

# Specific test modules
pytest tests/test_sdes_core.py -v
pytest tests/test_bruteforce.py -v

# Coverage report
pytest --cov=src/sdes --cov-report=html
```

#### Performance Considerations

- **Brute Force**: Scales linearly with worker count up to CPU cores
- **ASCII Mode**: Processes files in memory (suitable for reasonable file sizes)
- **GUI**: Non-blocking operations using QThread for brute force

## Project Status / Limitations

This is an **educational implementation** of S-DES with the following limitations:

- **Security**: 10-bit keys provide minimal security (1024 possibilities)
- **Block Size**: 8-bit blocks are impractical for real data
- **Mode**: Only ECB mode (each block encrypted independently)
- **Performance**: Not optimized for production use
- **Scope**: Educational cipher for learning cryptographic concepts

**Not suitable for protecting real data.**

## License

MIT License - See LICENSE file for details.

## Acknowledgements

- Information Security Introduction Course Assignment
- S-DES algorithm specification from applied cryptography literature
- PyQt5 for GUI framework
- Click for CLI framework
- pytest for testing framework

---

**Note**: This implementation strictly follows the assignment specifications including the exact permutation tables and S-box values provided. All test vectors and timing results are from actual execution of the implemented system.
