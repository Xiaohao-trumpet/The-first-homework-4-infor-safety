"""
S-DES Brute Force Attack Implementation

This module provides multithreaded brute force capabilities for S-DES,
including key search and collision analysis.
"""

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Tuple, Optional, Set
from .sdes_core import encrypt_block8_with_master_key
from .permutations import validate_binary_string


def int_to_10bit_key(key_int: int) -> str:
    """
    Convert an integer (0-1023) to a 10-bit binary key string.
    
    Args:
        key_int: Integer from 0 to 1023
        
    Returns:
        10-bit binary string
        
    Raises:
        ValueError: If key_int is not in range 0-1023
    """
    if not 0 <= key_int <= 1023:
        raise ValueError(f"Key must be 0-1023, got {key_int}")
    
    return format(key_int, '010b')


def test_key_against_pairs(key_int: int, pairs: List[Tuple[str, str]]) -> bool:
    """
    Test if a key satisfies all given plaintext-ciphertext pairs.
    
    Args:
        key_int: Key as integer (0-1023)
        pairs: List of (plaintext, ciphertext) pairs as 8-bit binary strings
        
    Returns:
        True if key satisfies all pairs, False otherwise
    """
    key_str = int_to_10bit_key(key_int)
    
    for plaintext, expected_ciphertext in pairs:
        try:
            actual_ciphertext = encrypt_block8_with_master_key(plaintext, key_str)
            if actual_ciphertext != expected_ciphertext:
                return False
        except ValueError:
            # Invalid input format
            return False
    
    return True


def brute_force_chunk(start_key: int, end_key: int, pairs: List[Tuple[str, str]]) -> List[int]:
    """
    Brute force a chunk of the key space.
    
    Args:
        start_key: Starting key (inclusive)
        end_key: Ending key (exclusive)
        pairs: List of (plaintext, ciphertext) pairs
        
    Returns:
        List of keys that satisfy all pairs
    """
    valid_keys = []
    
    for key_int in range(start_key, end_key):
        if test_key_against_pairs(key_int, pairs):
            valid_keys.append(key_int)
    
    return valid_keys


def brute_force_keys(pairs: List[Tuple[str, str]], max_workers: Optional[int] = None) -> List[int]:
    """
    Brute force search for keys that satisfy given plaintext-ciphertext pairs.
    
    Searches the entire 10-bit key space (0-1023) using multiple threads.
    
    Args:
        pairs: List of (plaintext, ciphertext) pairs as 8-bit binary strings
        max_workers: Maximum number of worker threads (None for default)
        
    Returns:
        List of keys (as integers) that satisfy all pairs
        
    Raises:
        ValueError: If pairs contain invalid binary strings
    """
    if not pairs:
        raise ValueError("At least one plaintext-ciphertext pair is required")
    
    # Validate all pairs
    for plaintext, ciphertext in pairs:
        validate_binary_string(plaintext, 8)
        validate_binary_string(ciphertext, 8)
    
    # Determine chunk size for parallel processing
    total_keys = 1024  # 2^10
    if max_workers is None:
        max_workers = min(32, (total_keys // 4) + 1)
    
    chunk_size = max(1, total_keys // max_workers)
    
    valid_keys = []
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        # Submit chunks
        futures = []
        for start in range(0, total_keys, chunk_size):
            end = min(start + chunk_size, total_keys)
            future = executor.submit(brute_force_chunk, start, end, pairs)
            futures.append(future)
        
        # Collect results
        for future in as_completed(futures):
            chunk_keys = future.result()
            valid_keys.extend(chunk_keys)
    
    return sorted(valid_keys)


def brute_force_with_timing(pairs: List[Tuple[str, str]], max_workers: Optional[int] = None) -> dict:
    """
    Brute force search with detailed timing information.
    
    Args:
        pairs: List of (plaintext, ciphertext) pairs as 8-bit binary strings
        max_workers: Maximum number of worker threads
        
    Returns:
        Dictionary with timing info and results
    """
    start_time = time.time()
    start_timestamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(start_time))
    
    print(f"Brute force attack started at: {start_timestamp}")
    print(f"Searching {len(pairs)} plaintext-ciphertext pair(s)")
    print(f"Key space: 0-1023 (1024 total keys)")
    print(f"Workers: {max_workers if max_workers else 'auto'}")
    print("-" * 50)
    
    valid_keys = brute_force_keys(pairs, max_workers)
    
    end_time = time.time()
    end_timestamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(end_time))
    duration = end_time - start_time
    
    print(f"Brute force attack completed at: {end_timestamp}")
    print(f"Total duration: {duration:.3f} seconds")
    print(f"Keys found: {len(valid_keys)}")
    
    if valid_keys:
        print(f"First key found: {valid_keys[0]} (binary: {int_to_10bit_key(valid_keys[0])})")
        if len(valid_keys) > 1:
            print(f"All valid keys: {valid_keys}")
    else:
        print("No valid keys found!")
    
    return {
        "start_time": start_time,
        "end_time": end_time,
        "start_timestamp": start_timestamp,
        "end_timestamp": end_timestamp,
        "duration": duration,
        "valid_keys": valid_keys,
        "pairs_tested": len(pairs),
        "workers_used": max_workers
    }


def find_all_keys_for_pair(plaintext: str, ciphertext: str) -> List[int]:
    """
    Find all keys that map a specific plaintext to a specific ciphertext.
    
    This function is used for collision analysis to determine how many
    different keys can produce the same (plaintext, ciphertext) pair.
    
    Args:
        plaintext: 8-bit binary string
        ciphertext: 8-bit binary string
        
    Returns:
        List of keys (as integers) that map plaintext to ciphertext
    """
    return brute_force_keys([(plaintext, ciphertext)])


def collision_analysis(num_samples: int = 100, max_workers: Optional[int] = None) -> dict:
    """
    Analyze key collisions for random plaintext-ciphertext pairs.
    
    This function generates random plaintexts, finds their ciphertexts under
    random keys, then determines how many keys can produce each pair.
    
    Args:
        num_samples: Number of random pairs to analyze
        max_workers: Maximum number of worker threads
        
    Returns:
        Dictionary with collision statistics
    """
    import random
    
    collision_counts = {}
    sample_pairs = []
    
    print(f"Analyzing key collisions for {num_samples} random pairs...")
    
    for i in range(num_samples):
        # Generate random plaintext and key
        plaintext_int = random.randint(0, 255)
        key_int = random.randint(0, 1023)
        
        plaintext = format(plaintext_int, '08b')
        key = int_to_10bit_key(key_int)
        
        # Encrypt to get ciphertext
        ciphertext = encrypt_block8_with_master_key(plaintext, key)
        
        # Find all keys that produce this pair
        all_keys = find_all_keys_for_pair(plaintext, ciphertext)
        num_keys = len(all_keys)
        
        # Track statistics
        if num_keys not in collision_counts:
            collision_counts[num_keys] = 0
        collision_counts[num_keys] += 1
        
        sample_pairs.append({
            "plaintext": plaintext,
            "ciphertext": ciphertext,
            "original_key": key_int,
            "all_keys": all_keys,
            "collision_count": num_keys
        })
        
        if (i + 1) % 10 == 0:
            print(f"Processed {i + 1}/{num_samples} pairs...")
    
    # Calculate statistics
    total_pairs = len(sample_pairs)
    avg_collisions = sum(pair["collision_count"] for pair in sample_pairs) / total_pairs
    max_collisions = max(pair["collision_count"] for pair in sample_pairs)
    min_collisions = min(pair["collision_count"] for pair in sample_pairs)
    
    return {
        "total_samples": total_pairs,
        "collision_distribution": collision_counts,
        "average_collisions": avg_collisions,
        "max_collisions": max_collisions,
        "min_collisions": min_collisions,
        "sample_pairs": sample_pairs[:10]  # Keep only first 10 for display
    }


def save_timing_log(timing_info: dict, filename: str = "assets/screenshots/bruteforce_time.txt") -> None:
    """
    Save brute force timing information to a file.
    
    Args:
        timing_info: Dictionary from brute_force_with_timing
        filename: Output file path
    """
    import os
    
    # Ensure directory exists
    os.makedirs(os.path.dirname(filename), exist_ok=True)
    
    with open(filename, 'w') as f:
        f.write("S-DES Brute Force Attack Timing Log\n")
        f.write("=" * 40 + "\n\n")
        f.write(f"Start Time: {timing_info['start_timestamp']}\n")
        f.write(f"End Time: {timing_info['end_timestamp']}\n")
        f.write(f"Duration: {timing_info['duration']:.3f} seconds\n")
        f.write(f"Pairs Tested: {timing_info['pairs_tested']}\n")
        f.write(f"Workers Used: {timing_info['workers_used']}\n")
        f.write(f"Keys Found: {len(timing_info['valid_keys'])}\n")
        
        if timing_info['valid_keys']:
            f.write(f"First Key: {timing_info['valid_keys'][0]} ")
            f.write(f"(binary: {int_to_10bit_key(timing_info['valid_keys'][0])})\n")
            f.write(f"All Keys: {timing_info['valid_keys']}\n")
        else:
            f.write("No valid keys found.\n")
    
    print(f"Timing log saved to: {filename}")
