"""
S-DES Command Line Interface

This module provides a comprehensive CLI for S-DES operations including
block encryption/decryption, text processing, and brute force attacks.
"""

import sys
import click
from tabulate import tabulate
from typing import List, Tuple

from .sdes_core import encrypt_block8_with_master_key, decrypt_block8_with_master_key
from .ascii_mode import encrypt_file, decrypt_file, encrypt_text, decrypt_text
from .brute_force import brute_force_with_timing, collision_analysis, save_timing_log
from .permutations import validate_binary_string


def validate_8bit_binary(ctx, param, value):
    """Click callback to validate 8-bit binary strings."""
    try:
        validate_binary_string(value, 8)
        return value
    except ValueError as e:
        raise click.BadParameter(f"Invalid 8-bit binary string: {e}")


def validate_10bit_binary(ctx, param, value):
    """Click callback to validate 10-bit binary strings."""
    try:
        validate_binary_string(value, 10)
        return value
    except ValueError as e:
        raise click.BadParameter(f"Invalid 10-bit binary string: {e}")


def parse_pair(pair_str: str) -> Tuple[str, str]:
    """Parse a plaintext:ciphertext pair string."""
    try:
        parts = pair_str.split(':')
        if len(parts) != 2:
            raise ValueError("Pair must be in format 'plaintext:ciphertext'")
        
        plaintext, ciphertext = parts
        validate_binary_string(plaintext, 8)
        validate_binary_string(ciphertext, 8)
        
        return plaintext, ciphertext
    except ValueError as e:
        raise click.BadParameter(f"Invalid pair '{pair_str}': {e}")


@click.group()
@click.version_option(version="1.0.0")
def cli():
    """S-DES (Simplified Data Encryption Standard) CLI Tool
    
    This tool provides encryption, decryption, and analysis capabilities
    for the S-DES algorithm with 8-bit blocks and 10-bit keys.
    """
    pass


@cli.command()
@click.option('--key', '-k', required=True, callback=validate_10bit_binary,
              help='10-bit binary key (e.g., 1010000010)')
@click.option('--plain', '-p', required=True, callback=validate_8bit_binary,
              help='8-bit binary plaintext (e.g., 11010111)')
def encrypt_block(key: str, plain: str):
    """Encrypt an 8-bit plaintext block."""
    try:
        ciphertext = encrypt_block8_with_master_key(plain, key)
        
        # Create result table
        table_data = [
            ["Plaintext", plain],
            ["Key", key],
            ["Ciphertext", ciphertext]
        ]
        
        click.echo("S-DES Block Encryption")
        click.echo("=" * 22)
        click.echo(tabulate(table_data, headers=["Field", "Value"], tablefmt="grid"))
        
    except Exception as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@cli.command()
@click.option('--key', '-k', required=True, callback=validate_10bit_binary,
              help='10-bit binary key (e.g., 1010000010)')
@click.option('--cipher', '-c', required=True, callback=validate_8bit_binary,
              help='8-bit binary ciphertext (e.g., 10111101)')
def decrypt_block(key: str, cipher: str):
    """Decrypt an 8-bit ciphertext block."""
    try:
        plaintext = decrypt_block8_with_master_key(cipher, key)
        
        # Create result table
        table_data = [
            ["Ciphertext", cipher],
            ["Key", key],
            ["Plaintext", plaintext]
        ]
        
        click.echo("S-DES Block Decryption")
        click.echo("=" * 22)
        click.echo(tabulate(table_data, headers=["Field", "Value"], tablefmt="grid"))
        
    except Exception as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@cli.command()
@click.option('--key', '-k', required=True, callback=validate_10bit_binary,
              help='10-bit binary key')
@click.option('--input', '-i', 'input_file', required=True, type=click.Path(exists=True),
              help='Input file path')
@click.option('--output', '-o', 'output_file', required=True, type=click.Path(),
              help='Output file path')
def encrypt_text(key: str, input_file: str, output_file: str):
    """Encrypt a text file using ASCII mode."""
    try:
        encrypt_file(input_file, output_file, key)
        
        # Show file info
        import os
        input_size = os.path.getsize(input_file)
        output_size = os.path.getsize(output_file)
        
        table_data = [
            ["Input File", input_file],
            ["Output File", output_file],
            ["Key", key],
            ["Input Size", f"{input_size} bytes"],
            ["Output Size", f"{output_size} bytes"]
        ]
        
        click.echo("S-DES Text Encryption")
        click.echo("=" * 21)
        click.echo(tabulate(table_data, headers=["Field", "Value"], tablefmt="grid"))
        click.echo(f"✓ File encrypted successfully")
        
    except Exception as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@cli.command()
@click.option('--key', '-k', required=True, callback=validate_10bit_binary,
              help='10-bit binary key')
@click.option('--input', '-i', 'input_file', required=True, type=click.Path(exists=True),
              help='Input file path')
@click.option('--output', '-o', 'output_file', required=True, type=click.Path(),
              help='Output file path')
def decrypt_text(key: str, input_file: str, output_file: str):
    """Decrypt a text file using ASCII mode."""
    try:
        decrypt_file(input_file, output_file, key)
        
        # Show file info
        import os
        input_size = os.path.getsize(input_file)
        output_size = os.path.getsize(output_file)
        
        table_data = [
            ["Input File", input_file],
            ["Output File", output_file],
            ["Key", key],
            ["Input Size", f"{input_size} bytes"],
            ["Output Size", f"{output_size} bytes"]
        ]
        
        click.echo("S-DES Text Decryption")
        click.echo("=" * 21)
        click.echo(tabulate(table_data, headers=["Field", "Value"], tablefmt="grid"))
        click.echo(f"✓ File decrypted successfully")
        
    except Exception as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@cli.command()
@click.option('--pair', multiple=True, required=True,
              help='Plaintext:ciphertext pair (8-bit binary, e.g., 11010111:10111101)')
@click.option('--workers', '-w', type=int, default=None,
              help='Number of worker threads (default: auto)')
@click.option('--save-log', is_flag=True,
              help='Save timing log to assets/screenshots/bruteforce_time.txt')
def brute(pair: List[str], workers: int, save_log: bool):
    """Brute force attack to find keys for given plaintext-ciphertext pairs."""
    try:
        # Parse pairs
        pairs = []
        for pair_str in pair:
            pairs.append(parse_pair(pair_str))
        
        click.echo("S-DES Brute Force Attack")
        click.echo("=" * 24)
        
        # Show pairs being tested
        pair_table = []
        for i, (p, c) in enumerate(pairs, 1):
            pair_table.append([f"Pair {i}", f"{p} → {c}"])
        
        click.echo("Testing pairs:")
        click.echo(tabulate(pair_table, headers=["#", "Plaintext → Ciphertext"], tablefmt="grid"))
        click.echo()
        
        # Run brute force
        timing_info = brute_force_with_timing(pairs, workers)
        
        # Show results table
        result_table = [
            ["Duration", f"{timing_info['duration']:.3f} seconds"],
            ["Keys Found", len(timing_info['valid_keys'])],
            ["Workers Used", timing_info['workers_used'] or 'auto']
        ]
        
        if timing_info['valid_keys']:
            result_table.append(["First Key", f"{timing_info['valid_keys'][0]} (binary: {format(timing_info['valid_keys'][0], '010b')})"])
            if len(timing_info['valid_keys']) > 1:
                result_table.append(["All Keys", str(timing_info['valid_keys'])])
        
        click.echo()
        click.echo("Results:")
        click.echo(tabulate(result_table, headers=["Metric", "Value"], tablefmt="grid"))
        
        # Save log if requested
        if save_log:
            save_timing_log(timing_info)
        
        # Exit with appropriate code
        if not timing_info['valid_keys']:
            click.echo("⚠ No valid keys found!", err=True)
            sys.exit(1)
        else:
            click.echo("✓ Attack completed successfully")
        
    except Exception as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@cli.command()
@click.option('--samples', '-n', type=int, default=100,
              help='Number of random pairs to analyze (default: 100)')
@click.option('--workers', '-w', type=int, default=None,
              help='Number of worker threads (default: auto)')
def collision_scan(samples: int, workers: int):
    """Analyze key collisions for random plaintext-ciphertext pairs."""
    try:
        click.echo("S-DES Collision Analysis")
        click.echo("=" * 23)
        
        results = collision_analysis(samples, workers)
        
        # Show distribution table
        dist_table = []
        for num_keys, count in sorted(results['collision_distribution'].items()):
            percentage = (count / results['total_samples']) * 100
            dist_table.append([num_keys, count, f"{percentage:.1f}%"])
        
        click.echo("Collision Distribution:")
        click.echo(tabulate(dist_table, 
                          headers=["Keys per Pair", "Occurrences", "Percentage"], 
                          tablefmt="grid"))
        
        # Show statistics
        stats_table = [
            ["Total Samples", results['total_samples']],
            ["Average Collisions", f"{results['average_collisions']:.2f}"],
            ["Min Collisions", results['min_collisions']],
            ["Max Collisions", results['max_collisions']]
        ]
        
        click.echo()
        click.echo("Statistics:")
        click.echo(tabulate(stats_table, headers=["Metric", "Value"], tablefmt="grid"))
        
        # Show sample pairs
        if results['sample_pairs']:
            click.echo()
            click.echo("Sample Pairs (first 10):")
            sample_table = []
            for i, pair in enumerate(results['sample_pairs'][:10], 1):
                sample_table.append([
                    i,
                    pair['plaintext'],
                    pair['ciphertext'],
                    pair['collision_count']
                ])
            
            click.echo(tabulate(sample_table, 
                              headers=["#", "Plaintext", "Ciphertext", "Key Count"], 
                              tablefmt="grid"))
        
    except Exception as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@cli.command()
@click.option('--key', '-k', required=True, callback=validate_10bit_binary,
              help='10-bit binary key')
@click.option('--plain', '-p', required=True, callback=validate_8bit_binary,
              help='8-bit binary plaintext')
def roundtrip(key: str, plain: str):
    """Test encryption followed by decryption (round-trip test)."""
    try:
        # Encrypt
        ciphertext = encrypt_block8_with_master_key(plain, key)
        
        # Decrypt
        decrypted = decrypt_block8_with_master_key(ciphertext, key)
        
        # Check if round-trip successful
        success = (plain == decrypted)
        
        # Create result table
        table_data = [
            ["Original Plaintext", plain],
            ["Key", key],
            ["Ciphertext", ciphertext],
            ["Decrypted Plaintext", decrypted],
            ["Round-trip Success", "✓ YES" if success else "✗ NO"]
        ]
        
        click.echo("S-DES Round-trip Test")
        click.echo("=" * 20)
        click.echo(tabulate(table_data, headers=["Field", "Value"], tablefmt="grid"))
        
        if not success:
            click.echo("⚠ Round-trip test failed!", err=True)
            sys.exit(1)
        else:
            click.echo("✓ Round-trip test passed")
        
    except Exception as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


if __name__ == '__main__':
    cli()
