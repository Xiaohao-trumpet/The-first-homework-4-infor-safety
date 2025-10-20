"""
S-DES module main entry point.

This allows running the module with: python -m sdes
"""

import sys
from .cli import cli

if __name__ == '__main__':
    cli()
