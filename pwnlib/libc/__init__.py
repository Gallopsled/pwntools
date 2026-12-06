"""
Module for convenient functions specific to different libcs.
"""
from pwnlib.libc import glibc, musl

__all__ = ['glibc', 'musl']
