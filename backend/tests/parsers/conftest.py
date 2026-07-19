"""
Shared fixtures for parser tests.
"""
import os
import pytest

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures")


def load_fixture(vendor: str, filename: str) -> str:
    path = os.path.join(FIXTURES_DIR, vendor, filename)
    with open(path) as f:
        return f.read()
