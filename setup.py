"""Compatibility shim for tools that still call ``setup.py``.

All package metadata (name, version, dependencies, entry points) lives in
pyproject.toml; the version comes from utils/version.py.
"""

from setuptools import setup

setup()
