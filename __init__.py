# StegXtract - Ultimate Steganography CTF Forensics Tool
"""StegXtract: A comprehensive steganography analysis and extraction toolkit.

The version is defined once in utils/version.py.
"""

try:
    from .utils.version import __version__  # imported as a package
except ImportError:  # pragma: no cover - imported as a plain module
    from utils.version import __version__  # type: ignore
