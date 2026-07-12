"""
StegXtract - Platform Detection & External Tool Availability

Detects the host operating system and probes for external CLI tools
commonly used in steganography CTF challenges.  Works on Windows,
Linux (especially Kali), and macOS.
"""

import platform
import shutil
from typing import Dict, Optional

from .colors import success, error, info, section_header, BOLD, RESET, GREEN, RED


# ---------------------------------------------------------------------------
# Supported external tools
# ---------------------------------------------------------------------------
SUPPORTED_TOOLS = [
    "steghide",
    "stegseek",
    "zsteg",
    "stegoveritas",
    "outguess",
    "jsteg",
    "foremost",
    "exiftool",
    "pngcheck",
    "identify",
    "stegcracker",
    "openstego",
    "binwalk",
    "strings",
]

# ---------------------------------------------------------------------------
# Installation hints  (tool -> {os: command})
# ---------------------------------------------------------------------------
_INSTALL_HINTS: Dict[str, Dict[str, str]] = {
    "steghide": {
        "linux": "sudo apt install steghide",
        "macos": "brew install steghide",
        "windows": "Download from http://steghide.sourceforge.net/",
    },
    "stegseek": {
        "linux": "sudo apt install stegseek  # or download .deb from GitHub",
        "macos": "Build from source: https://github.com/RickdeJager/stegseek",
        "windows": "Use WSL: sudo apt install stegseek",
    },
    "zsteg": {
        "linux": "gem install zsteg",
        "macos": "gem install zsteg",
        "windows": "gem install zsteg  (requires Ruby)",
    },
    "stegoveritas": {
        "linux": "pip install stegoveritas && stegoveritas_install_deps",
        "macos": "pip install stegoveritas && stegoveritas_install_deps",
        "windows": "pip install stegoveritas",
    },
    "outguess": {
        "linux": "sudo apt install outguess",
        "macos": "brew install outguess",
        "windows": "Use WSL: sudo apt install outguess",
    },
    "jsteg": {
        "linux": "go install github.com/lukechampine/jsteg@latest",
        "macos": "go install github.com/lukechampine/jsteg@latest",
        "windows": "go install github.com/lukechampine/jsteg@latest",
    },
    "foremost": {
        "linux": "sudo apt install foremost",
        "macos": "brew install foremost",
        "windows": "Use WSL: sudo apt install foremost",
    },
    "exiftool": {
        "linux": "sudo apt install libimage-exiftool-perl",
        "macos": "brew install exiftool",
        "windows": "Download from https://exiftool.org/",
    },
    "pngcheck": {
        "linux": "sudo apt install pngcheck",
        "macos": "brew install pngcheck",
        "windows": "Download from http://www.libpng.org/pub/png/apps/pngcheck.html",
    },
    "identify": {
        "linux": "sudo apt install imagemagick",
        "macos": "brew install imagemagick",
        "windows": "Download from https://imagemagick.org/script/download.php",
    },
    "stegcracker": {
        "linux": "pip install stegcracker",
        "macos": "pip install stegcracker",
        "windows": "pip install stegcracker",
    },
    "openstego": {
        "linux": "sudo apt install openstego  # or download jar from GitHub",
        "macos": "Download from https://www.openstego.com/",
        "windows": "Download from https://www.openstego.com/",
    },
    "binwalk": {
        "linux": "sudo apt install binwalk",
        "macos": "brew install binwalk",
        "windows": "pip install binwalk  (limited support)",
    },
    "strings": {
        "linux": "sudo apt install binutils",
        "macos": "Available by default (Xcode CLI tools)",
        "windows": "Download Sysinternals Strings from Microsoft",
    },
}


# ---------------------------------------------------------------------------
# OS detection
# ---------------------------------------------------------------------------
def detect_os() -> str:
    """
    Detect the host operating system.

    Returns:
        str: One of ``'windows'``, ``'linux'``, or ``'macos'``.
    """
    system = platform.system().lower()
    if system == "darwin":
        return "macos"
    if system == "windows":
        return "windows"
    # Default everything else (Linux, FreeBSD, etc.) to linux
    return "linux"


# ---------------------------------------------------------------------------
# Tool availability
# ---------------------------------------------------------------------------
def check_tool(tool_name: str) -> bool:
    """
    Check whether a CLI tool is available on the system PATH.

    Args:
        tool_name: Name of the executable to look up (e.g. ``'steghide'``).

    Returns:
        bool: ``True`` if the tool is found, ``False`` otherwise.
    """
    return shutil.which(tool_name) is not None


def get_available_tools() -> Dict[str, bool]:
    """
    Probe all supported external tools and return their availability.

    Returns:
        dict: Mapping of ``{tool_name: is_available}`` for every tool
        listed in :data:`SUPPORTED_TOOLS`.
    """
    return {tool: check_tool(tool) for tool in SUPPORTED_TOOLS}


# ---------------------------------------------------------------------------
# Pretty-print status
# ---------------------------------------------------------------------------
def print_tool_status() -> Dict[str, bool]:
    """
    Print a formatted table showing which external tools are available.

    Returns:
        dict: The same availability mapping produced by
        :func:`get_available_tools`.
    """
    section_header("External Tool Availability")
    tools = get_available_tools()

    available_count = sum(1 for v in tools.values() if v)
    total_count = len(tools)

    for tool_name, is_available in tools.items():
        if is_available:
            path = shutil.which(tool_name) or ""
            success(f"{tool_name:18s} → {path}")
        else:
            error(f"{tool_name:18s} → not found")

    # Summary line
    color = GREEN if available_count == total_count else RED
    print(
        f"\n  {BOLD}{color}{available_count}/{total_count}{RESET}"
        f" tools available on this system.\n"
    )

    return tools


# ---------------------------------------------------------------------------
# Install suggestions
# ---------------------------------------------------------------------------
def suggest_install(tool_name: str) -> str:
    """
    Return an installation suggestion string for a given tool.

    Args:
        tool_name: The tool to look up (case-insensitive).

    Returns:
        str: Human-readable install command or guidance.  Returns a
        generic message if the tool is unknown.
    """
    tool_lower = tool_name.lower()
    current_os = detect_os()
    hints = _INSTALL_HINTS.get(tool_lower)

    if hints is None:
        return f"No install instructions available for '{tool_name}'."

    suggestion = hints.get(current_os, hints.get("linux", ""))
    return f"Install {tool_name} on {current_os}: {suggestion}"
