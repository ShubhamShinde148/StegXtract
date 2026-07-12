"""
StegXtract - Cross-platform Terminal Colors & UI Module

Provides colorized terminal output that works on both Windows and Linux.
Uses colorama for Windows compatibility. Includes ASCII art banner,
progress bars, severity-tagged findings, and formatted section headers.
"""

import sys
import os
from typing import Optional

try:
    from colorama import init as colorama_init, Fore, Style
    colorama_init(autoreset=True)
    _COLORAMA_AVAILABLE = True
except ImportError:
    _COLORAMA_AVAILABLE = False


# ---------------------------------------------------------------------------
# Color constants
# ---------------------------------------------------------------------------
if _COLORAMA_AVAILABLE:
    RED = Fore.RED
    GREEN = Fore.GREEN
    YELLOW = Fore.YELLOW
    BLUE = Fore.BLUE
    MAGENTA = Fore.MAGENTA
    CYAN = Fore.CYAN
    WHITE = Fore.WHITE
    BOLD = Style.BRIGHT
    RESET = Style.RESET_ALL
else:
    # Fallback: use ANSI codes directly (works on most modern terminals)
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


# ---------------------------------------------------------------------------
# Severity color mapping
# ---------------------------------------------------------------------------
SEVERITY_COLORS = {
    "CRITICAL": RED + BOLD,
    "HIGH": RED,
    "MEDIUM": YELLOW,
    "LOW": CYAN,
    "INFO": BLUE,
}

CRITICAL = SEVERITY_COLORS["CRITICAL"]
HIGH = SEVERITY_COLORS["HIGH"]
MEDIUM = SEVERITY_COLORS["MEDIUM"]
LOW = SEVERITY_COLORS["LOW"]
INFO = SEVERITY_COLORS["INFO"]


# ---------------------------------------------------------------------------
# ASCII Art Banner
# ---------------------------------------------------------------------------
_BANNER_ART = r"""
{cyan}{bold}
  ____  _             __  ___   _                  _   
 / ___|| |_ ___  __ _\ \/ / |_| |_ __ __ _  ___| |_ 
 \___ \| __/ _ \/ _` |\  /| __| '__/ _` |/ __| __|
  ___) | ||  __/ (_| |/  \| |_| | | (_| | (__| |_ 
 |____/ \__\___|\__, /_/\_\\__|_|  \__,_|\___|\__|
                |___/                              
{reset}
{magenta}{bold}  ╔══════════════════════════════════════════════════╗
  ║  Ultimate Steganography CTF Forensics Toolkit   ║
  ╚══════════════════════════════════════════════════╝{reset}
"""


def banner() -> str:
    """
    Return and print the StegXtract ASCII art banner.

    Returns:
        str: The formatted banner string.
    """
    text = _BANNER_ART.format(
        cyan=CYAN,
        bold=BOLD,
        reset=RESET,
        magenta=MAGENTA,
    )
    print(text)
    return text


# ---------------------------------------------------------------------------
# Section header
# ---------------------------------------------------------------------------
def section_header(title: str) -> str:
    """
    Print a visually distinct section header.

    Args:
        title: The section title to display.

    Returns:
        str: The formatted header string.
    """
    width = max(len(title) + 6, 50)
    border = "═" * width
    header = (
        f"\n{CYAN}{BOLD}╔{border}╗\n"
        f"║  {title.upper()}{' ' * (width - len(title) - 3)} ║\n"
        f"╚{border}╝{RESET}\n"
    )
    print(header)
    return header


# ---------------------------------------------------------------------------
# Finding output
# ---------------------------------------------------------------------------
def finding(severity: str, title: str, details: str = "") -> str:
    """
    Print a formatted finding with severity level.

    Args:
        severity: One of CRITICAL, HIGH, MEDIUM, LOW, INFO.
        title:    Short description of the finding.
        details:  Optional extended details.

    Returns:
        str: The formatted finding string.
    """
    sev_upper = severity.upper()
    color = SEVERITY_COLORS.get(sev_upper, BLUE)
    tag = f"[{sev_upper}]"
    line = f"  {color}{BOLD}{tag:12s}{RESET} {BOLD}{title}{RESET}"
    if details:
        # Indent detail lines under the finding
        detail_lines = details.strip().split("\n")
        indented = "\n".join(f"              {d}" for d in detail_lines)
        line += f"\n{indented}"
    print(line)
    return line


# ---------------------------------------------------------------------------
# Progress bar
# ---------------------------------------------------------------------------
def progress(current: int, total: int, desc: str = "", bar_len: int = 30) -> str:
    """
    Print and return a progress bar string.

    Example output: ``Scanning pixels  [████████░░░░░░░░]  52%``

    Args:
        current: Current progress count.
        total:   Total count.
        desc:    Short description shown before the bar.
        bar_len: Character width of the bar (default 30).

    Returns:
        str: The formatted progress bar string.
    """
    if total <= 0:
        ratio = 1.0
    else:
        ratio = min(current / total, 1.0)

    filled = int(bar_len * ratio)
    empty = bar_len - filled
    pct = int(ratio * 100)

    bar = f"{GREEN}{'█' * filled}{RESET}{'░' * empty}"
    text = f"\r  {BOLD}{desc:24s}{RESET} [{bar}] {BOLD}{pct:>3d}%{RESET}"

    sys.stdout.write(text)
    sys.stdout.flush()

    # Print newline when complete
    if current >= total:
        sys.stdout.write("\n")
        sys.stdout.flush()

    return text


# ---------------------------------------------------------------------------
# Convenience log helpers
# ---------------------------------------------------------------------------
def success(msg: str) -> str:
    """Print a green success message with ✓ prefix.

    Args:
        msg: The success message.

    Returns:
        str: The formatted message.
    """
    text = f"  {GREEN}{BOLD}[✓]{RESET} {msg}"
    print(text)
    return text


def error(msg: str) -> str:
    """Print a red error message with ✗ prefix.

    Args:
        msg: The error message.

    Returns:
        str: The formatted message.
    """
    text = f"  {RED}{BOLD}[✗]{RESET} {msg}"
    print(text)
    return text


def warning(msg: str) -> str:
    """Print a yellow warning message with ⚠ prefix.

    Args:
        msg: The warning message.

    Returns:
        str: The formatted message.
    """
    text = f"  {YELLOW}{BOLD}[⚠]{RESET} {msg}"
    print(text)
    return text


def info(msg: str) -> str:
    """Print a blue informational message with ℹ prefix.

    Args:
        msg: The informational message.

    Returns:
        str: The formatted message.
    """
    text = f"  {BLUE}{BOLD}[ℹ]{RESET} {msg}"
    print(text)
    return text
