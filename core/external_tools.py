"""
External CLI Tools Runner for StegXtract.

Provides a unified interface to run external steganography and forensics CLI tools
(steghide, zsteg, binwalk, foremost, etc.) with graceful error handling, timeout
management, and structured result collection.

All tools are optional — the runner detects availability at init and skips
unavailable tools with informative messages. On Windows, Linux-only tools are
skipped automatically. Every method catches exceptions and returns partial results
so that a single tool failure never crashes the full pipeline.

Usage:
    runner = ExternalToolsRunner("secret.png", output_dir="./out")
    results = runner.analyze()
"""

import subprocess
import shutil
import os
import platform
import re
import string
import logging
import time
from pathlib import Path
from typing import Dict, List, Optional, Any, Set, Tuple

from utils.config import cfg
from utils.flags import find_flags, printable_ratio
from utils.wordlist import MINI_WORDLIST, get_wordlist

logger = logging.getLogger("stegxtract.external_tools")

# ---------------------------------------------------------------------------
# Common wordlists & passwords
# ---------------------------------------------------------------------------

COMMON_PASSWORDS: List[str] = [
    "", "password", "123456", "secret", "steganography", "hidden",
    "admin", "letmein", "welcome", "monkey", "dragon", "master",
    "qwerty", "abc123", "password1", "iloveyou", "trustno1",
    "steg", "flag", "ctf", "pass", "test", "1234", "12345",
    # CTF-specific
    "stego", "hackme", "hack", "capture", "theflag", "forensics",
    "crypto", "security", "p4ssw0rd", "s3cr3t", "h1dd3n",
    "s4f3", "r00t", "toor", "kali", "linux", "hacker",
    "cyber", "pwn", "exploit", "inject", "shell", "reverse",
    "decode", "encode", "extract", "embed", "pixel", "lsb",
    "f5", "outguess", "jsteg", "steghide", "openstego",
    # Common words
    "love", "shadow", "sunshine", "princess", "football",
    "charlie", "access", "hello", "batman", "superman",
    # Numbers
    "0000", "1111", "1337", "4444", "9999", "0123",
    "123", "321", "111", "000", "999", "42",
    "123456789", "12345678", "654321", "112233",
    # Challenge-related
    "challenge", "solved", "answer", "key", "unlock",
    "open", "sesame", "opensesame", "abracadabra",
    "magic", "wizard", "cipher", "enigma", "turing",
    # Stego tools
    "snow", "whitespace", "invisible", "null", "zero",
    "bit", "byte", "binary", "hex", "base64",
]

DEFAULT_ROCKYOU_PATHS: List[str] = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt",
    "/opt/wordlists/rockyou.txt",
    os.path.expanduser("~/wordlists/rockyou.txt"),
    os.path.expanduser("~/rockyou.txt"),
]

_BUILTIN_WORDLIST = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                 "wordlists", "common.txt")

# Password-based tools that start a JVM per attempt are slow; cap their list.
_SLOW_TOOL_PASSWORD_CAP = 150

# Tools that are Linux-only (Ruby gems, apt packages, Go binaries, etc.)
LINUX_ONLY_TOOLS = {"zsteg", "stegoveritas", "stegcracker", "foremost", "openstego", "jsteg"}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _is_windows() -> bool:
    """Return True when running on Windows."""
    return platform.system().lower() == "windows"


def _locate_rockyou() -> Optional[str]:
    """Try to find rockyou.txt in common locations, fall back to built-in wordlist."""
    for p in DEFAULT_ROCKYOU_PATHS:
        if os.path.isfile(p):
            return p
    # Fallback: built-in common passwords wordlist shipped with StegXtract
    builtin = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "wordlists", "common.txt")
    if os.path.isfile(builtin):
        return builtin
    return None


class ExternalToolsRunner:
    """Unified runner for external steganography / forensics CLI tools.

    Parameters
    ----------
    filepath : str
        Path to the input file to analyse.
    output_dir : str, optional
        Base directory for tool output artefacts (default ``"output"``).
    wordlist_path : str, optional
        Path to a custom wordlist for brute-force tools.

    Attributes
    ----------
    results : dict
        Accumulated results from all tool runs keyed by tool name.
    available_tools : dict
        Mapping of tool name → absolute path (or ``None`` if unavailable).
    """

    # ------------------------------------------------------------------
    # Construction & discovery
    # ------------------------------------------------------------------

    def __init__(
        self,
        filepath: str,
        output_dir: Optional[str] = None,
        wordlist_path: Optional[str] = None,
        scan_results: Optional[Dict[str, Any]] = None,
        mode: str = "normal",
    ):
        self.filepath: str = os.path.abspath(filepath)
        self.output_dir: str = os.path.abspath(output_dir or "output")
        self.wordlist_path: Optional[str] = wordlist_path
        self.scan_results: Optional[Dict[str, Any]] = scan_results
        self.mode: str = mode
        self.base_timeout: int = max(5, int(cfg("scan.timeout_per_tool", 30) or 30))
        self._passwords: Optional[List[str]] = None
        self.results: Dict[str, Any] = {}
        self._errors: List[Dict[str, str]] = []
        self._skipped: List[Dict[str, str]] = []
        self._ran: List[str] = []
        self._ran_set: Set[str] = set()  # deduplication guard

        if not os.path.isfile(self.filepath):
            raise FileNotFoundError(f"Input file not found: {self.filepath}")

        os.makedirs(self.output_dir, exist_ok=True)

        self.available_tools: Dict[str, Optional[str]] = self._check_tools()

    # ------------------------------------------------------------------
    # Tool availability
    # ------------------------------------------------------------------

    def _check_tools(self) -> Dict[str, Optional[str]]:
        """Detect which external CLI tools are installed.

        Returns a dict mapping canonical tool names to their resolved paths,
        or ``None`` when a tool is not found.  On Windows, tools in
        :data:`LINUX_ONLY_TOOLS` are automatically marked as unavailable.
        """
        tool_names = [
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
        found: Dict[str, Optional[str]] = {}
        custom_paths = cfg("tools.tool_paths", {}) or {}
        for name in tool_names:
            custom = custom_paths.get(name) if isinstance(custom_paths, dict) else None
            if custom:
                resolved = custom if os.path.isfile(str(custom)) else shutil.which(str(custom))
                found[name] = resolved
                if not resolved:
                    logger.warning("Configured path for '%s' not found: %s", name, custom)
                continue
            if _is_windows() and name in LINUX_ONLY_TOOLS:
                found[name] = None
                logger.debug("Skipping Linux-only tool '%s' on Windows.", name)
            else:
                path = shutil.which(name)
                found[name] = path
                if path:
                    logger.debug("Found tool '%s' at '%s'.", name, path)
                else:
                    logger.debug("Tool '%s' not found in PATH.", name)
        return found

    def _is_available(self, tool_name: str) -> bool:
        """Return ``True`` if *tool_name* is available on the system."""
        return self.available_tools.get(tool_name) is not None

    def _exe(self, tool_name: str) -> str:
        """Resolved executable path (honours ``tools.tool_paths`` in settings)."""
        return self.available_tools.get(tool_name) or tool_name

    def _t(self, factor: float = 1.0) -> int:
        """Timeout in seconds: ``scan.timeout_per_tool`` scaled for slow tools."""
        return int(self.base_timeout * factor)

    # ------------------------------------------------------------------
    # Password candidates (shared by steghide / outguess / openstego)
    # ------------------------------------------------------------------

    def password_candidates(self) -> List[str]:
        """Ordered, de-duplicated passwords to try.

        Order: smart passwords from the file itself, the built-in common
        list, ``wordlists/common.txt``, then (deep/nuclear) the 600-entry
        mini wordlist and the user's ``-w`` wordlist (capped by
        ``passwords.max_wordlist_attempts``), then (nuclear, if enabled)
        every 4-digit PIN.
        """
        if self._passwords is not None:
            return self._passwords
        ordered: List[str] = [""]
        if cfg("passwords.use_smart_passwords", True):
            ordered.extend(self.generate_smart_passwords(self.scan_results))
        ordered.extend(COMMON_PASSWORDS)
        if cfg("passwords.use_builtin_wordlist", True) and os.path.isfile(_BUILTIN_WORDLIST):
            try:
                with open(_BUILTIN_WORDLIST, "r", encoding="utf-8", errors="ignore") as fh:
                    ordered.extend(line.strip() for line in fh)
            except OSError as exc:
                logger.debug("Could not read built-in wordlist: %s", exc)
        deep = self.mode in ("deep", "nuclear")
        if deep and cfg("passwords.use_builtin_wordlist", True):
            ordered.extend(MINI_WORDLIST)
        if self.wordlist_path:
            cap = int(cfg("passwords.max_wordlist_attempts", 500) or 500)
            taken = 0
            for pw in get_wordlist(self.wordlist_path):
                pw = pw.strip()
                if pw:
                    ordered.append(pw)
                    taken += 1
                    if taken >= cap:
                        break
        if self.mode == "nuclear" and cfg("passwords.four_digit_bruteforce", False):
            ordered.extend(f"{n:04d}" for n in range(10000))

        seen: Set[str] = set()
        result: List[str] = []
        for pw in ordered:
            if pw not in seen:
                seen.add(pw)
                result.append(pw)
        self._passwords = result
        return result

    # ------------------------------------------------------------------
    # Safe command execution
    # ------------------------------------------------------------------

    def _run_command(
        self,
        cmd: List[str],
        timeout: int = 60,
        cwd: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute *cmd* via ``subprocess.run`` with timeout and capture.

        Parameters
        ----------
        cmd : list[str]
            Command and arguments.
        timeout : int
            Maximum seconds to allow before killing the process.
        cwd : str, optional
            Working directory for the subprocess.

        Returns
        -------
        dict
            ``{"success": bool, "stdout": str, "stderr": str,
            "returncode": int | None, "command": str, "error": str | None}``
        """
        cmd_str = " ".join(cmd)
        logger.info("Running: %s", cmd_str)
        result: Dict[str, Any] = {
            "success": False,
            "stdout": "",
            "stderr": "",
            "returncode": None,
            "command": cmd_str,
            "error": None,
        }
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=cwd,
            )
            result["stdout"] = proc.stdout or ""
            result["stderr"] = proc.stderr or ""
            result["returncode"] = proc.returncode
            result["success"] = proc.returncode == 0
        except subprocess.TimeoutExpired:
            result["error"] = f"Command timed out after {timeout}s"
            logger.warning("Timeout: %s", cmd_str)
        except FileNotFoundError:
            result["error"] = f"Executable not found: {cmd[0]}"
            logger.warning("Not found: %s", cmd[0])
        except PermissionError as exc:
            result["error"] = f"Permission denied: {exc}"
            logger.warning("Permission denied running %s", cmd_str)
        except OSError as exc:
            result["error"] = f"OS error: {exc}"
            logger.warning("OS error running %s: %s", cmd_str, exc)
        return result

    def _make_tool_dir(self, tool_name: str) -> str:
        """Create and return a per-tool output subdirectory."""
        d = os.path.join(self.output_dir, tool_name)
        os.makedirs(d, exist_ok=True)
        return d

    def _skip(self, tool_name: str, reason: str) -> Dict[str, Any]:
        """Record a skipped tool and return a stub result dict."""
        entry = {"tool": tool_name, "reason": reason}
        self._skipped.append(entry)
        logger.info("Skipped %s: %s", tool_name, reason)
        return {
            "tool": tool_name,
            "status": "skipped",
            "reason": reason,
            "findings": [],
        }

    def _error_result(self, tool_name: str, error: str) -> Dict[str, Any]:
        """Record an errored tool and return a stub result dict."""
        entry = {"tool": tool_name, "error": error}
        self._errors.append(entry)
        logger.error("Error in %s: %s", tool_name, error)
        return {
            "tool": tool_name,
            "status": "error",
            "error": error,
            "findings": [],
        }

    # ------------------------------------------------------------------
    # Individual tool runners
    # ------------------------------------------------------------------

    def run_steghide(self, passphrase: str = "") -> Dict[str, Any]:
        """Run ``steghide extract`` against the input file.

        Attempts extraction with the supplied *passphrase* first, then
        iterates over :data:`COMMON_PASSWORDS` if a wordlist is not set.
        If a wordlist *is* provided, each line is tried until one works.

        Returns
        -------
        dict
            Structured results including any extracted file path.
        """
        tool = "steghide"
        if not self._is_available(tool):
            return self._skip(tool, "steghide not found in PATH")

        out_dir = self._make_tool_dir(tool)
        result: Dict[str, Any] = {
            "tool": tool,
            "status": "ran",
            "extracted_files": [],
            "tried_passwords": 0,
            "successful_password": None,
            "findings": [],
            "errors": [],
        }

        candidates = self.password_candidates()
        passwords_to_try: List[str] = [passphrase] + [p for p in candidates if p != passphrase]

        for pw in passwords_to_try:
            result["tried_passwords"] += 1
            out_file = os.path.join(out_dir, f"extracted_{result['tried_passwords']}")
            cmd = [
                self._exe("steghide"), "extract",
                "-sf", self.filepath,
                "-p", pw,
                "-f",
                "-xf", out_file,
            ]
            run = self._run_command(cmd, timeout=self._t(1))
            if run["success"]:
                result["successful_password"] = pw if pw else "<empty>"
                if os.path.isfile(out_file) and os.path.getsize(out_file) > 0:
                    result["extracted_files"].append(out_file)
                    result["findings"].append(
                        f"Extracted data with password '{pw if pw else '<empty>'}' → {out_file}"
                    )
                else:
                    result["findings"].append(
                        f"steghide reported success with password '{pw if pw else '<empty>'}' "
                        "but no output file was produced."
                    )
                break  # Stop on first success

        if not result["extracted_files"]:
            result["findings"].append(
                f"No data extracted after trying {result['tried_passwords']} passwords."
            )

        if tool not in self._ran_set:
            self._ran.append(tool)
            self._ran_set.add(tool)
        self.results[tool] = result
        return result

    def run_stegseek(self, wordlist: Optional[str] = None) -> Dict[str, Any]:
        """Run ``stegseek`` (fast steghide cracker) against the input file.

        Uses the provided *wordlist*, the instance-level wordlist, or
        attempts to locate ``rockyou.txt`` automatically.

        Returns
        -------
        dict
            Structured results with any extracted file and cracked passphrase.
        """
        tool = "stegseek"
        if not self._is_available(tool):
            return self._skip(tool, "stegseek not found in PATH")

        out_dir = self._make_tool_dir(tool)
        result: Dict[str, Any] = {
            "tool": tool,
            "status": "ran",
            "extracted_file": None,
            "cracked_passphrase": None,
            "findings": [],
            "errors": [],
        }

        wl = wordlist or self.wordlist_path or _locate_rockyou()
        if not wl or not os.path.isfile(wl):
            result["errors"].append("No wordlist found for stegseek.")
            result["status"] = "error"
            self._errors.append({"tool": tool, "error": "No wordlist available"})
            self.results[tool] = result
            return result

        out_file = os.path.join(out_dir, "stegseek_output")
        cmd = [self._exe("stegseek"), self.filepath, wl, out_file]
        run = self._run_command(cmd, timeout=self._t(4))

        combined = run["stdout"] + run["stderr"]
        if run["success"] or os.path.isfile(out_file):
            result["extracted_file"] = out_file if os.path.isfile(out_file) else None
            # Parse passphrase from output, e.g.  [i] Found passphrase: "test"
            match = re.search(r'Found passphrase:\s*"([^"]*)"', combined)
            if match:
                result["cracked_passphrase"] = match.group(1)
                result["findings"].append(f"Cracked passphrase: {match.group(1)}")
            if result["extracted_file"]:
                result["findings"].append(f"Extracted data → {out_file}")
        else:
            result["findings"].append("stegseek did not find a valid passphrase.")
            if run["error"]:
                result["errors"].append(run["error"])

        self._ran.append(tool)
        self.results[tool] = result
        return result

    def run_zsteg(self) -> Dict[str, Any]:
        """Run ``zsteg --all`` on the input file (PNG/BMP only, Linux).

        Parses the tabular zsteg output for any non-trivial findings.

        Returns
        -------
        dict
            Structured results with parsed findings list.
        """
        tool = "zsteg"
        if not self._is_available(tool):
            return self._skip(tool, "zsteg not found in PATH (Linux/Ruby only)")

        result: Dict[str, Any] = {
            "tool": tool,
            "status": "ran",
            "findings": [],
            "raw_output": "",
            "errors": [],
        }

        cmd = [self._exe("zsteg"), self.filepath, "--all"]
        run = self._run_command(cmd, timeout=self._t(4))
        result["raw_output"] = run["stdout"]

        if run["success"] and run["stdout"].strip():
            for line in run["stdout"].splitlines():
                line = line.strip()
                if not line:
                    continue
                # Skip lines that are just noise / empty-channel data
                if "nothing" in line.lower() or "0 bytes" in line.lower():
                    continue
                result["findings"].append(line)
        else:
            if run["error"]:
                result["errors"].append(run["error"])
            if run["stderr"].strip():
                result["errors"].append(run["stderr"].strip())

        if not result["findings"]:
            result["findings"].append("No significant findings from zsteg.")

        self._ran.append(tool)
        self.results[tool] = result
        return result

    def run_stegoveritas(self) -> Dict[str, Any]:
        """Run ``stegoveritas`` for comprehensive steganographic analysis.

        Returns
        -------
        dict
            Structured results with output directory listing.
        """
        tool = "stegoveritas"
        if not self._is_available(tool):
            return self._skip(tool, "stegoveritas not found in PATH")

        out_dir = self._make_tool_dir(tool)
        result: Dict[str, Any] = {
            "tool": tool,
            "status": "ran",
            "output_dir": out_dir,
            "output_files": [],
            "findings": [],
            "errors": [],
        }

        cmd = [self._exe("stegoveritas"), self.filepath, "-out", out_dir]
        run = self._run_command(cmd, timeout=self._t(10))

        if run["error"]:
            result["errors"].append(run["error"])

        # Enumerate output files
        try:
            for root, _dirs, files in os.walk(out_dir):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    result["output_files"].append(fpath)
        except OSError as exc:
            result["errors"].append(f"Error listing output: {exc}")

        if result["output_files"]:
            result["findings"].append(
                f"stegoveritas produced {len(result['output_files'])} output file(s)."
            )
        else:
            result["findings"].append("stegoveritas produced no output files.")

        if run["stdout"].strip():
            result["findings"].append(run["stdout"].strip()[:2000])

        self._ran.append(tool)
        self.results[tool] = result
        return result

    def run_outguess(self) -> Dict[str, Any]:
        """Run ``outguess -r`` to recover hidden data.

        First attempts keyless extraction, then brute-forces with common
        passwords via ``outguess -k <password> -r``.

        Returns
        -------
        dict
            Structured results with extracted file path.
        """
        tool = "outguess"
        if not self._is_available(tool):
            return self._skip(tool, "outguess not found in PATH")

        out_dir = self._make_tool_dir(tool)
        result: Dict[str, Any] = {
            "tool": tool,
            "status": "ran",
            "extracted_file": None,
            "successful_password": None,
            "tried_passwords": 0,
            "findings": [],
            "errors": [],
        }

        # --- 1) Keyless extraction first ---
        out_file = os.path.join(out_dir, "outguess_extracted")
        cmd = [self._exe("outguess"), "-r", self.filepath, out_file]
        run = self._run_command(cmd, timeout=self._t(2))

        if os.path.isfile(out_file) and os.path.getsize(out_file) > 0:
            result["extracted_file"] = out_file
            result["findings"].append(f"Extracted hidden data (no key) → {out_file}")
            if tool not in self._ran_set:
                self._ran.append(tool)
                self._ran_set.add(tool)
            self.results[tool] = result
            return result

        # --- 2) Brute-force with the shared password list via -k flag ---
        # Skip empty string — already covered by keyless attempt
        passwords_to_try = [pw for pw in self.password_candidates() if pw]

        for pw in passwords_to_try:
            result["tried_passwords"] += 1
            pw_out = os.path.join(out_dir, f"outguess_pw_{result['tried_passwords']}")
            cmd = [self._exe("outguess"), "-k", pw, "-r", self.filepath, pw_out]
            run = self._run_command(cmd, timeout=self._t(1))

            if os.path.isfile(pw_out) and os.path.getsize(pw_out) > 0:
                result["extracted_file"] = pw_out
                result["successful_password"] = pw
                result["findings"].append(
                    f"Extracted hidden data with key '{pw}' → {pw_out}"
                )
                break

        if not result["extracted_file"]:
            result["findings"].append(
                f"outguess did not extract any data after {result['tried_passwords']} "
                "password attempt(s) + keyless."
            )
            if run["error"]:
                result["errors"].append(run["error"])

        if tool not in self._ran_set:
            self._ran.append(tool)
            self._ran_set.add(tool)
        self.results[tool] = result
        return result

    def run_jsteg(self) -> Dict[str, Any]:
        """Run ``jsteg reveal`` to extract data hidden via jsteg in JPEGs.

        Returns
        -------
        dict
            Structured results with extracted file path.
        """
        tool = "jsteg"
        if not self._is_available(tool):
            return self._skip(tool, "jsteg not found in PATH")

        out_dir = self._make_tool_dir(tool)
        out_file = os.path.join(out_dir, "jsteg_extracted")
        result: Dict[str, Any] = {
            "tool": tool,
            "status": "ran",
            "extracted_file": None,
            "findings": [],
            "errors": [],
        }

        cmd = [self._exe("jsteg"), "reveal", self.filepath, out_file]
        run = self._run_command(cmd, timeout=self._t(2))

        if os.path.isfile(out_file) and os.path.getsize(out_file) > 0:
            result["extracted_file"] = out_file
            result["findings"].append(f"Extracted jsteg data → {out_file}")
        else:
            result["findings"].append("jsteg did not extract any data.")
            if run["error"]:
                result["errors"].append(run["error"])

        self._ran.append(tool)
        self.results[tool] = result
        return result

    def run_foremost(self) -> Dict[str, Any]:
        """Run ``foremost`` for file carving.

        Returns
        -------
        dict
            Structured results with carved file list.
        """
        tool = "foremost"
        if not self._is_available(tool):
            return self._skip(tool, "foremost not found in PATH (Linux only)")

        out_dir = self._make_tool_dir(tool)
        # foremost refuses to write into an existing non-empty dir, so use a
        # timestamped sub-folder.
        carved_dir = os.path.join(out_dir, f"carved_{int(time.time())}")

        result: Dict[str, Any] = {
            "tool": tool,
            "status": "ran",
            "output_dir": carved_dir,
            "carved_files": [],
            "findings": [],
            "errors": [],
        }

        cmd = [self._exe("foremost"), "-i", self.filepath, "-o", carved_dir]
        run = self._run_command(cmd, timeout=self._t(4))

        if run["error"]:
            result["errors"].append(run["error"])

        # Walk carved output
        if os.path.isdir(carved_dir):
            for root, _dirs, files in os.walk(carved_dir):
                for fname in files:
                    if fname == "audit.txt":
                        continue  # foremost log, not carved data
                    fpath = os.path.join(root, fname)
                    result["carved_files"].append(fpath)

        if result["carved_files"]:
            result["findings"].append(
                f"foremost carved {len(result['carved_files'])} file(s)."
            )
        else:
            result["findings"].append("foremost did not carve any files.")

        self._ran.append(tool)
        self.results[tool] = result
        return result

    def run_exiftool(self) -> Dict[str, Any]:
        """Run ``exiftool -a -u -g1`` for deep metadata extraction.

        Parses the key-value output into a structured dictionary.

        Returns
        -------
        dict
            Structured results with parsed metadata groups.
        """
        tool = "exiftool"
        if not self._is_available(tool):
            return self._skip(tool, "exiftool not found in PATH")

        result: Dict[str, Any] = {
            "tool": tool,
            "status": "ran",
            "metadata": {},
            "findings": [],
            "errors": [],
        }

        cmd = [self._exe("exiftool"), "-a", "-u", "-g1", self.filepath]
        run = self._run_command(cmd, timeout=self._t(1))

        if run["error"]:
            result["errors"].append(run["error"])

        if run["stdout"].strip():
            current_group = "General"
            for line in run["stdout"].splitlines():
                line = line.rstrip()
                if not line:
                    continue
                # Group headers look like "---- GroupName ----"
                group_match = re.match(r"^-+\s*(.+?)\s*-+$", line)
                if group_match:
                    current_group = group_match.group(1)
                    if current_group not in result["metadata"]:
                        result["metadata"][current_group] = {}
                    continue
                # Key : Value pairs
                kv_match = re.match(r"^(.+?)\s*:\s*(.+)$", line)
                if kv_match:
                    key = kv_match.group(1).strip()
                    val = kv_match.group(2).strip()
                    if current_group not in result["metadata"]:
                        result["metadata"][current_group] = {}
                    result["metadata"][current_group][key] = val

            result["findings"].append(
                f"Extracted metadata across {len(result['metadata'])} group(s)."
            )

            # Flag suspicious / interesting metadata
            suspicious_keys = {"Comment", "User Comment", "XP Comment", "Description"}
            for group, kv in result["metadata"].items():
                for k, v in kv.items():
                    if k in suspicious_keys and v:
                        result["findings"].append(f"[!] {group}/{k}: {v}")
        else:
            result["findings"].append("exiftool produced no output.")

        self._ran.append(tool)
        self.results[tool] = result
        return result

    def run_pngcheck(self) -> Dict[str, Any]:
        """Run ``pngcheck -v`` to validate PNG structure.

        Returns
        -------
        dict
            Structured results with chunk info and error list.
        """
        tool = "pngcheck"
        if not self._is_available(tool):
            return self._skip(tool, "pngcheck not found in PATH")

        result: Dict[str, Any] = {
            "tool": tool,
            "status": "ran",
            "valid": False,
            "chunks": [],
            "findings": [],
            "errors": [],
        }

        cmd = [self._exe("pngcheck"), "-v", self.filepath]
        run = self._run_command(cmd, timeout=self._t(1))

        combined = (run["stdout"] + "\n" + run["stderr"]).strip()

        if "OK" in combined:
            result["valid"] = True
            result["findings"].append("PNG structure is valid.")
        elif "ERRORS DETECTED" in combined.upper() or "ERROR" in combined.upper():
            result["findings"].append("PNG structure has errors — may be corrupted or manipulated.")

        # Parse chunk info lines like "  chunk IHDR at offset 0x0000c, length 13"
        for line in combined.splitlines():
            chunk_match = re.search(
                r"chunk\s+(\w{4})\s+at\s+offset\s+(0x[\da-fA-F]+),\s*length\s+(\d+)",
                line,
            )
            if chunk_match:
                result["chunks"].append({
                    "type": chunk_match.group(1),
                    "offset": chunk_match.group(2),
                    "length": int(chunk_match.group(3)),
                })

        # Flag unusual chunks
        standard_chunks = {
            "IHDR", "PLTE", "IDAT", "IEND", "cHRM", "gAMA", "iCCP",
            "sBIT", "sRGB", "bKGD", "hIST", "tRNS", "pHYs", "sPLT",
            "tIME", "iTXt", "tEXt", "zTXt",
        }
        for chunk in result["chunks"]:
            if chunk["type"] not in standard_chunks:
                result["findings"].append(
                    f"[!] Non-standard chunk: {chunk['type']} (length {chunk['length']})"
                )

        if not result["findings"]:
            result["findings"].append("pngcheck produced no notable findings.")

        self._ran.append(tool)
        self.results[tool] = result
        return result

    def run_identify(self) -> Dict[str, Any]:
        """Run ImageMagick ``identify -verbose`` on the input file.

        Returns
        -------
        dict
            Structured results with parsed image properties.
        """
        tool = "identify"
        if not self._is_available(tool):
            return self._skip(tool, "ImageMagick identify not found in PATH")

        result: Dict[str, Any] = {
            "tool": tool,
            "status": "ran",
            "properties": {},
            "findings": [],
            "errors": [],
        }

        cmd = [self._exe("identify"), "-verbose", self.filepath]
        run = self._run_command(cmd, timeout=self._t(1))

        if run["error"]:
            result["errors"].append(run["error"])

        if run["stdout"].strip():
            for line in run["stdout"].splitlines():
                kv = re.match(r"^\s+(.+?):\s+(.+)$", line)
                if kv:
                    result["properties"][kv.group(1).strip()] = kv.group(2).strip()

            result["findings"].append(
                f"Parsed {len(result['properties'])} properties from identify output."
            )

            # Flag interesting properties
            for key in ("Comment", "comment", "Signature", "Properties"):
                if key in result["properties"]:
                    result["findings"].append(
                        f"[!] {key}: {result['properties'][key]}"
                    )
        else:
            result["findings"].append("identify produced no output.")

        self._ran.append(tool)
        self.results[tool] = result
        return result

    def run_stegcracker(self, wordlist: Optional[str] = None) -> Dict[str, Any]:
        """Run ``stegcracker`` to brute-force steghide passphrases.

        Parameters
        ----------
        wordlist : str, optional
            Custom wordlist path. Falls back to instance wordlist or rockyou.

        Returns
        -------
        dict
            Structured results with cracked passphrase and output file.
        """
        tool = "stegcracker"
        if not self._is_available(tool):
            return self._skip(tool, "stegcracker not found in PATH")

        result: Dict[str, Any] = {
            "tool": tool,
            "status": "ran",
            "cracked_passphrase": None,
            "output_file": None,
            "findings": [],
            "errors": [],
        }

        wl = wordlist or self.wordlist_path or _locate_rockyou()
        if not wl or not os.path.isfile(wl):
            result["errors"].append("No wordlist found for stegcracker.")
            result["status"] = "error"
            self._errors.append({"tool": tool, "error": "No wordlist available"})
            self.results[tool] = result
            return result

        cmd = [self._exe("stegcracker"), self.filepath, wl]
        run = self._run_command(cmd, timeout=self._t(10))

        combined = run["stdout"] + run["stderr"]

        # Parse output for cracked password
        pw_match = re.search(r"(?:password|passphrase)\s*[=:]\s*[\"']?(.+?)\s*[\"']?\s*$", combined, re.IGNORECASE | re.MULTILINE)
        if pw_match:
            result["cracked_passphrase"] = pw_match.group(1).strip("\"'")
            result["findings"].append(f"Cracked passphrase: {result['cracked_passphrase']}")

        # stegcracker usually writes <file>.out
        default_out = self.filepath + ".out"
        if os.path.isfile(default_out):
            out_dir = self._make_tool_dir(tool)
            dest = os.path.join(out_dir, os.path.basename(default_out))
            try:
                shutil.move(default_out, dest)
                result["output_file"] = dest
                result["findings"].append(f"Extracted data → {dest}")
            except OSError as exc:
                result["errors"].append(f"Could not move output: {exc}")

        if not result["findings"]:
            result["findings"].append("stegcracker did not crack the passphrase.")
            if run["error"]:
                result["errors"].append(run["error"])

        self._ran.append(tool)
        self.results[tool] = result
        return result

    def run_openstego(self) -> Dict[str, Any]:
        """Run ``openstego extract`` to recover hidden data.

        First attempts passwordless extraction, then brute-forces with
        common passwords via ``--password``.

        Returns
        -------
        dict
            Structured results with extracted file path.
        """
        tool = "openstego"
        if not self._is_available(tool):
            return self._skip(tool, "openstego not found in PATH")

        out_dir = self._make_tool_dir(tool)
        result: Dict[str, Any] = {
            "tool": tool,
            "status": "ran",
            "extracted_file": None,
            "successful_password": None,
            "tried_passwords": 0,
            "findings": [],
            "errors": [],
        }

        # --- 1) Passwordless extraction first ---
        out_file = os.path.join(out_dir, "openstego_extracted")
        cmd = [self._exe("openstego"), "extract", "-sf", self.filepath, "-xf", out_file]
        run = self._run_command(cmd, timeout=self._t(2))

        if os.path.isfile(out_file) and os.path.getsize(out_file) > 0:
            result["extracted_file"] = out_file
            result["findings"].append(f"Extracted hidden data (no password) → {out_file}")
            if tool not in self._ran_set:
                self._ran.append(tool)
                self._ran_set.add(tool)
            self.results[tool] = result
            return result

        # --- 2) Brute-force with the shared password list ---
        # openstego starts a JVM per attempt, so the list is capped outside deep modes.
        passwords_to_try = [pw for pw in self.password_candidates() if pw]
        if self.mode not in ("deep", "nuclear"):
            passwords_to_try = passwords_to_try[:_SLOW_TOOL_PASSWORD_CAP]

        for pw in passwords_to_try:
            result["tried_passwords"] += 1
            pw_out = os.path.join(out_dir, f"openstego_pw_{result['tried_passwords']}")
            cmd = [
                self._exe("openstego"), "extract",
                "-sf", self.filepath,
                "-xf", pw_out,
                "--password", pw,
            ]
            run = self._run_command(cmd, timeout=self._t(1))

            if os.path.isfile(pw_out) and os.path.getsize(pw_out) > 0:
                result["extracted_file"] = pw_out
                result["successful_password"] = pw
                result["findings"].append(
                    f"Extracted hidden data with password '{pw}' → {pw_out}"
                )
                break

        if not result["extracted_file"]:
            result["findings"].append(
                f"openstego did not extract any data after {result['tried_passwords']} "
                "password attempt(s) + passwordless."
            )
            if run["error"]:
                result["errors"].append(run["error"])

        if tool not in self._ran_set:
            self._ran.append(tool)
            self._ran_set.add(tool)
        self.results[tool] = result
        return result

    def run_binwalk(self) -> Dict[str, Any]:
        """Run ``binwalk -e`` to extract embedded files.

        Returns
        -------
        dict
            Structured results with list of extracted files.
        """
        tool = "binwalk"
        if not self._is_available(tool):
            return self._skip(tool, "binwalk not found in PATH")

        out_dir = self._make_tool_dir(tool)
        result: Dict[str, Any] = {
            "tool": tool,
            "status": "ran",
            "output_dir": out_dir,
            "extracted_files": [],
            "scan_results": [],
            "findings": [],
            "errors": [],
        }

        # First, run a scan (no extraction) to list signatures
        scan_cmd = [self._exe("binwalk"), self.filepath]
        scan_run = self._run_command(scan_cmd, timeout=self._t(2))
        if scan_run["stdout"].strip():
            for line in scan_run["stdout"].splitlines():
                line = line.strip()
                # Typical binwalk output: "DECIMAL  HEXADECIMAL  DESCRIPTION"
                # Data lines start with a number
                if line and line[0].isdigit():
                    result["scan_results"].append(line)

        # Now extract
        extract_cmd = [self._exe("binwalk"), "-e", self.filepath, "--directory", out_dir]
        extract_run = self._run_command(extract_cmd, timeout=self._t(4))

        if extract_run["error"]:
            result["errors"].append(extract_run["error"])

        # Walk extraction output
        if os.path.isdir(out_dir):
            for root, _dirs, files in os.walk(out_dir):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    result["extracted_files"].append(fpath)

        if result["scan_results"]:
            result["findings"].append(
                f"binwalk detected {len(result['scan_results'])} embedded signature(s)."
            )
        if result["extracted_files"]:
            result["findings"].append(
                f"binwalk extracted {len(result['extracted_files'])} file(s)."
            )
        if not result["findings"]:
            result["findings"].append("binwalk found no embedded data.")

        self._ran.append(tool)
        self.results[tool] = result
        return result

    def run_strings_command(self) -> Dict[str, Any]:
        """Run ``strings`` (or a Python fallback on Windows) to extract printable strings.

        On Windows where the ``strings`` command may not be available, a
        pure-Python implementation is used that mimics ``strings -a -n 4``.

        Returns
        -------
        dict
            Structured results with extracted strings and interesting patterns.
        """
        tool = "strings"
        result: Dict[str, Any] = {
            "tool": tool,
            "status": "ran",
            "total_strings": 0,
            "interesting_strings": [],
            "all_strings": [],
            "findings": [],
            "errors": [],
        }

        raw_strings: List[str] = []

        if self._is_available(tool) and not _is_windows():
            cmd = [self._exe("strings"), "-a", "-n", "4", self.filepath]
            run = self._run_command(cmd, timeout=self._t(1))
            if run["stdout"]:
                raw_strings = run["stdout"].splitlines()
            if run["error"]:
                result["errors"].append(run["error"])
        else:
            # Pure-Python fallback
            try:
                raw_strings = self._python_strings(min_length=4)
            except Exception as exc:
                result["errors"].append(f"Python strings fallback failed: {exc}")

        result["total_strings"] = len(raw_strings)
        # Cap stored strings to avoid huge results
        result["all_strings"] = raw_strings[:2000]

        # Look for interesting patterns
        result["flags_found"] = []
        for s in raw_strings:
            for fl in find_flags(s):
                if fl not in result["flags_found"]:
                    result["flags_found"].append(fl)

        interesting_patterns = [
            (re.compile(r"https?://\S+", re.IGNORECASE), "URL"),
            (re.compile(r"[A-Za-z0-9+/]{20,}={0,2}"), "Possible Base64"),
            (re.compile(r"password\s*[:=]\s*\S+", re.IGNORECASE), "Password reference"),
            (re.compile(r"(?:secret|hidden|steg|embed)", re.IGNORECASE), "Steganography keyword"),
            (re.compile(r"PK\x03\x04|Rar!|7z", re.IGNORECASE), "Archive signature in string"),
            (re.compile(r"[0-9a-fA-F]{32,64}"), "Hex hash-like string"),
        ]

        for s in raw_strings:
            for pattern, label in interesting_patterns:
                if pattern.search(s):
                    entry = f"[{label}] {s[:200]}"
                    if entry not in result["interesting_strings"]:
                        result["interesting_strings"].append(entry)
                    break  # One label per string is enough

        result["findings"].append(f"Extracted {result['total_strings']} strings total.")
        if result["interesting_strings"]:
            result["findings"].append(
                f"Found {len(result['interesting_strings'])} interesting string(s)."
            )

        self._ran.append(tool)
        self.results[tool] = result
        return result

    def _python_strings(self, min_length: int = 4) -> List[str]:
        """Pure-Python implementation of ``strings -a -n <min_length>``.

        Reads the file in binary mode and extracts sequences of printable
        ASCII characters of at least *min_length* characters.

        Parameters
        ----------
        min_length : int
            Minimum number of consecutive printable characters to report.

        Returns
        -------
        list[str]
            Extracted strings.
        """
        printable = set(string.printable.encode("ascii")) - set(b"\x0b\x0c")
        found: List[str] = []
        current: List[int] = []

        with open(self.filepath, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                for byte in chunk:
                    if byte in printable:
                        current.append(byte)
                    else:
                        if len(current) >= min_length:
                            found.append(bytes(current).decode("ascii", errors="replace"))
                        current = []

        # Flush remaining
        if len(current) >= min_length:
            found.append(bytes(current).decode("ascii", errors="replace"))

        return found

    # ------------------------------------------------------------------
    # Aggregate runners
    # ------------------------------------------------------------------

    def run_all(self) -> Dict[str, Any]:
        """Run **all** available external tools and collect results.

        Tools that are unavailable are skipped with informational messages.
        Tools that error out are recorded but do not prevent other tools
        from running.

        Returns
        -------
        dict
            Comprehensive results dict keyed by tool name plus summary keys
            ``_ran``, ``_skipped``, and ``_errors``.
        """
        logger.info("=== ExternalToolsRunner: run_all() starting ===")
        logger.info("Input: %s", self.filepath)
        logger.info("Output dir: %s", self.output_dir)
        logger.info(
            "Available tools: %s",
            [k for k, v in self.available_tools.items() if v],
        )

        # Determine file extension to prioritize relevant tools
        ext = os.path.splitext(self.filepath)[1].lower()

        # --- Metadata & structure tools (always relevant) ---
        self.run_exiftool()
        self.run_strings_command()

        # --- Image-specific tools ---
        if ext in (".png", ".bmp"):
            self.run_zsteg()
            self.run_pngcheck()

        if ext in (".png", ".bmp", ".jpg", ".jpeg", ".gif", ".tiff", ".tif"):
            self.run_identify()
            self.run_stegoveritas()
            self.run_openstego()

        if ext in (".jpg", ".jpeg"):
            self.run_steghide()
            self.run_stegseek()
            self.run_jsteg()
            self.run_stegcracker()
        elif ext in (".bmp", ".wav", ".au"):
            # steghide also supports WAV, BMP, AU
            self.run_steghide()
            self.run_stegseek()
            self.run_stegcracker()

        # --- Generic extraction / carving ---
        self.run_binwalk()
        self.run_foremost()

        # outguess only supports JPEG
        if ext in (".jpg", ".jpeg"):
            self.run_outguess()

        logger.info("=== ExternalToolsRunner: run_all() complete ===")
        logger.info("Ran: %s", self._ran)
        logger.info("Skipped: %d tool(s)", len(self._skipped))
        logger.info("Errors: %d tool(s)", len(self._errors))

        return self.results

    # ------------------------------------------------------------------
    # Smart password generation
    # ------------------------------------------------------------------

    def generate_smart_passwords(self, scan_results: Optional[Dict] = None) -> List[str]:
        """Generate context-aware passwords from the image itself.

        Derives passwords from:
        - Filename (with/without extension, reversed, leetspeak)
        - EXIF metadata (camera model, software, artist, dates)
        - Image dimensions (width, height, WxH)
        - GPS coordinates
        """
        smart: List[str] = []

        # --- From filename ---
        base = os.path.splitext(os.path.basename(self.filepath))[0]
        smart.append(base)
        smart.append(base.lower())
        smart.append(base.upper())
        smart.append(base[::-1])  # reversed
        # Leetspeak
        leet = base.lower().replace('a', '4').replace('e', '3').replace('i', '1').replace('o', '0').replace('s', '5').replace('t', '7')
        smart.append(leet)
        # Remove underscores/hyphens
        smart.append(base.replace('_', '').replace('-', ''))
        # CamelCase split
        words = re.findall(r'[A-Z]?[a-z]+|[A-Z]+(?=[A-Z]|$)|\d+', base)
        smart.extend(words)
        # Filename + common suffixes
        for suffix in ['123', '1', '!', '2024', '2025', '2026']:
            smart.append(base + suffix)
            smart.append(base.lower() + suffix)

        # --- From metadata ---
        if scan_results:
            meta = scan_results.get('metadata_analysis', {})
            if isinstance(meta, dict):
                exif = (meta.get('exif') or meta.get('exif_analysis', {}).get('exif')
                        or meta.get('exif_data') or {})
                # Comments / text chunks often carry the password in CTFs
                texts: List[str] = []
                comments = meta.get('comments', {})
                if isinstance(comments, dict):
                    texts.extend(str(v) for v in comments.values())
                fs = scan_results.get('format_specific', {})
                if isinstance(fs, dict):
                    texts.extend(str(c) for c in fs.get('comments', []) or [])
                    for t in fs.get('metadata_texts', []) or []:
                        if isinstance(t, dict):
                            texts.append(str(t.get('value', '')))
                for t in texts:
                    t = t.strip()
                    if 0 < len(t) <= 40:
                        smart.append(t)
                    smart.extend(w for w in re.findall(r"[A-Za-z0-9_@!#$-]{4,30}", t)[:10])
                if isinstance(exif, dict):
                    for key in ('Software', 'Make', 'Model', 'Artist',
                                'Copyright', 'ImageDescription', 'XPAuthor'):
                        val = exif.get(key)
                        if val and isinstance(val, str) and len(val) < 50:
                            smart.append(val.strip())
                            smart.append(val.strip().lower())
                    # Dates
                    for key in ('DateTimeOriginal', 'DateTime', 'CreateDate'):
                        val = exif.get(key)
                        if val and isinstance(val, str):
                            # Extract YYYYMMDD
                            digits = re.sub(r'\D', '', val)
                            if len(digits) >= 8:
                                smart.append(digits[:8])  # YYYYMMDD
                                smart.append(digits[:8][::-1])  # reverse
                                smart.append(digits[6:8] + digits[4:6] + digits[:4])  # DDMMYYYY
                    # GPS
                    gps = meta.get('gps') or meta.get('gps_info') or {}
                    if isinstance(gps, dict):
                        lat = gps.get('latitude')
                        lon = gps.get('longitude')
                        if lat is not None:
                            smart.append(str(round(float(lat), 4)))
                        if lon is not None:
                            smart.append(str(round(float(lon), 4)))
                        if lat is not None and lon is not None:
                            smart.append(f"{round(float(lat),2)},{round(float(lon),2)}")

        # Image dimensions
        w = h = None
        try:
            from PIL import Image
            with Image.open(self.filepath) as im:
                w, h = im.size
        except Exception:
            pass
        if w and h:
            smart.append(str(w))
            smart.append(str(h))
            smart.append(f"{w}x{h}")
            smart.append(f"{w}{h}")
            smart.append(str(w * h))

        # Deduplicate, remove empties
        seen = set()
        result = []
        for pw in smart:
            pw = str(pw).strip()
            if pw and pw not in seen:
                seen.add(pw)
                result.append(pw)
        return result[:100]  # cap at 100

    # ------------------------------------------------------------------
    # XOR brute-force
    # ------------------------------------------------------------------

    def xor_bruteforce(self, data: bytes, max_results: int = 10) -> List[Dict[str, Any]]:
        """Try all 256 single-byte XOR keys on data.

        Parameters
        ----------
        data : bytes
            Raw bytes to XOR-decode (e.g., from trailer, LSB extraction).
        max_results : int
            Maximum number of results to return.

        Returns
        -------
        list of dict
            Each dict has: key (int), decoded_text (str), confidence (int),
            is_flag (bool).
        """
        if not data or len(data) < 4:
            return []

        import numpy as np

        results: List[Dict[str, Any]] = []
        sample = data[:4096]
        arr = np.frombuffer(sample, dtype=np.uint8)

        from .encoding_detector import _english_word_score

        def _entry(key_bytes: bytes, decoded: bytes) -> Optional[Dict[str, Any]]:
            ratio = printable_ratio(decoded)
            # 255 keys of random-looking output: only trust known flag prefixes.
            flags = find_flags(decoded, generic=False)
            if ratio <= 0.85 and not flags:
                return None
            text = "".join(chr(b) if 32 <= b <= 126 else "." for b in decoded[:200])
            # Many keys map bytes into the printable range; words separate real text.
            english = _english_word_score(decoded[:2048].decode("latin-1"))
            return {
                'key': key_bytes[0] if len(key_bytes) == 1 else key_bytes.hex(),
                'key_hex': "0x" + key_bytes.hex(),
                'key_length': len(key_bytes),
                'decoded_text': text,
                'confidence': 100 if flags else int(40 * ratio + 60 * english),
                'is_flag': bool(flags),
                'flags': flags,
                'printable_ratio': round(ratio, 3),
                'english_score': round(english, 3),
            }

        # Single-byte keys (0x00 is the identity, skip it)
        for key in range(1, 256):
            e = _entry(bytes([key]), (arr ^ key).astype(np.uint8).tobytes())
            if e:
                results.append(e)

        # Repeating 2-4 byte keys: pick each key byte independently by how
        # text-like its column decodes (letters/space score highest).
        if cfg("nuclear.xor_multibyte", True) and len(sample) >= 16:
            table = np.arange(256, dtype=np.uint8)
            score_lut = np.zeros(256, dtype=np.float64)
            score_lut[32:127] = 1.0
            for c in b"etaoinshrdlu ETAOINSHRDLU_{}":
                score_lut[c] = 2.0
            for klen in (2, 3, 4):
                key = bytearray()
                for j in range(klen):
                    col = arr[j::klen]
                    scores = [score_lut[(col ^ table[k])].sum() for k in range(256)]
                    key.append(int(np.argmax(scores)))
                if len(set(key)) == 1:
                    continue  # same as a single-byte key
                kb = bytes(key)
                full_key = np.frombuffer((kb * (len(arr) // klen + 1))[:len(arr)], dtype=np.uint8)
                e = _entry(kb, (arr ^ full_key).tobytes())
                if e:
                    results.append(e)

        # Flags first, then the most text-like decodings
        results.sort(key=lambda x: (x['is_flag'], x['confidence'], x['english_score']), reverse=True)
        return results[:max_results]

    @staticmethod
    def _tool_hits(tool_name: str, r: Dict[str, Any]) -> List[str]:
        """Return human-readable results that mean the tool found something."""
        hits: List[str] = []
        for key in ("successful_password", "cracked_passphrase"):
            if r.get(key):
                hits.append(f"password: {r[key]}")
        for key in ("extracted_file", "output_file"):
            if r.get(key):
                hits.append(f"extracted → {r[key]}")
        if tool_name in ("steghide",) and r.get("extracted_files"):
            hits.extend(f"extracted → {p}" for p in r["extracted_files"][:5])
        if tool_name == "foremost" and r.get("carved_files"):
            hits.append(f"carved {len(r['carved_files'])} file(s) → {r.get('output_dir')}")
        if tool_name == "binwalk":
            sigs = [s for s in r.get("scan_results", [])
                    if not re.match(r"^0\s", s) and "Zlib compressed data" not in s]
            hits.extend(sigs[:5])
        if tool_name == "zsteg":
            hits.extend(line for line in r.get("findings", [])
                        if ("text:" in line or "file:" in line) and "No significant" not in line)
        if tool_name == "strings":
            hits.extend(f"flag: {f}" for f in r.get("flags_found", []))
        if tool_name in ("exiftool", "identify", "pngcheck"):
            hits.extend(f for f in r.get("findings", []) if f.startswith("[!]"))
        return hits[:20]

    # ------------------------------------------------------------------
    # Main analyze
    # ------------------------------------------------------------------

    def analyze(self) -> Dict[str, Any]:
        """Run all tools and return a comprehensive analysis report.

        This is the primary public API. It calls :meth:`run_all` and wraps
        the results with metadata about tool availability, execution status,
        and any errors encountered.

        Returns
        -------
        dict
            Top-level keys:

            - ``file`` — input file path
            - ``output_dir`` — base output directory
            - ``platform`` — OS platform string
            - ``tool_availability`` — dict of tool → available (bool)
            - ``tools_ran`` — list of tool names that executed
            - ``tools_skipped`` — list of dicts with skip reasons
            - ``tools_errored`` — list of dicts with error info
            - ``tool_results`` — per-tool structured results
            - ``summary`` — human-readable summary of the run
            - ``all_findings`` — flat list of all findings across tools
        """
        self.run_all()

        # Mark tools that actually recovered something. Every runner also
        # writes "nothing found" lines into "findings", so those alone are
        # not a success.
        for tool_name, tool_result in self.results.items():
            hits = self._tool_hits(tool_name, tool_result)
            tool_result["hits"] = hits
            if hits and tool_result.get("status") == "ran":
                tool_result["status"] = "success"

        # Flatten all findings
        all_findings: List[str] = []
        for tool_name, tool_result in self.results.items():
            findings = tool_result.get("findings", [])
            for f in findings:
                all_findings.append(f"[{tool_name}] {f}")

        availability_bool = {
            name: (path is not None)
            for name, path in self.available_tools.items()
        }

        summary_lines = [
            f"Analysed: {self.filepath}",
            f"Platform: {platform.system()} {platform.release()}",
            f"Tools available: {sum(1 for v in availability_bool.values() if v)}"
            f"/{len(availability_bool)}",
            f"Tools ran: {len(self._ran)}",
            f"Tools skipped: {len(self._skipped)}",
            f"Tools errored: {len(self._errors)}",
            f"Total findings: {len(all_findings)}",
        ]

        return {
            "file": self.filepath,
            "output_dir": self.output_dir,
            "platform": f"{platform.system()} {platform.release()}",
            "tool_availability": availability_bool,
            "tools_ran": list(self._ran),
            "tools_skipped": list(self._skipped),
            "tools_errored": list(self._errors),
            "tool_results": dict(self.results),
            "summary": "\n".join(summary_lines),
            "all_findings": all_findings,
        }
