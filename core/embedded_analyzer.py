"""
Embedded Analyzer for StegXtract.

Finds structurally valid files hidden inside the target (binwalk-style),
carves them with their exact size when the format allows it, and unpacks
carved ZIP / GZIP / BZIP2 archives so flags inside them are found too.
"""

import bz2
import io
import os
import re
import zipfile
import zlib
from typing import Any, Dict, List, Optional

from . import signatures
from utils.flags import find_flags

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")
_MAX_MEMBERS = 200


def _safe_filename(name: str, fallback: str) -> str:
    base = os.path.basename(name.replace("\\", "/")) or fallback
    base = _SAFE_NAME.sub("_", base).strip("._") or fallback
    return base[:100]


def _builtin_passwords() -> List[str]:
    """Passwords from wordlists/common.txt, used for encrypted carved ZIPs."""
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "wordlists", "common.txt")
    words = ["", "password", "secret", "flag", "ctf", "stego", "hidden", "infected"]
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                w = line.strip()
                if w and w not in words:
                    words.append(w)
    except OSError:
        pass
    return words


class EmbeddedAnalyzer:
    """Detects, carves and unpacks files hidden inside the main file."""

    def __init__(self, filepath: str, output_dir: Optional[str] = None,
                 extract_archives: bool = True, max_extract_mb: int = 50):
        self.filepath = filepath
        self.output_dir = output_dir or "output"
        self.extract_archives = extract_archives
        self.max_extract_bytes = max(1, int(max_extract_mb)) * 1024 * 1024
        self._budget = self.max_extract_bytes
        os.makedirs(self.output_dir, exist_ok=True)

    # ------------------------------------------------------------------ #

    def scan_signatures(self, content: Optional[bytes] = None) -> List[Dict[str, Any]]:
        """Return validated embedded signatures (offset > 0)."""
        if content is None:
            try:
                with open(self.filepath, "rb") as f:
                    content = f.read()
            except OSError:
                return []
        return signatures.scan(content)

    def extract_embedded_files(self, findings: List[Dict[str, Any]],
                               content: Optional[bytes] = None) -> List[Dict[str, Any]]:
        """Carve each finding to disk. Size comes from the format when known,
        otherwise the data runs to the next finding or the end of the file."""
        if content is None:
            try:
                with open(self.filepath, "rb") as f:
                    content = f.read()
            except OSError:
                return []

        extracted = []
        base = os.path.basename(self.filepath)
        for i, f in enumerate(findings):
            offset = f["offset"]
            end = f.get("end")
            if not end:
                end = findings[i + 1]["offset"] if i + 1 < len(findings) else len(content)
            file_data = content[offset:end]
            filename = f"extracted_at_{offset}_{base}{f['extension']}"
            out_path = os.path.join(self.output_dir, filename)
            entry: Dict[str, Any] = {
                "name": f["name"],
                "offset": offset,
                "size_bytes": len(file_data),
                "exact_size": bool(f.get("end")),
            }
            try:
                with open(out_path, "wb") as f_out:
                    f_out.write(file_data)
                entry["saved_path"] = out_path
            except OSError as e:
                entry["error"] = f"Failed extraction: {e}"
                extracted.append(entry)
                continue

            entry["flags_found"] = find_flags(file_data[:10 * 1024 * 1024])
            if self.extract_archives:
                contents = self._unpack(f["name"], file_data, out_path)
                if contents:
                    entry["archive"] = contents
                    for fl in contents.get("flags_found", []):
                        if fl not in entry["flags_found"]:
                            entry["flags_found"].append(fl)
            extracted.append(entry)
        return extracted

    # ------------------------------------------------------------------ #
    #  Archive unpacking (bounded, path-safe)                             #
    # ------------------------------------------------------------------ #

    def _unpack(self, name: str, data: bytes, carved_path: str) -> Optional[Dict[str, Any]]:
        if name == "ZIP Archive":
            return self._unpack_zip(data, carved_path)
        if name == "GZIP Archive":
            return self._unpack_stream(data, carved_path, "gzip")
        if name == "BZIP2 Archive":
            return self._unpack_stream(data, carved_path, "bzip2")
        return None

    def _contents_dir(self, carved_path: str) -> str:
        d = carved_path + "_contents"
        os.makedirs(d, exist_ok=True)
        return d

    def _unpack_zip(self, data: bytes, carved_path: str) -> Dict[str, Any]:
        result: Dict[str, Any] = {"type": "zip", "members": [], "flags_found": [], "truncated": False}
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except (zipfile.BadZipFile, ValueError, OSError) as exc:
            result["error"] = f"Not a readable ZIP: {exc}"
            return result

        out_dir = None
        password: Optional[bytes] = None
        infos = [i for i in zf.infolist() if not i.is_dir()][:_MAX_MEMBERS]
        encrypted = [i for i in infos if i.flag_bits & 0x1]
        if encrypted:
            result["encrypted"] = True
            password = self._crack_zip(zf, encrypted[0])
            result["password"] = password.decode("latin-1") if password is not None else None

        for idx, info in enumerate(infos):
            member = {"name": info.filename, "size": info.file_size,
                      "encrypted": bool(info.flag_bits & 0x1)}
            if member["encrypted"] and password is None:
                member["status"] = "encrypted (password not found)"
                result["members"].append(member)
                continue
            if self._budget <= 0:
                result["truncated"] = True
                break
            try:
                with zf.open(info, pwd=password if member["encrypted"] else None) as fh:
                    payload = fh.read(min(self._budget, info.file_size or self._budget) + 1)
            except (RuntimeError, zipfile.BadZipFile, NotImplementedError, OSError, zlib.error) as exc:
                member["status"] = f"error: {exc}"
                result["members"].append(member)
                continue
            if len(payload) > self._budget:
                payload = payload[:self._budget]
                result["truncated"] = True
            self._budget -= len(payload)

            out_dir = out_dir or self._contents_dir(carved_path)
            safe = f"{idx:03d}_{_safe_filename(info.filename, 'member')}"
            path = os.path.join(out_dir, safe)
            with open(path, "wb") as out:
                out.write(payload)
            member["saved_path"] = path
            member["flags_found"] = find_flags(payload)
            for fl in member["flags_found"]:
                if fl not in result["flags_found"]:
                    result["flags_found"].append(fl)
            result["members"].append(member)
        return result

    @staticmethod
    def _crack_zip(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> Optional[bytes]:
        if info.file_size > 5 * 1024 * 1024:
            return None
        for word in _builtin_passwords():
            pwd = word.encode("latin-1", errors="ignore")
            try:
                with zf.open(info, pwd=pwd) as fh:
                    fh.read()
                return pwd
            except (RuntimeError, zipfile.BadZipFile, zlib.error, NotImplementedError, OSError):
                continue
        return None

    def _unpack_stream(self, data: bytes, carved_path: str, kind: str) -> Dict[str, Any]:
        result: Dict[str, Any] = {"type": kind, "members": [], "flags_found": [], "truncated": False}
        limit = self._budget
        if limit <= 0:  # zlib treats max_length=0 as "unlimited", so stop here
            result["truncated"] = True
            return result
        try:
            if kind == "gzip":
                dec = zlib.decompressobj(wbits=31)
                payload = dec.decompress(data, limit)
                truncated = bool(dec.unconsumed_tail)
            else:
                dec = bz2.BZ2Decompressor()
                payload = dec.decompress(data, max_length=limit)
                truncated = not dec.eof and not dec.needs_input
        except (zlib.error, OSError, EOFError, ValueError) as exc:
            result["error"] = f"Decompression failed: {exc}"
            return result
        self._budget -= len(payload)
        result["truncated"] = truncated
        out_dir = self._contents_dir(carved_path)
        path = os.path.join(out_dir, "decompressed.bin")
        with open(path, "wb") as out:
            out.write(payload)
        flags = find_flags(payload)
        result["members"].append({"name": "decompressed.bin", "size": len(payload),
                                  "saved_path": path, "flags_found": flags})
        result["flags_found"] = flags
        return result

    # ------------------------------------------------------------------ #

    @staticmethod
    def detect_polyglot(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Summarise embedded findings (kept for report compatibility)."""
        details = [f"{f['name']} found at offset {f['offset']}" for f in findings]
        return {"polyglot": bool(findings), "details": details}

    def analyze(self) -> Dict[str, Any]:
        """Perform full embedded file analysis."""
        try:
            with open(self.filepath, "rb") as f:
                content = f.read()
        except OSError as exc:
            return {"error": f"Failed to read file: {exc}"}

        findings = self.scan_signatures(content)
        extracted = self.extract_embedded_files(findings, content)
        flags: List[str] = []
        for ex in extracted:
            for fl in ex.get("flags_found", []):
                if fl not in flags:
                    flags.append(fl)

        return {
            "findings_count": len(findings),
            "findings": findings,
            "extracted_files": extracted,
            "flags_found": flags,
            "polyglot_analysis": self.detect_polyglot(findings),
        }
