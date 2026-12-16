"""
File Analyzer for StegXtract.

Production-grade file-level forensic analysis including magic byte identification,
extension mismatch detection, Shannon entropy (numpy-vectorized), trailer/EOF
verification with nested-image awareness, dual-header detection, polyglot
detection, entropy anomaly zones, file slack space analysis, timestamp
consistency checks, and cryptographic hashes.

Author: StegXtract Team
"""

import os
import struct
import math
import hashlib
import logging
from collections import Counter
from typing import Dict, Any, List, Optional, Tuple

import numpy as np

from . import signatures

logger = logging.getLogger("stegxtract.file_analyzer")


class FileAnalyzer:
    """Performs deep file-level forensic analysis on an image or container."""

    # ------------------------------------------------------------------ #
    #  Magic signature table (longest-match-first ordering is handled in
    #  detection by sorting on key length descending).
    # ------------------------------------------------------------------ #
    MAGIC_SIGNATURES: Dict[bytes, str] = {
        # Images
        b'\x89PNG\r\n\x1a\n':       'PNG Image (png)',
        b'\xff\xd8\xff':             'JPEG Image (jpg/jpeg)',
        b'GIF87a':                   'GIF Image (gif)',
        b'GIF89a':                   'GIF Image (gif)',
        b'BM':                       'BMP Bitmap Image (bmp)',
        b'II*\x00':                  'TIFF Image (tiff)',
        b'MM\x00*':                  'TIFF Image (tiff)',
        b'RIFF':                     'RIFF Container (webp/wav/avi)',
        # New signatures
        b'\x00\x00\x01\x00':         'ICO Icon (ico)',
        b'\x00\x00\x02\x00':         'CUR Cursor (cur)',
        b'8BPS':                     'PSD Photoshop Document (psd)',
        # Archives & documents
        b'%PDF':                     'PDF Document (pdf)',
        b'PK\x03\x04':              'ZIP Archive (zip)',
        b'Rar!\x1a\x07\x00':        'RAR Archive (rar)',
        b'Rar!\x1a\x07\x01\x00':    'RAR5 Archive (rar)',
        b'7z\xbc\xaf\x27\x1c':      '7z Archive (7z)',
    }

    # Signatures used to probe inside the first 32 bytes for HEIC/AVIF ftyp
    FTYP_BRANDS: Dict[bytes, str] = {
        b'heic': 'HEIC Image (heic)',
        b'heix': 'HEIC Image (heic)',
        b'mif1': 'HEIF Image (heif)',
        b'avif': 'AVIF Image (avif)',
    }

    # Known file trailers
    FILE_TRAILERS: Dict[str, bytes] = {
        'PNG':  b'IEND\xae\x42\x60\x82',
        'JPEG': b'\xff\xd9',
        'GIF':  b'\x3b',
    }

    # Dual-header search signatures
    DUAL_HEADER_SIGS: Dict[str, bytes] = {
        'PNG':  b'\x89PNG\r\n\x1a\n',
        'JPEG': b'\xff\xd8\xff',
        'GIF87a': b'GIF87a',
        'GIF89a': b'GIF89a',
        'PDF':  b'%PDF',
        'ZIP':  b'PK\x03\x04',
        'RAR':  b'Rar!\x1a\x07',
        'BMP':  b'BM',
    }

    # Extension-to-type mapping for mismatch checks
    _EXT_MAP: Dict[str, List[str]] = {
        'png':   ['.png'],
        'jpeg':  ['.jpg', '.jpeg', '.jfif'],
        'gif':   ['.gif'],
        'bmp':   ['.bmp', '.dib'],
        'tiff':  ['.tif', '.tiff'],
        'webp':  ['.webp'],
        'wav':   ['.wav'],
        'avi':   ['.avi'],
        'ico':   ['.ico'],
        'cur':   ['.cur'],
        'psd':   ['.psd'],
        'heic':  ['.heic', '.heics'],
        'heif':  ['.heif'],
        'avif':  ['.avif'],
        'pdf':   ['.pdf'],
        'zip':   ['.zip'],
        'rar':   ['.rar'],
        '7z':    ['.7z'],
    }

    # Block size for per-block entropy analysis (4 KiB)
    ENTROPY_BLOCK_SIZE: int = 4096

    def __init__(self, filepath: str) -> None:
        """
        Args:
            filepath: Absolute or relative path to the file to analyse.
        """
        self.filepath: str = os.path.abspath(filepath)
        if not os.path.isfile(self.filepath):
            raise FileNotFoundError(f"File not found: {self.filepath}")

    # ================================================================== #
    #  PUBLIC API                                                         #
    # ================================================================== #

    def analyze(self) -> Dict[str, Any]:
        """Run every sub-analysis and return a unified result dict.

        The file is read exactly **once**; the raw bytes buffer is shared
        with every sub-method to avoid redundant I/O.

        Returns:
            dict with keys: file_info, magic_bytes, extension_mismatch,
            entropy, trailer, hashes, dual_headers, polyglot,
            entropy_anomalies, slack_space.
            Also includes 'trailer_analysis' (alias of 'trailer') for
            backward compatibility with scanner.py.
        """
        # Single read
        try:
            with open(self.filepath, "rb") as fh:
                data: bytes = fh.read()
        except Exception as exc:
            logger.error("Failed to read %s: %s", self.filepath, exc)
            return {"error": f"Failed to read file: {exc}"}

        info = self._get_file_info()
        magic = self._detect_magic_bytes(data)

        detected_type: str = magic.get("detected_type", "Unknown File Type")
        ext: str = info.get("extension", "")

        mismatch = self._check_extension_mismatch(detected_type, ext)
        entropy = self._calculate_entropy(data)
        trailer = self._check_file_trailer(detected_type, data)
        hashes = self._compute_hashes(data)
        embedded_hits = signatures.scan(data)
        dual = self._detect_dual_headers(data, embedded_hits)
        polyglot = self._detect_polyglot(data, embedded_hits)
        anomalies = self._entropy_anomaly_zones(data)
        slack = self._slack_space_analysis(data, detected_type)
        timestamp = self._timestamp_consistency(info)

        # Merge timestamp warning into file_info
        if timestamp:
            info["timestamp_warning"] = timestamp

        result: Dict[str, Any] = {
            "file_info":          info,
            "magic_bytes":        magic,
            "extension_mismatch": mismatch,
            "entropy":            entropy,
            "trailer":            trailer,
            "trailer_analysis":   trailer,   # backward-compat alias
            "hashes":             hashes,
            "dual_headers":       dual,
            "polyglot":           polyglot,
            "entropy_anomalies":  anomalies,
            "slack_space":        slack,
        }
        return result

    # kept for backward compat — scanner.py calls this directly
    def detect_magic_bytes(self) -> Dict[str, Any]:
        """Public wrapper that reads its own header (legacy API)."""
        try:
            with open(self.filepath, "rb") as fh:
                header = fh.read(32)
        except Exception as exc:
            return {"error": f"Failed to read header: {exc}"}
        return self._detect_magic_bytes(header)

    # ================================================================== #
    #  FILE INFO                                                          #
    # ================================================================== #

    def _get_file_info(self) -> Dict[str, Any]:
        """Collect filesystem metadata."""
        stat = os.stat(self.filepath)
        return {
            "size_bytes": stat.st_size,
            "extension":  os.path.splitext(self.filepath)[1].lower(),
            "created":    stat.st_ctime,
            "modified":   stat.st_mtime,
        }

    # ================================================================== #
    #  MAGIC BYTES                                                        #
    # ================================================================== #

    def _detect_magic_bytes(self, data: bytes) -> Dict[str, Any]:
        """Identify file type from first 32 bytes via magic signature.

        Handles:
        - Standard magic byte prefixes (sorted longest-first for accuracy)
        - RIFF sub-types (WEBP / WAVE / AVI )
        - ISOBMFF ftyp box brands (HEIC / AVIF)
        - SVG (XML-based, checked via textual prefix)
        - BMP extended validation (file-size field sanity check)
        """
        header = data[:32]
        if len(header) == 0:
            return {"header_hex": "", "detected_type": "Empty File"}

        detected_type = "Unknown File Type"

        # --- Check SVG (text-based) first -----------------------------------
        text_head = data[:256]
        try:
            text_str = text_head.decode("utf-8", errors="ignore").lstrip()
            if text_str.startswith("<?xml") or text_str.startswith("<svg"):
                detected_type = "SVG Vector Image (svg)"
                return {"header_hex": header[:16].hex(), "detected_type": detected_type}
        except Exception:
            pass

        # --- ISOBMFF ftyp detection (HEIC / AVIF) ---------------------------
        if len(header) >= 12 and header[4:8] == b'ftyp':
            brand = header[8:12]
            for sig_brand, desc in self.FTYP_BRANDS.items():
                if brand == sig_brand:
                    detected_type = desc
                    return {"header_hex": header[:16].hex(), "detected_type": detected_type}

        # --- Standard magic prefix matching (longest key first) --------------
        sorted_sigs = sorted(self.MAGIC_SIGNATURES.items(), key=lambda kv: len(kv[0]), reverse=True)
        for sig, desc in sorted_sigs:
            if header[:len(sig)] == sig:
                if sig == b'RIFF':
                    detected_type = self._classify_riff(header, desc)
                elif sig == b'BM':
                    detected_type = self._validate_bmp(data, desc)
                else:
                    detected_type = desc
                break

        return {"header_hex": header[:16].hex(), "detected_type": detected_type}

    @staticmethod
    def _classify_riff(header: bytes, fallback: str) -> str:
        """Distinguish WEBP / WAVE / AVI inside a RIFF container."""
        if len(header) >= 12:
            sub = header[8:12]
            if sub == b'WEBP':
                return "WebP Image (webp)"
            if sub == b'WAVE':
                return "WAV Audio (wav)"
            if sub == b'AVI ':
                return "AVI Video (avi)"
        return fallback

    @staticmethod
    def _validate_bmp(data: bytes, fallback: str) -> str:
        """Extended BMP header validation beyond 2-byte magic.

        Checks:
        - File size field (bytes 2-6) matches actual length (±1 KiB tolerance)
        - Reserved fields (bytes 6-10) are zero
        - DIB header size (bytes 14-18) is a known valid value
        """
        if len(data) < 18:
            return fallback

        bmp_file_size = struct.unpack_from('<I', data, 2)[0]
        reserved = struct.unpack_from('<I', data, 6)[0]
        dib_header_size = struct.unpack_from('<I', data, 14)[0]

        valid_dib_sizes = {12, 40, 52, 56, 64, 108, 124}

        issues: List[str] = []
        if reserved != 0:
            issues.append("reserved-nonzero")
        if dib_header_size not in valid_dib_sizes:
            issues.append(f"unusual-dib-size({dib_header_size})")
        if abs(bmp_file_size - len(data)) > 1024:
            issues.append("size-field-mismatch")

        if issues:
            return f"BMP Bitmap Image (bmp) [warnings: {', '.join(issues)}]"
        return fallback

    # ================================================================== #
    #  EXTENSION MISMATCH                                                 #
    # ================================================================== #

    def _check_extension_mismatch(self, detected_type: str, ext: str) -> Dict[str, Any]:
        """Determine if the file extension contradicts the detected magic type.

        Uses a normalised keyword→extensions mapping so new types (TIFF,
        WAV, AVI, HEIC, AVIF, ICO, PSD, SVG …) are covered automatically.
        """
        desc_lower = detected_type.lower()
        mismatch = False

        for keyword, valid_exts in self._EXT_MAP.items():
            if keyword in desc_lower:
                if ext and ext not in valid_exts:
                    mismatch = True
                break  # first matching keyword wins

        # SVG special case
        if 'svg' in desc_lower and ext not in ['.svg', '.svgz']:
            mismatch = True

        return {
            "mismatch":      mismatch,
            "detected_type": detected_type,
            "extension":     ext,
        }

    # ================================================================== #
    #  ENTROPY (numpy-vectorised)                                         #
    # ================================================================== #

    @staticmethod
    def _shannon_entropy_np(buf: bytes) -> float:
        """Compute Shannon entropy of *buf* using numpy + Counter.

        Uses ``collections.Counter`` for byte-frequency counting (C-level
        loop) and numpy for the vectorised log2 / probability math.
        Returns 0.0 for empty input.
        """
        length = len(buf)
        if length == 0:
            return 0.0

        freq = Counter(buf)
        counts = np.array(list(freq.values()), dtype=np.float64)
        probs = counts / length
        entropy: float = float(-np.sum(probs * np.log2(probs)))
        return entropy

    def _calculate_entropy(self, data: bytes) -> Dict[str, Any]:
        """Global + per-block entropy with summary statistics."""
        total_len = len(data)
        if total_len == 0:
            return {"entropy": 0.0, "block_entropies": [], "block_entropies_summary": {}}

        global_entropy = round(self._shannon_entropy_np(data), 4)

        bs = self.ENTROPY_BLOCK_SIZE
        block_entropies: List[float] = []
        for offset in range(0, total_len, bs):
            block = data[offset: offset + bs]
            block_entropies.append(round(self._shannon_entropy_np(block), 4))

        arr = np.array(block_entropies, dtype=np.float64)
        summary: Dict[str, float] = {
            "max": float(np.max(arr))  if arr.size else 0.0,
            "min": float(np.min(arr))  if arr.size else 0.0,
            "avg": float(np.mean(arr)) if arr.size else 0.0,
            "std": float(np.std(arr))  if arr.size else 0.0,
        }

        return {
            "entropy": global_entropy,
            "block_entropies": block_entropies,
            "block_entropies_summary": summary,
        }

    # ================================================================== #
    #  TRAILER / EOF MARKER DETECTION                                     #
    # ================================================================== #

    def _check_file_trailer(self, file_type: str, data: bytes) -> Dict[str, Any]:
        """Locate the *logical* EOF trailer with nested-image awareness.

        Naive ``rfind`` can land on a trailer belonging to an embedded
        second image.  Instead we:
        1. For PNG: walk chunk-by-chunk from byte 8 until we hit the first
           IEND chunk — that is the *outer* image's trailer.
        2. For JPEG: scan forward skipping valid JPEG marker segments so
           we stop at the *first* EOI (0xFFD9) that concludes the outer
           image scan rather than a thumbnail's EOI.
        3. For GIF: use the last 0x3B as the trailer (spec says it's always
           the final byte of a valid GIF).
        """
        ft = file_type.lower()
        if 'png' in ft:
            return self._trailer_png(data)
        if 'jpeg' in ft or 'jpg' in ft:
            return self._trailer_jpeg(data)
        if 'gif' in ft:
            return self._trailer_gif(data)
        return {"status": "Unsupported format for trailer analysis"}

    # -- PNG trailer (chunk-walk) ------------------------------------------

    @staticmethod
    def _trailer_png(data: bytes) -> Dict[str, Any]:
        """Walk PNG chunks to find the first IEND (outer image EOF)."""
        iend_marker = b'IEND\xae\x42\x60\x82'
        if len(data) < 8 or data[:8] != b'\x89PNG\r\n\x1a\n':
            return {"status": "Not a valid PNG"}

        offset = 8  # skip PNG signature
        iend_offset: Optional[int] = None

        while offset + 8 <= len(data):
            chunk_len = struct.unpack('>I', data[offset:offset + 4])[0]
            chunk_type = data[offset + 4: offset + 8]
            # Full chunk = 4 (length) + 4 (type) + chunk_len (data) + 4 (CRC)
            chunk_total = 12 + chunk_len

            if chunk_type == b'IEND':
                iend_offset = offset + chunk_total - 8  # position of the 8-byte IEND+CRC block start
                break

            offset += chunk_total
            if offset > len(data):
                break

        if iend_offset is None:
            # Fallback: search for raw bytes
            idx = data.find(iend_marker)
            if idx == -1:
                return {"status": "Trailer NOT found", "appended_bytes_count": 0, "has_appended_data": False}
            iend_offset = idx

        trailer_end = iend_offset + len(iend_marker)
        appended = len(data) - trailer_end
        has_appended = appended > 0

        return {
            "status": "Trailer found",
            "trailer_offset": iend_offset,
            "appended_bytes_count": appended,
            "has_appended_data": has_appended,
            "appended_data_preview": data[trailer_end: trailer_end + 128].hex() if has_appended else "",
        }

    # -- JPEG trailer (marker-segment walk) --------------------------------

    @staticmethod
    def _trailer_jpeg(data: bytes) -> Dict[str, Any]:
        """Walk JPEG marker segments to find the outer image's EOI.

        Skips embedded thumbnails inside APP1/APP0 segments so we don't
        mistake a thumbnail's FFD9 for the main image EOI.
        """
        eoi = b'\xff\xd9'
        if len(data) < 2 or data[:2] != b'\xff\xd8':
            return {"status": "Not a valid JPEG"}

        offset = 2
        data_len = len(data)

        while offset < data_len - 1:
            if data[offset] != 0xFF:
                # Inside entropy-coded (compressed) data — scan for FFD9
                idx = data.find(eoi, offset)
                if idx == -1:
                    return {"status": "Trailer NOT found", "appended_bytes_count": 0, "has_appended_data": False}
                trailer_end = idx + 2
                appended = data_len - trailer_end
                return {
                    "status": "Trailer found",
                    "trailer_offset": idx,
                    "appended_bytes_count": appended,
                    "has_appended_data": appended > 0,
                    "appended_data_preview": data[trailer_end: trailer_end + 128].hex() if appended > 0 else "",
                }

            marker = data[offset: offset + 2]

            # EOI
            if marker == eoi:
                trailer_end = offset + 2
                appended = data_len - trailer_end
                return {
                    "status": "Trailer found",
                    "trailer_offset": offset,
                    "appended_bytes_count": appended,
                    "has_appended_data": appended > 0,
                    "appended_data_preview": data[trailer_end: trailer_end + 128].hex() if appended > 0 else "",
                }

            # SOS (Start of Scan) — compressed data follows
            if marker == b'\xff\xda':
                if offset + 4 <= data_len:
                    seg_len = struct.unpack('>H', data[offset + 2: offset + 4])[0]
                    offset += 2 + seg_len
                else:
                    offset += 2
                # Now inside entropy-coded segment; scan for FFD9 not preceded by FF00
                while offset < data_len - 1:
                    if data[offset] == 0xFF and data[offset + 1] != 0x00:
                        if data[offset + 1] == 0xD9:
                            trailer_end = offset + 2
                            appended = data_len - trailer_end
                            return {
                                "status": "Trailer found",
                                "trailer_offset": offset,
                                "appended_bytes_count": appended,
                                "has_appended_data": appended > 0,
                                "appended_data_preview": data[trailer_end: trailer_end + 128].hex() if appended > 0 else "",
                            }
                        # Other marker restart — skip
                        break
                    offset += 1
                continue

            # Standalone markers (no length field)
            if marker in (b'\xff\xd8', b'\xff\x01') or (0xD0 <= data[offset + 1] <= 0xD7):
                offset += 2
                continue

            # Variable-length marker segment
            if offset + 4 <= data_len:
                seg_len = struct.unpack('>H', data[offset + 2: offset + 4])[0]
                offset += 2 + seg_len
            else:
                offset += 2

        # Reached end without explicit EOI
        return {"status": "Trailer NOT found", "appended_bytes_count": 0, "has_appended_data": False}

    # -- GIF trailer -------------------------------------------------------

    @staticmethod
    def _trailer_gif(data: bytes) -> Dict[str, Any]:
        """GIF spec mandates 0x3B as final byte; check and report."""
        trailer_byte = b'\x3b'
        idx = data.rfind(trailer_byte)
        if idx == -1:
            return {"status": "Trailer NOT found", "appended_bytes_count": 0, "has_appended_data": False}

        trailer_end = idx + 1
        appended = len(data) - trailer_end
        return {
            "status": "Trailer found",
            "trailer_offset": idx,
            "appended_bytes_count": appended,
            "has_appended_data": appended > 0,
            "appended_data_preview": data[trailer_end: trailer_end + 128].hex() if appended > 0 else "",
        }

    # ================================================================== #
    #  HASHES                                                             #
    # ================================================================== #

    @staticmethod
    def _compute_hashes(data: bytes) -> Dict[str, str]:
        """MD5, SHA-1, SHA-256 from buffer (no re-read)."""
        return {
            "md5":    hashlib.md5(data).hexdigest(),
            "sha1":   hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    # ================================================================== #
    #  DUAL-HEADER DETECTION                                              #
    # ================================================================== #

    # Image/document/archive types that count as a "second header".
    _DUAL_HEADER_TYPES = {
        "PNG Image", "JPEG Image", "GIF Image", "BMP Image", "PDF Document",
        "ZIP Archive", "RAR Archive", "RAR5 Archive", "7z Archive",
    }

    def _detect_dual_headers(self, data: bytes, hits: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """Find validated image/archive headers after offset 0.

        A second structurally valid PNG/JPEG/ZIP/... header inside the file
        indicates concatenation. Thumbnails inside EXIF/APP segments are
        excluded because every camera JPEG has one.

        Returns:
            dict with 'found' (bool) and 'details' (list of per-type dicts).
        """
        if hits is None:
            hits = signatures.scan(data)
        by_type: Dict[str, List[int]] = {}
        for h in hits:
            if h["name"] in self._DUAL_HEADER_TYPES:
                by_type.setdefault(h["name"], []).append(h["offset"])

        details = [
            {"signature": name, "count": len(offs), "offsets": offs[:20]}
            for name, offs in by_type.items()
        ]
        return {"found": bool(details), "details": details}

    # ================================================================== #
    #  POLYGLOT DETECTION                                                 #
    # ================================================================== #

    def _detect_polyglot(self, data: bytes, hits: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """Check if the file is valid as more than one format.

        A file counts as a polyglot when, besides its own header format,
        a second parser would accept it as-is:

        - ZIP: readers locate the end-of-central-directory record from the
          end of the file, so an image with a ZIP appended opens as a ZIP.
        - PDF: readers accept ``%PDF-`` anywhere in the first 1024 bytes.
        - RAR / 7z: archivers scan forward for their signature.
        """
        if hits is None:
            hits = signatures.scan(data)
        matched_families: List[str] = []

        # Header-based
        header = data[:32]
        sorted_sigs = sorted(self.MAGIC_SIGNATURES.items(), key=lambda kv: len(kv[0]), reverse=True)
        for sig, desc in sorted_sigs:
            if header[:len(sig)] == sig:
                family = desc.split('(')[1].rstrip(')') if '(' in desc else desc
                matched_families.append(family.strip())
                # Don't break — collect all matching prefixes

        # ftyp
        if len(header) >= 12 and header[4:8] == b'ftyp':
            brand = header[8:12]
            for sig_brand, desc in self.FTYP_BRANDS.items():
                if brand == sig_brand:
                    matched_families.append(desc.split('(')[1].rstrip(')').strip())

        # SVG
        try:
            text_str = data[:256].decode("utf-8", errors="ignore").lstrip()
            if text_str.startswith("<?xml") or text_str.startswith("<svg"):
                matched_families.append("svg")
        except Exception:
            pass

        # Keep only the first header family; ICO/CUR/RIFF prefixes can overlap.
        matched_families = matched_families[:1]
        secondary: List[str] = []
        tail_start = max(0, len(data) - 65557)
        for h in hits:
            name = h["name"]
            if name == "ZIP Archive" and data.find(b"PK\x05\x06", max(h["offset"], tail_start)) != -1:
                secondary.append("zip")
            elif name == "PDF Document" and h["offset"] < 1024:
                secondary.append("pdf")
            elif name in ("RAR Archive", "RAR5 Archive"):
                secondary.append("rar")
            elif name == "7z Archive":
                secondary.append("7z")

        unique = list(dict.fromkeys(matched_families + secondary))
        is_polyglot = bool(matched_families) and bool(secondary)

        return {
            "is_polyglot": is_polyglot,
            "matched_formats": unique,
        }

    # ================================================================== #
    #  ENTROPY ANOMALY ZONES                                              #
    # ================================================================== #

    def _entropy_anomaly_zones(self, data: bytes) -> Dict[str, Any]:
        """Divide file into 4 KiB blocks, compute per-block entropy, flag
        blocks whose entropy exceeds mean + 1.5 × std_dev.

        High-entropy anomaly zones often indicate encrypted or compressed
        payloads hidden inside an otherwise low-entropy image.
        """
        total_len = len(data)
        if total_len == 0:
            return {"anomalies_found": False, "zones": []}

        bs = self.ENTROPY_BLOCK_SIZE
        entropies: List[float] = []
        for off in range(0, total_len, bs):
            entropies.append(self._shannon_entropy_np(data[off: off + bs]))

        arr = np.array(entropies, dtype=np.float64)
        if arr.size < 3:
            # Not enough blocks for meaningful stats
            return {"anomalies_found": False, "zones": [], "reason": "File too small for block analysis"}

        mean_e = float(np.mean(arr))
        std_e = float(np.std(arr))
        threshold = mean_e + 1.5 * std_e

        zones: List[Dict[str, Any]] = []
        for i, ent in enumerate(entropies):
            if ent > threshold:
                zones.append({
                    "block_index": i,
                    "offset_start": i * bs,
                    "offset_end": min((i + 1) * bs, total_len),
                    "entropy": round(ent, 4),
                    "deviation": round((ent - mean_e) / std_e if std_e > 0 else 0.0, 2),
                })

        return {
            "anomalies_found": len(zones) > 0,
            "threshold": round(threshold, 4),
            "mean_entropy": round(mean_e, 4),
            "std_entropy": round(std_e, 4),
            "zones": zones,
        }

    # ================================================================== #
    #  SLACK SPACE ANALYSIS                                               #
    # ================================================================== #

    def _slack_space_analysis(self, data: bytes, detected_type: str) -> Dict[str, Any]:
        """Compare *expected* uncompressed payload size (from image
        dimensions) with actual file size.  A significantly larger file
        may contain hidden data.

        Currently supports BMP (uncompressed) and crude PNG/JPEG dimension
        reads.
        """
        ft = detected_type.lower()
        actual_size = len(data)

        try:
            if 'bmp' in ft:
                return self._slack_bmp(data, actual_size)
            if 'png' in ft:
                return self._slack_png(data, actual_size)
            if 'gif' in ft:
                return self._slack_gif(data, actual_size)
        except Exception as exc:
            logger.debug("Slack space analysis error: %s", exc)
            return {"status": "Error during slack analysis", "error": str(exc)}

        return {"status": "Unsupported format for slack analysis"}

    @staticmethod
    def _slack_bmp(data: bytes, actual_size: int) -> Dict[str, Any]:
        """BMP stores exact file size in header — compare directly."""
        if len(data) < 26:
            return {"status": "BMP header too short"}
        bmp_declared = struct.unpack_from('<I', data, 2)[0]
        diff = actual_size - bmp_declared
        return {
            "status": "Analysed",
            "format": "BMP",
            "declared_size": bmp_declared,
            "actual_size": actual_size,
            "excess_bytes": max(diff, 0),
            "suspicious": diff > 1024,
        }

    @staticmethod
    def _slack_png(data: bytes, actual_size: int) -> Dict[str, Any]:
        """Read IHDR for width/height; estimate minimum raw pixel data."""
        if len(data) < 29 or data[:8] != b'\x89PNG\r\n\x1a\n':
            return {"status": "Not a valid PNG for slack analysis"}
        # IHDR is always the first chunk (offset 8)
        ihdr_type = data[12:16]
        if ihdr_type != b'IHDR':
            return {"status": "IHDR chunk not found at expected offset"}
        width = struct.unpack('>I', data[16:20])[0]
        height = struct.unpack('>I', data[20:24])[0]
        bit_depth = data[24]
        color_type = data[25]

        # Channels per color type: 0=1, 2=3, 3=1(indexed), 4=2, 6=4
        channels_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
        channels = channels_map.get(color_type, 3)
        raw_pixel_bytes = width * height * channels * (bit_depth // 8 if bit_depth >= 8 else 1)

        # PNG compresses pixel data; actual file should be *smaller*.
        # If actual is much *larger* than raw, something's off.
        ratio = actual_size / raw_pixel_bytes if raw_pixel_bytes > 0 else 0.0

        return {
            "status": "Analysed",
            "format": "PNG",
            "dimensions": f"{width}x{height}",
            "estimated_raw_pixels": raw_pixel_bytes,
            "actual_size": actual_size,
            "compression_ratio": round(ratio, 4),
            "suspicious": ratio > 1.1,  # compressed PNG bigger than raw? very odd
        }

    @staticmethod
    def _slack_gif(data: bytes, actual_size: int) -> Dict[str, Any]:
        """Read GIF logical screen descriptor for dimensions."""
        if len(data) < 13:
            return {"status": "GIF header too short"}
        width = struct.unpack_from('<H', data, 6)[0]
        height = struct.unpack_from('<H', data, 8)[0]
        raw_estimate = width * height * 3  # rough upper bound (uncompressed RGB)
        ratio = actual_size / raw_estimate if raw_estimate > 0 else 0.0

        return {
            "status": "Analysed",
            "format": "GIF",
            "dimensions": f"{width}x{height}",
            "estimated_raw_pixels": raw_estimate,
            "actual_size": actual_size,
            "compression_ratio": round(ratio, 4),
            "suspicious": ratio > 1.1,
        }

    # ================================================================== #
    #  TIMESTAMP CONSISTENCY                                              #
    # ================================================================== #

    @staticmethod
    def _timestamp_consistency(info: Dict[str, Any]) -> Optional[str]:
        """Flag if file creation time is *after* modification time.

        On Windows ``st_ctime`` is creation time; on Linux it's inode
        change time (which is almost always ≥ mtime), so this check is
        most meaningful on Windows.
        """
        created = info.get("created", 0.0)
        modified = info.get("modified", 0.0)
        if created > modified and (created - modified) > 1.0:
            return (
                f"Creation timestamp ({created:.2f}) is later than "
                f"modification timestamp ({modified:.2f}); "
                "file may have been copied or tampered with."
            )
        return None
