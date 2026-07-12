"""
Hex Analyzer for StegXtract.
Scans for headers/trailers, verifies magic bytes, extracts data after EOF, and scans for file signatures.
"""

import os
from typing import Dict, Any, List

class HexAnalyzer:
    """Performs raw binary hex analysis on files."""

    SIGNATURES = {
        'PNG': (b'\x89PNG\r\n\x1a\n', '.png'),
        'JPEG': (b'\xff\xd8\xff', '.jpg'),
        'GIF87a': (b'GIF87a', '.gif'),
        'GIF89a': (b'GIF89a', '.gif'),
        'BMP': (b'BM', '.bmp'),
        'TIFF_LE': (b'II\x2a\x00', '.tiff'),
        'TIFF_BE': (b'MM\x00\x2a', '.tiff'),
        'ZIP': (b'PK\x03\x04', '.zip'),
        'RAR': (b'Rar!\x1a\x07', '.rar'),
        '7Z': (b'7z\xbc\xaf\x27\x1c', '.7z'),
        'GZIP': (b'\x1f\x8b\x08', '.gz'),
        'BZIP2': (b'BZh', '.bz2'),
        'PDF': (b'%PDF', '.pdf'),
        'ELF': (b'\x7fELF', '.elf'),
        'PE': (b'MZ', '.exe'),
        'SQLITE': (b'SQLite format 3', '.db'),
        'WAV': (b'RIFF', '.wav'),
    }

    EOF_MARKERS = {
        'PNG': b'IEND\xae\x42\x60\x82',
        'JPEG': b'\xff\xd9',
        'GIF': b'\x3b',
    }

    def __init__(self, filepath: str):
        self.filepath = filepath

    def format_hex_dump(self, data: bytes, offset: int = 0, width: int = 16) -> str:
        """Create a standard formatted hex dump (Offset | Hex | ASCII)."""
        lines = []
        for i in range(0, len(data), width):
            chunk = data[i:i+width]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            # pad hex part if short
            if len(chunk) < width:
                hex_part += " " * ((width - len(chunk)) * 3)
            
            ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            lines.append(f"{offset + i:08x}  {hex_part}  |{ascii_part}|")
        return "\n".join(lines)

    def get_header_hex(self, num_bytes: int = 64) -> str:
        """Hex dump of first N bytes."""
        try:
            with open(self.filepath, "rb") as f:
                data = f.read(num_bytes)
            return self.format_hex_dump(data, 0)
        except Exception as e:
            return f"Error reading header: {str(e)}"

    def get_trailer_hex(self, num_bytes: int = 64) -> str:
        """Hex dump of last N bytes."""
        try:
            size = os.path.getsize(self.filepath)
            read_bytes = min(size, num_bytes)
            with open(self.filepath, "rb") as f:
                f.seek(size - read_bytes)
                data = f.read(read_bytes)
            return self.format_hex_dump(data, size - read_bytes)
        except Exception as e:
            return f"Error reading trailer: {str(e)}"

    def find_eof_marker(self) -> Dict[str, Any]:
        """Check for EOF markers based on common extensions."""
        ext = os.path.splitext(self.filepath)[1].lower()
        t_key = None
        if ext == '.png':
            t_key = 'PNG'
        elif ext in ['.jpg', '.jpeg']:
            t_key = 'JPEG'
        elif ext == '.gif':
            t_key = 'GIF'

        if not t_key:
            return {"status": "Unsupported extension for EOF detection"}

        marker = self.EOF_MARKERS[t_key]
        try:
            with open(self.filepath, "rb") as f:
                content = f.read()
        except Exception as e:
            return {"error": f"Failed to read file: {str(e)}"}

        idx = content.rfind(marker)
        if idx == -1:
            return {"status": f"EOF marker {marker.hex()} not found"}

        eof_offset = idx + len(marker)
        appended_bytes = len(content) - eof_offset
        return {
            "status": "EOF marker found",
            "marker_hex": marker.hex(),
            "eof_offset": eof_offset,
            "appended_bytes_count": appended_bytes,
            "has_appended_data": appended_bytes > 0
        }

    def extract_data_after_eof(self) -> Dict[str, Any]:
        """Extract data located after the logical EOF marker."""
        eof_info = self.find_eof_marker()
        if "eof_offset" not in eof_info or not eof_info["has_appended_data"]:
            return {"status": "No appended data found"}

        offset = eof_info["eof_offset"]
        try:
            with open(self.filepath, "rb") as f:
                f.seek(offset)
                appended_data = f.read()
        except Exception as e:
            return {"error": f"Failed to read appended data: {str(e)}"}

        # Try ASCII interpretation
        preview_text = ""
        try:
            preview_text = appended_data[:256].decode('utf-8', errors='ignore')
        except:
            pass

        return {
            "length_bytes": len(appended_data),
            "preview_hex": appended_data[:128].hex(),
            "preview_text": preview_text,
            "data_hex_dump": self.format_hex_dump(appended_data[:512], offset)
        }

    def scan_file_signatures(self) -> List[Dict[str, Any]]:
        """Scan entire file for embedded file signatures at any offset."""
        try:
            with open(self.filepath, "rb") as f:
                content = f.read()
        except Exception as e:
            return []

        embedded = []
        for name, (sig, ext) in self.SIGNATURES.items():
            start = 0
            while True:
                idx = content.find(sig, start)
                if idx == -1:
                    break
                
                # Check if it is not the main file starting signature
                if idx > 0:
                    embedded.append({
                        "name": name,
                        "signature_hex": sig.hex(),
                        "offset": idx,
                        "extension": ext
                    })
                start = idx + 1
        return embedded

    def detect_null_regions(self) -> List[Dict[str, Any]]:
        """Find large blocks of consecutive null bytes (size >= 64)."""
        try:
            with open(self.filepath, "rb") as f:
                content = f.read()
        except Exception as e:
            return []

        regions = []
        null_block = b'\x00' * 64
        start = 0
        while True:
            idx = content.find(null_block, start)
            if idx == -1:
                break
            
            # Find block extent
            length = 64
            while idx + length < len(content) and content[idx + length] == 0:
                length += 1
                
            regions.append({
                "offset": idx,
                "length": length
            })
            start = idx + length
        return regions

    def detect_repeating_patterns(self) -> List[Dict[str, Any]]:
        """Detect repeating byte patterns that may imply stego alignment."""
        try:
            with open(self.filepath, "rb") as f:
                content = f.read()
        except Exception as e:
            return []

        patterns = []
        # Check for repeating sequences of 4 bytes, repeated at least 8 times
        pattern_len = 4
        min_repeats = 8
        
        # Simple sliding window check
        i = 0
        while i < len(content) - (pattern_len * min_repeats):
            chunk = content[i:i+pattern_len]
            # check if null
            if chunk == b'\x00' * pattern_len or chunk == b'\xff' * pattern_len:
                i += 1
                continue
                
            repeats = 0
            while i + (repeats * pattern_len) + pattern_len <= len(content) and content[i + (repeats * pattern_len) : i + (repeats * pattern_len) + pattern_len] == chunk:
                repeats += 1
            
            if repeats >= min_repeats:
                patterns.append({
                    "pattern": chunk.hex(),
                    "offset": i,
                    "length": repeats * pattern_len,
                    "repeats": repeats
                })
                i += repeats * pattern_len
            else:
                i += 1
        return patterns

    def analyze(self) -> Dict[str, Any]:
        """Perform full hex analysis."""
        return {
            "header_dump": self.get_header_hex(),
            "trailer_dump": self.get_trailer_hex(),
            "eof_marker": self.find_eof_marker(),
            "appended_data": self.extract_data_after_eof(),
            "embedded_signatures": self.scan_file_signatures(),
            "null_regions": self.detect_null_regions(),
            "repeating_patterns": self.detect_repeating_patterns()
        }
