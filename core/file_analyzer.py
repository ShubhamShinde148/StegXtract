"""
File Analyzer for StegXtract.
Performs file-level analysis including magic bytes check, hashes, extension mismatch, entropy, and trailer verification.
"""

import os
import math
import hashlib
from typing import Dict, Any, List

class FileAnalyzer:
    """Performs deep file-level analysis on an image."""

    MAGIC_SIGNATURES = {
        b'\x89PNG\r\n\x1a\n': 'PNG Image (png)',
        b'\xff\xd8\xff': 'JPEG Image (jpg/jpeg)',
        b'GIF87a': 'GIF Image (gif)',
        b'GIF89a': 'GIF Image (gif)',
        b'BM': 'BMP Bitmap Image (bmp)',
        b'II*\x00': 'TIFF Image (tiff)',
        b'MM\x00*': 'TIFF Image (tiff)',
        b'RIFF': 'RIFF Container (webp/wav/avi)',
        b'%PDF': 'PDF Document (pdf)',
        b'PK\x03\x04': 'ZIP Archive (zip)',
        b'Rar!\x1a\x07\x00': 'RAR Archive (rar)',
        b'Rar!\x1a\x07\x01\x00': 'RAR Archive (rar)',
        b'7z\xbc\xaf\x27\x1c': '7z Archive (7z)',
    }

    FILE_TRAILERS = {
        'PNG': b'IEND\xae\x42\x60\x82',
        'JPEG': b'\xff\xd9',
        'GIF': b'\x3b',
    }

    def __init__(self, filepath: str):
        self.filepath = filepath

    def get_file_info(self) -> Dict[str, Any]:
        """Get standard file system details."""
        stat_info = os.stat(self.filepath)
        size = stat_info.st_size
        ext = os.path.splitext(self.filepath)[1].lower()
        return {
            "size_bytes": size,
            "extension": ext,
            "created": stat_info.st_ctime,
            "modified": stat_info.st_mtime,
        }

    def detect_magic_bytes(self) -> Dict[str, Any]:
        """Read the first 16 bytes of the file and identify its type."""
        try:
            with open(self.filepath, "rb") as f:
                header = f.read(16)
        except Exception as e:
            return {"error": f"Failed to read header: {str(e)}"}

        detected_type = "Unknown File Type"
        for sig, desc in self.MAGIC_SIGNATURES.items():
            if header.startswith(sig):
                if sig == b'RIFF':
                    # Check for WebP, WAV, or AVI
                    if len(header) >= 12 and header[8:12] == b'WEBP':
                        detected_type = "WebP Image (webp)"
                    elif len(header) >= 12 and header[8:12] == b'WAVE':
                        detected_type = "WAV Audio (wav)"
                    else:
                        detected_type = desc
                else:
                    detected_type = desc
                break

        return {"header_hex": header.hex(), "detected_type": detected_type}

    def check_extension_mismatch(self, detected_type: str, ext: str) -> Dict[str, Any]:
        """Determine if the extension matches the detected magic bytes."""
        mismatch = False
        desc = detected_type.lower()
        
        if "png" in desc and ext not in ['.png']:
            mismatch = True
        elif "jpeg" in desc and ext not in ['.jpg', '.jpeg']:
            mismatch = True
        elif "gif" in desc and ext not in ['.gif']:
            mismatch = True
        elif "bmp" in desc and ext not in ['.bmp']:
            mismatch = True
        elif "webp" in desc and ext not in ['.webp']:
            mismatch = True
        elif "zip" in desc and ext not in ['.zip']:
            mismatch = True
        elif "rar" in desc and ext not in ['.rar']:
            mismatch = True
        elif "7z" in desc and ext not in ['.7z']:
            mismatch = True
        elif "pdf" in desc and ext not in ['.pdf']:
            mismatch = True

        return {
            "mismatch": mismatch,
            "detected_type": detected_type,
            "extension": ext
        }

    def calculate_entropy(self) -> Dict[str, Any]:
        """Calculate Shannon entropy for the entire file and block-by-block."""
        try:
            with open(self.filepath, "rb") as f:
                data = f.read()
        except Exception as e:
            return {"error": f"Failed to read file: {str(e)}"}

        total_len = len(data)
        if total_len == 0:
            return {"entropy": 0.0, "block_entropies": []}

        # Global entropy
        counts = [0] * 256
        for byte in data:
            counts[byte] += 1

        entropy = 0.0
        for count in counts:
            if count > 0:
                p = count / total_len
                entropy -= p * math.log2(p)

        # Block entropy (1KB blocks)
        block_size = 1024
        block_entropies = []
        for i in range(0, total_len, block_size):
            block = data[i:i+block_size]
            b_counts = [0] * 256
            for byte in block:
                b_counts[byte] += 1
            b_entropy = 0.0
            for count in b_counts:
                if count > 0:
                    p = count / len(block)
                    b_entropy -= p * math.log2(p)
            block_entropies.append(b_entropy)

        return {
            "entropy": round(entropy, 4),
            "block_entropies_summary": {
                "max": round(max(block_entropies), 4) if block_entropies else 0,
                "min": round(min(block_entropies), 4) if block_entropies else 0,
                "avg": round(sum(block_entropies)/len(block_entropies), 4) if block_entropies else 0,
            }
        }

    def check_file_trailer(self, file_type: str) -> Dict[str, Any]:
        """Check if file ends with expected trailer bytes."""
        try:
            with open(self.filepath, "rb") as f:
                data = f.read()
        except Exception as e:
            return {"error": f"Failed to read file: {str(e)}"}

        t_key = None
        if "png" in file_type.lower():
            t_key = "PNG"
        elif "jpeg" in file_type.lower() or "jpg" in file_type.lower():
            t_key = "JPEG"
        elif "gif" in file_type.lower():
            t_key = "GIF"

        if not t_key or t_key not in self.FILE_TRAILERS:
            return {"status": "Unsupported format for trailer analysis"}

        expected_trailer = self.FILE_TRAILERS[t_key]
        trailer_len = len(expected_trailer)
        
        # Search for trailer
        trailer_idx = data.rfind(expected_trailer)
        if trailer_idx == -1:
            return {"status": "Trailer NOT found", "appended_bytes": 0}

        appended_bytes = len(data) - (trailer_idx + trailer_len)
        has_appended = appended_bytes > 0
        
        return {
            "status": "Trailer found",
            "trailer_offset": trailer_idx,
            "appended_bytes_count": appended_bytes,
            "has_appended_data": has_appended,
            "appended_data_preview": data[trailer_idx + trailer_len:trailer_idx + trailer_len + 128].hex() if has_appended else ""
        }

    def get_file_hashes(self) -> Dict[str, str]:
        """Calculate hashes."""
        md5_hash = hashlib.md5()
        sha1_hash = hashlib.sha1()
        sha256_hash = hashlib.sha256()

        try:
            with open(self.filepath, "rb") as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    md5_hash.update(byte_block)
                    sha1_hash.update(byte_block)
                    sha256_hash.update(byte_block)
        except Exception as e:
            return {"error": f"Failed to compute hashes: {str(e)}"}

        return {
            "md5": md5_hash.hexdigest(),
            "sha1": sha1_hash.hexdigest(),
            "sha256": sha256_hash.hexdigest()
        }

    def analyze(self) -> Dict[str, Any]:
        """Perform full file analysis."""
        info = self.get_file_info()
        magic = self.detect_magic_bytes()
        
        mismatch_res = {}
        if "error" not in magic:
            mismatch_res = self.check_extension_mismatch(magic["detected_type"], info["extension"])

        entropy_res = self.calculate_entropy()
        hashes_res = self.get_file_hashes()

        trailer_res = {}
        if "error" not in magic:
            trailer_res = self.check_file_trailer(magic["detected_type"])

        return {
            "file_info": info,
            "magic_bytes": magic,
            "extension_mismatch": mismatch_res,
            "entropy": entropy_res,
            "trailer_analysis": trailer_res,
            "hashes": hashes_res
        }
