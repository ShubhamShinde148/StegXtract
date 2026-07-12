"""
Embedded Analyzer for StegXtract.
Identifies and extracts embedded files from raw byte signatures (binwalk clone).
"""

import os
from typing import Dict, Any, List, Optional

class EmbeddedAnalyzer:
    """Detects and extracts hidden files embedded inside the main image."""

    SIGNATURES = {
        'PNG Image': (b'\x89PNG\r\n\x1a\n', '.png'),
        'JPEG Image': (b'\xff\xd8\xff', '.jpg'),
        'GIF Image (GIF87a)': (b'GIF87a', '.gif'),
        'GIF Image (GIF89a)': (b'GIF89a', '.gif'),
        'BMP Bitmap Image': (b'BM', '.bmp'),
        'TIFF Image (LE)': (b'II\x2a\x00', '.tiff'),
        'TIFF Image (BE)': (b'MM\x00\x2a', '.tiff'),
        'ZIP Archive': (b'PK\x03\x04', '.zip'),
        'RAR Archive': (b'Rar!\x1a\x07', '.rar'),
        '7z Archive': (b'7z\xbc\xaf\x27\x1c', '.7z'),
        'GZIP Archive': (b'\x1f\x8b\x08', '.gz'),
        'BZIP2 Archive': (b'BZh', '.bz2'),
        'PDF Document': (b'%PDF', '.pdf'),
        'ELF Executable': (b'\x7fELF', '.elf'),
        'PE Executable': (b'MZ', '.exe'),
        'SQLite Database': (b'SQLite format 3', '.db'),
        'WAV Audio': (b'RIFF', '.wav'), # needs WAVE verification
    }

    def __init__(self, filepath: str, output_dir: Optional[str] = None):
        self.filepath = filepath
        self.output_dir = output_dir or "output"
        os.makedirs(self.output_dir, exist_ok=True)

    def scan_signatures(self) -> List[Dict[str, Any]]:
        """Scan file for embedded signatures."""
        try:
            with open(self.filepath, "rb") as f:
                content = f.read()
        except Exception as e:
            return []

        findings = []
        for name, (sig, ext) in self.SIGNATURES.items():
            start = 0
            while True:
                idx = content.find(sig, start)
                if idx == -1:
                    break
                
                # Check for WAV specifically (must have "WAVE" at offset + 8)
                if name == 'WAV Audio':
                    if idx + 12 >= len(content) or content[idx+8:idx+12] != b'WAVE':
                        start = idx + 1
                        continue

                # Don't flag main file signature at offset 0
                if idx > 0:
                    findings.append({
                        "name": name,
                        "signature_hex": sig.hex(),
                        "offset": idx,
                        "extension": ext
                    })
                start = idx + 1
        return findings

    def extract_embedded_files(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Extract found embedded files."""
        extracted = []
        try:
            with open(self.filepath, "rb") as f:
                content = f.read()
        except:
            return []

        # Sort findings by offset to estimate sizes
        sorted_findings = sorted(findings, key=lambda x: x["offset"])
        
        for i, f in enumerate(sorted_findings):
            offset = f["offset"]
            ext = f["extension"]
            name = f["name"]
            
            # Determine end index
            # If there's another signature after it, extract up to that signature
            # Otherwise extract to the end of the file
            end_idx = len(content)
            if i + 1 < len(sorted_findings):
                end_idx = sorted_findings[i+1]["offset"]
            
            file_data = content[offset:end_idx]
            
            # Special case for ZIP: try to parse PK end of central directory to get exact size
            if name == 'ZIP Archive':
                # search for PK\x05\x06 (EOCD signature) in file_data
                eocd_idx = file_data.rfind(b'PK\x05\x06')
                if eocd_idx != -1 and eocd_idx + 22 <= len(file_data):
                    # read comment length
                    comment_len = int.from_bytes(file_data[eocd_idx+20:eocd_idx+22], byteorder='little')
                    zip_len = eocd_idx + 22 + comment_len
                    file_data = file_data[:zip_len]
            
            filename = f"extracted_at_{offset}_{os.path.basename(self.filepath)}{ext}"
            out_path = os.path.join(self.output_dir, filename)
            
            try:
                with open(out_path, "wb") as f_out:
                    f_out.write(file_data)
                
                extracted.append({
                    "name": name,
                    "offset": offset,
                    "size_bytes": len(file_data),
                    "saved_path": out_path
                })
            except Exception as e:
                extracted.append({
                    "name": name,
                    "offset": offset,
                    "error": f"Failed extraction: {str(e)}"
                })
        return extracted

    def detect_polyglot(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Check if file starts with a signature but contains other full files."""
        is_polyglot = False
        details = []
        
        if len(findings) > 0:
            is_polyglot = True
            for f in findings:
                details.append(f"{f['name']} found at offset {f['offset']}")
                
        return {"polyglot": is_polyglot, "details": details}

    def analyze(self) -> Dict[str, Any]:
        """Perform full embedded file analysis."""
        findings = self.scan_signatures()
        extracted = self.extract_embedded_files(findings)
        polyglot = self.detect_polyglot(findings)

        return {
            "findings_count": len(findings),
            "findings": findings,
            "extracted_files": extracted,
            "polyglot_analysis": polyglot
        }
