"""
PNG Analyzer for StegXtract.
Parses PNG chunks manually, verifies CRCs, extracts text chunks, handles dimension verification and brute-forcing.
"""

import os
import zlib
import struct
from typing import Dict, Any, List


class PNGAnalyzer:
    """Manages raw PNG chunk inspection and forensics."""

    STANDARD_CHUNKS = {
        "IHDR", "PLTE", "IDAT", "IEND", "cHRM", "gAMA", "iCCP", "sBIT", "sRGB",
        "bKGD", "hIST", "tRNS", "pHYs", "sPLT", "tIME", "iTXt", "tEXt", "zTXt",
        "eXIf", "cICP", "mDCv", "cLLi", "acTL", "fcTL", "fdAT",
    }

    def __init__(self, filepath: str, output_dir: str = None):
        self.filepath = filepath
        self.output_dir = output_dir

    def parse_chunks(self) -> List[Dict[str, Any]]:
        """Parse all PNG chunks from file."""
        chunks = []
        try:
            with open(self.filepath, "rb") as f:
                header = f.read(8)
                if header != b'\x89PNG\r\n\x1a\n':
                    return [{"error": "Not a valid PNG signature"}]
                
                offset = 8
                while True:
                    length_bytes = f.read(4)
                    if len(length_bytes) < 4:
                        break
                    length = struct.unpack(">I", length_bytes)[0]
                    
                    type_bytes = f.read(4)
                    if len(type_bytes) < 4:
                        break
                    chunk_type = type_bytes.decode('ascii', errors='ignore')
                    
                    chunk_offset = offset
                    data = f.read(length)
                    
                    crc_bytes = f.read(4)
                    if len(crc_bytes) < 4:
                        break
                    crc_stored = struct.unpack(">I", crc_bytes)[0]
                    
                    # Calculate CRC
                    crc_calc = zlib.crc32(type_bytes + data) & 0xffffffff
                    crc_valid = (crc_stored == crc_calc)
                    
                    chunks.append({
                        "type": chunk_type,
                        "offset": chunk_offset,
                        "length": length,
                        "crc_stored": hex(crc_stored),
                        "crc_calculated": hex(crc_calc),
                        "crc_valid": crc_valid,
                        "preview": data[:32].hex()
                    })
                    offset += 12 + length
        except Exception as e:
            chunks.append({"error": f"Failed to parse PNG chunks: {str(e)}"})
        return chunks

    def analyze_ihdr(self, chunks: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Verify parameters inside IHDR chunk."""
        ihdr = None
        for c in chunks:
            if c.get("type") == "IHDR":
                ihdr = c
                break

        if not ihdr:
            return {"error": "IHDR chunk not found"}

        offset = ihdr["offset"]
        try:
            with open(self.filepath, "rb") as f:
                f.seek(offset + 8) # Skip length and chunk type
                chunk_data = f.read(13) # Read IHDR payload
            
            width, height, bit_depth, color_type, compression, filter_method, interlace = struct.unpack(">IIBBBBB", chunk_data)
            
            # Check for standard properties
            color_types = {0: "Grayscale", 2: "RGB", 3: "Palette", 4: "Grayscale+Alpha", 6: "RGBA"}
            
            return {
                "width": width,
                "height": height,
                "bit_depth": bit_depth,
                "color_type": color_types.get(color_type, f"Unknown ({color_type})"),
                "compression_method": compression,
                "filter_method": filter_method,
                "interlace_method": interlace,
                "crc_valid": ihdr["crc_valid"]
            }
        except Exception as e:
            return {"error": f"Failed to parse IHDR payload: {str(e)}"}

    def extract_text_chunks(self, chunks: List[Dict[str, Any]]) -> List[Dict[str, str]]:
        """Decompress and extract tEXt, zTXt, and iTXt metadata strings."""
        text_data = []
        for c in chunks:
            if c.get("type") in ["tEXt", "zTXt", "iTXt"]:
                offset = c["offset"]
                length = c["length"]
                try:
                    with open(self.filepath, "rb") as f:
                        f.seek(offset + 8) # skip len and type
                        data = f.read(length)
                    
                    if c["type"] == "tEXt":
                        # Format: Keyword \0 Text
                        parts = data.split(b'\x00', 1)
                        kw = parts[0].decode('ascii', errors='ignore')
                        val = parts[1].decode('utf-8', errors='ignore') if len(parts) > 1 else ""
                        text_data.append({"chunk": "tEXt", "keyword": kw, "value": val})
                        
                    elif c["type"] == "zTXt":
                        # Format: Keyword \0 CompressionMethod \0 CompressedText
                        parts = data.split(b'\x00', 1)
                        kw = parts[0].decode('ascii', errors='ignore')
                        if len(parts) > 1 and len(parts[1]) > 1:
                            comp_method = parts[1][0]
                            compressed = parts[1][1:]
                            decompressed = zlib.decompress(compressed).decode('utf-8', errors='ignore')
                            text_data.append({"chunk": "zTXt", "keyword": kw, "value": decompressed})
                            
                    elif c["type"] == "iTXt":
                        # Format: Keyword \0 CompressionFlag \0 CompressionMethod \0 Lang \0 Translated \0 Text
                        parts = data.split(b'\x00', 1)
                        kw = parts[0].decode('ascii', errors='ignore')
                        rest = parts[1] if len(parts) > 1 else b""
                        if len(rest) >= 2:
                            comp_flag = rest[0]
                            comp_method = rest[1]
                            # Rest of details
                            sub_parts = rest[2:].split(b'\x00', 2)
                            lang = sub_parts[0].decode('ascii', errors='ignore')
                            trans = sub_parts[1].decode('utf-8', errors='ignore') if len(sub_parts) > 1 else ""
                            txt = sub_parts[2] if len(sub_parts) > 2 else b""
                            
                            if comp_flag == 1:
                                txt = zlib.decompress(txt)
                            
                            val = txt.decode('utf-8', errors='ignore')
                            text_data.append({"chunk": "iTXt", "keyword": kw, "value": val})
                except Exception as e:
                    text_data.append({"chunk": c["type"], "error": f"Failed parsing: {str(e)}"})
        return text_data

    def check_idat_anomalies(self, chunks: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Detect anomalies such as multiple small IDAT chunks or extra IDATs."""
        idats = [c for c in chunks if c.get("type") == "IDAT"]
        if not idats:
            return {"status": "No IDAT chunks found"}

        lengths = [c["length"] for c in idats]
        warnings = []
        
        # In a normal PNG, all IDAT chunks except the last one have the exact same size (typically 65536 or 32768)
        if len(lengths) > 2:
            standard_len = lengths[0]
            for i, l in enumerate(lengths[:-1]):
                if l != standard_len:
                    warnings.append(f"IDAT chunk {i} has abnormal size {l} (expected standard {standard_len})")

        # Also check for empty/short IDATs
        for i, l in enumerate(lengths):
            if l == 0:
                warnings.append(f"IDAT chunk {i} is completely empty (0 bytes)")

        return {
            "idat_chunks_count": len(idats),
            "idat_lengths": lengths,
            "anomalies": warnings
        }

    def brute_force_dimensions(self) -> Dict[str, Any]:
        """Brute-force PNG dimensions by trying combinations to match the IHDR CRC."""
        try:
            with open(self.filepath, "rb") as f:
                f.read(8) # Skip signature
                # Read IHDR details
                len_bytes = f.read(4)
                ihdr_type = f.read(4)
                if ihdr_type != b'IHDR':
                    return {"status": "First chunk is not IHDR"}
                
                ihdr_payload = f.read(13)
                crc_bytes = f.read(4)
                stored_crc = struct.unpack(">I", crc_bytes)[0]
        except Exception as e:
            return {"error": f"Failed reading IHDR bytes: {str(e)}"}

        # Extract parameters: width, height are at start of payload
        width, height, bit_depth, color_type, compression, filter_method, interlace = struct.unpack(">IIBBBBB", ihdr_payload)
        
        # Re-calculate CRC with actual values
        calc_crc = zlib.crc32(ihdr_type + ihdr_payload) & 0xffffffff
        if calc_crc == stored_crc:
            return {"status": "IHDR CRC is valid. No dimension brute-force needed.", "dimensions": (width, height)}

        tail = struct.pack(">BBBBB", bit_depth, color_type, compression, filter_method, interlace)

        def _match(w: int, h: int) -> bool:
            return (zlib.crc32(ihdr_type + struct.pack(">II", w, h) + tail) & 0xffffffff) == stored_crc

        res = None
        # 1) Height only, then width only: the usual CTF trick crops one side.
        for h in range(1, 16385):
            if _match(width, h):
                res = (width, h)
                break
        if res is None:
            for w in range(1, 16385):
                if _match(w, height):
                    res = (w, height)
                    break
        # 2) Both sides up to 4096 (incremental CRC: the width prefix is shared).
        if res is None:
            for w in range(1, 4097):
                prefix = zlib.crc32(ihdr_type + struct.pack(">I", w))
                for h in range(1, 4097):
                    if (zlib.crc32(struct.pack(">I", h) + tail, prefix) & 0xffffffff) == stored_crc:
                        res = (w, h)
                        break
                if res:
                    break

        if res is None:
            return {"status": "Brute-force failed (No matching CRC found)"}

        result = {
            "status": "DIMENSIONS RECOVERED",
            "original_dimensions": (width, height),
            "correct_dimensions": res,
            "stored_crc": hex(stored_crc),
        }
        # Save a copy with the corrected IHDR so the hidden area can be viewed.
        if self.output_dir:
            try:
                with open(self.filepath, "rb") as f:
                    data = bytearray(f.read())
                data[16:24] = struct.pack(">II", *res)
                fixed = os.path.join(self.output_dir, "fixed_dimensions_" + os.path.basename(self.filepath))
                with open(fixed, "wb") as f:
                    f.write(bytes(data))
                result["fixed_file"] = fixed
            except OSError as exc:
                result["fixed_file_error"] = str(exc)
        return result

    def analyze(self) -> Dict[str, Any]:
        """Perform full PNG analysis."""
        chunks = self.parse_chunks()
        if chunks and "error" in chunks[0]:
            return {"error": chunks[0]["error"]}

        ihdr = self.analyze_ihdr(chunks)
        texts = self.extract_text_chunks(chunks)
        idat = self.check_idat_anomalies(chunks)
        bf_dim = self.brute_force_dimensions()

        # Check CRCs
        crc_failures = [c for c in chunks if not c.get("crc_valid", True)]
        non_standard = [
            {"type": c.get("type"), "offset": c.get("offset"), "size": c.get("length")}
            for c in chunks if c.get("type") and c.get("type") not in self.STANDARD_CHUNKS
        ]

        return {
            "chunks_count": len(chunks),
            "chunk_types": [c.get("type") for c in chunks][:200],
            "ihdr": ihdr,
            "metadata_texts": texts,
            "idat_anomalies": idat,
            "crc_errors": crc_failures,
            "non_standard_chunks": non_standard,
            "dimension_brute_force": bf_dim
        }
