"""
JPEG Analyzer for StegXtract.
Parses JPEG markers, comments, quantization tables (DQT), APP markers, thumbnails, and appended data.
"""

import os
from typing import Dict, Any, List

class JPEGAnalyzer:
    """Manages raw JPEG structure inspection and forensics."""

    MARKER_NAMES = {
        0xd8: 'SOI (Start of Image)',
        0xe0: 'APP0 (JFIF Application)',
        0xe1: 'APP1 (EXIF Application)',
        0xe2: 'APP2 (FlashPix/ICC Profile)',
        0xdb: 'DQT (Define Quantization Table)',
        0xc0: 'SOF0 (Start of Frame - Baseline DCT)',
        0xc2: 'SOF2 (Start of Frame - Progressive DCT)',
        0xc4: 'DHT (Define Huffman Table)',
        0xda: 'SOS (Start of Scan)',
        0xfe: 'COM (Comment Extension)',
        0xd9: 'EOI (End of Image)'
    }

    def __init__(self, filepath: str, output_dir: str = "output"):
        self.filepath = filepath
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

    def parse_markers(self) -> List[Dict[str, Any]]:
        """Scan JPEG markers and record offsets."""
        markers = []
        try:
            with open(self.filepath, "rb") as f:
                content = f.read()
        except Exception as e:
            return [{"error": f"Failed to read file: {str(e)}"}]

        idx = 0
        while idx < len(content) - 1:
            if content[idx] == 0xff:
                m_type = content[idx+1]
                if m_type == 0x00 or m_type == 0xff:
                    # Stuffed FF or padding
                    idx += 1
                    continue
                
                desc = self.MARKER_NAMES.get(m_type, f"APP{m_type-0xe0}" if 0xe0 <= m_type <= 0xef else f"Unknown (0xff{m_type:02x})")
                
                # Markers that don't have payload length: SOI (FFD8), EOI (FFD9)
                if m_type in [0xd8, 0xd9]:
                    markers.append({
                        "marker": hex(m_type),
                        "offset": idx,
                        "length": 0,
                        "description": desc
                    })
                    idx += 2
                else:
                    # Read length bytes (2 bytes)
                    if idx + 3 < len(content):
                        length = int.from_bytes(content[idx+2:idx+4], byteorder='big')
                        markers.append({
                            "marker": hex(m_type),
                            "offset": idx,
                            "length": length,
                            "description": desc
                        })
                        idx += 2 + length
                    else:
                        idx += 2
            else:
                idx += 1
        return markers

    def extract_comments(self, markers: List[Dict[str, Any]]) -> List[str]:
        """Extract text from COM markers."""
        comments = []
        try:
            with open(self.filepath, "rb") as f:
                for m in markers:
                    if m.get("marker") == "0xfe": # COM marker
                        f.seek(m["offset"] + 4) # Skip 0xFFFE and 2 length bytes
                        data = f.read(m["length"] - 2)
                        try:
                            comments.append(data.decode('utf-8', errors='ignore'))
                        except:
                            comments.append(data.hex())
        except Exception as e:
            pass
        return comments

    def analyze_quantization_tables(self, markers: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Identify quantization tables (DQT) and dump details."""
        dqts = []
        try:
            with open(self.filepath, "rb") as f:
                for m in markers:
                    if m.get("marker") == "0xdb": # DQT
                        f.seek(m["offset"] + 4)
                        data = f.read(m["length"] - 2)
                        
                        # Loop through tables inside DQT marker (there can be multiple)
                        tbl_idx = 0
                        while tbl_idx < len(data):
                            header = data[tbl_idx]
                            precision = (header >> 4) & 0x0f # 0 = 8-bit, 1 = 16-bit
                            table_id = header & 0x0f
                            
                            elements_len = 64 if precision == 0 else 128
                            table_data = data[tbl_idx + 1 : tbl_idx + 1 + elements_len]
                            
                            dqts.append({
                                "table_id": table_id,
                                "precision": "8-bit" if precision == 0 else "16-bit",
                                "raw_table": table_data.hex(),
                                "first_values": list(table_data[:8])
                            })
                            tbl_idx += 1 + elements_len
        except Exception as e:
            pass
        return dqts

    def extract_thumbnail(self, markers: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Extract JFIF embedded thumbnail from APP0 or APP1."""
        # Simple EXIF thumbnail handler (already covered in metadata_analyzer)
        # Here we check if any APP markers have independent JPEG files inside
        try:
            with open(self.filepath, "rb") as f:
                content = f.read()
                
            # Search for embedded JPEGs (SOI FFD8) after the first main header
            start_idx = 2
            embedded_sois = []
            while True:
                idx = content.find(b'\xff\xd8', start_idx)
                if idx == -1:
                    break
                # Find matching EOI
                eoi_idx = content.find(b'\xff\xd9', idx)
                if eoi_idx != -1:
                    embedded_sois.append((idx, eoi_idx + 2))
                start_idx = idx + 2
                
            if embedded_sois:
                # Select the largest embedded JPEG (likely thumbnail)
                largest = max(embedded_sois, key=lambda x: x[1] - x[0])
                t_data = content[largest[0]:largest[1]]
                
                thumb_path = os.path.join(self.output_dir, f"embedded_jpeg_{os.path.basename(self.filepath)}")
                with open(thumb_path, "wb") as f_out:
                    f_out.write(t_data)
                    
                return {
                    "status": "Embedded JPEG found",
                    "offset": largest[0],
                    "size_bytes": len(t_data),
                    "saved_path": thumb_path
                }
        except:
            pass
        return {"status": "No embedded JPEG found"}

    def analyze(self) -> Dict[str, Any]:
        """Perform full JPEG analysis."""
        markers = self.parse_markers()
        if markers and "error" in markers[0]:
            return {"error": markers[0]["error"]}

        comments = self.extract_comments(markers)
        dqts = self.analyze_quantization_tables(markers)
        thumb = self.extract_thumbnail(markers)

        # Check for data after EOI
        eoi = [m for m in markers if m.get("marker") == "0xd9"]
        has_appended = False
        appended_size = 0
        if eoi:
            eoi_offset = eoi[0]["offset"] + 2
            file_size = os.path.getsize(self.filepath)
            appended_size = file_size - eoi_offset
            has_appended = appended_size > 0

        return {
            "markers_count": len(markers),
            "comments": comments,
            "quantization_tables": dqts,
            "thumbnail": thumb,
            "has_appended_data": has_appended,
            "appended_data_size_bytes": appended_size
        }
