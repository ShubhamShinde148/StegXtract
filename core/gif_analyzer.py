"""
GIF Analyzer for StegXtract.
Parses GIF frames, extracts comment blocks, analyzes frame delays, and inspects application extensions.
"""

import os
import math
from PIL import Image, ImageSequence
from typing import Dict, Any, List, Tuple

try:
    import numpy as np
    _HAS_NP = True
except ImportError:
    _HAS_NP = False

class GIFAnalyzer:
    """Manages raw GIF structural analysis and multi-frame forensics."""

    def __init__(self, filepath: str, output_dir: str = "output"):
        self.filepath = filepath
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

    def parse_header(self) -> Dict[str, Any]:
        """Read standard GIF header details."""
        try:
            with open(self.filepath, "rb") as f:
                header = f.read(6)
            if header not in [b'GIF87a', b'GIF89a']:
                return {"error": "Not a valid GIF signature"}
            return {"version": header.decode('ascii')}
        except Exception as e:
            return {"error": str(e)}

    def extract_frames(self) -> List[str]:
        """Extract and save frames from animated GIF."""
        frame_paths = []
        try:
            img = Image.open(self.filepath)
            for i, frame in enumerate(ImageSequence.Iterator(img)):
                f_img = frame.convert("RGB")
                filename = f"frame_{i:03d}_{os.path.basename(self.filepath)}.png"
                path = os.path.join(self.output_dir, filename)
                f_img.save(path)
                frame_paths.append(path)
        except Exception as e:
            pass
        return frame_paths

    def analyze_frame_delays(self) -> Dict[str, Any]:
        """Inspect frame timing properties (detects stego-encoded delays)."""
        delays = []
        try:
            img = Image.open(self.filepath)
            for frame in ImageSequence.Iterator(img):
                # duration is in milliseconds
                duration = frame.info.get("duration", 0)
                delays.append(duration)
        except Exception as e:
            pass

        # Search for binary hidden in delays: e.g. alternate 10ms and 20ms
        binary_str = ""
        unique_delays = list(set(delays))
        if len(unique_delays) == 2 and len(delays) >= 8:
            low = min(unique_delays)
            # Map low delay to 0, high to 1
            bits = [0 if d == low else 1 for d in delays]
            binary_str = "".join(str(b) for b in bits)

        return {
            "delays_ms": delays,
            "unique_delays_count": len(unique_delays),
            "delays_encoded_binary": binary_str
        }

    def extract_comments(self) -> List[str]:
        """Search raw bytes for GIF comment extensions (0x21 0xFE)."""
        comments = []
        try:
            with open(self.filepath, "rb") as f:
                content = f.read()
        except:
            return []

        idx = 0
        while True:
            # Look for 0x21 0xFE (Extension block, Comment type)
            idx = content.find(b'\x21\xfe', idx)
            if idx == -1:
                break
            
            # Read comment block size
            block_idx = idx + 2
            comment_bytes = b""
            while block_idx < len(content):
                block_size = content[block_idx]
                if block_size == 0:
                    break # end of block
                if block_idx + 1 + block_size <= len(content):
                    comment_bytes += content[block_idx+1 : block_idx+1+block_size]
                block_idx += 1 + block_size
                
            if comment_bytes:
                try:
                    comments.append(comment_bytes.decode('utf-8', errors='ignore'))
                except:
                    comments.append(comment_bytes.hex())
            idx += 2
        return comments

    def extract_app_extensions(self) -> List[Dict[str, Any]]:
        """Extract application extension blocks (0x21 0xFF)."""
        extensions = []
        try:
            with open(self.filepath, "rb") as f:
                content = f.read()
        except:
            return []

        idx = 0
        while True:
            # Look for 0x21 0xFF (Extension block, Application type)
            idx = content.find(b'\x21\xff', idx)
            if idx == -1:
                break
            
            # Application identifier size is always 11 bytes (8 identifier, 3 authentication)
            if idx + 14 < len(content):
                block_size = content[idx+2]
                if block_size == 11:
                    app_id = content[idx+3:idx+11].decode('ascii', errors='ignore')
                    app_auth = content[idx+11:idx+14].hex()
                    
                    # Read application sub-blocks
                    sub_idx = idx + 14
                    payload = b""
                    while sub_idx < len(content):
                        sub_size = content[sub_idx]
                        if sub_size == 0:
                            break
                        if sub_idx + 1 + sub_size <= len(content):
                            payload += content[sub_idx+1 : sub_idx+1+sub_size]
                        sub_idx += 1 + sub_size
                        
                    extensions.append({
                        "offset": idx,
                        "app_identifier": app_id,
                        "app_authentication": app_auth,
                        "payload_preview_hex": payload[:128].hex()
                    })
            idx += 2
        return extensions

    def _detect_palette_duplicates(self) -> Dict[str, Any]:
        """Check for duplicate or near-duplicate colors in the GIF palette.

        Duplicate palette entries are a classic stego indicator — they allow
        visually identical pixels to carry different index values (hidden data).
        """
        result: Dict[str, Any] = {
            "has_palette": False,
            "palette_size": 0,
            "exact_duplicates": [],
            "near_duplicates": [],
            "suspicious": False,
        }
        try:
            img = Image.open(self.filepath)
            if img.mode != "P":
                return result

            palette = img.getpalette()
            if not palette:
                return result

            # palette is a flat list [R,G,B, R,G,B, ...]
            colors = [(palette[i], palette[i+1], palette[i+2]) for i in range(0, len(palette), 3)]
            result["has_palette"] = True
            result["palette_size"] = len(colors)

            # Exact duplicates
            seen = {}
            for i, c in enumerate(colors):
                if c in seen:
                    result["exact_duplicates"].append({
                        "index_a": seen[c], "index_b": i,
                        "color": f"#{c[0]:02x}{c[1]:02x}{c[2]:02x}",
                    })
                else:
                    seen[c] = i

            # Near-duplicates (distance < 3 in RGB space)
            for i in range(len(colors)):
                for j in range(i + 1, min(i + 20, len(colors))):  # Check nearby entries
                    dr = colors[i][0] - colors[j][0]
                    dg = colors[i][1] - colors[j][1]
                    db = colors[i][2] - colors[j][2]
                    dist = math.sqrt(dr*dr + dg*dg + db*db)
                    if 0 < dist < 3:
                        result["near_duplicates"].append({
                            "index_a": i, "index_b": j,
                            "distance": round(dist, 2),
                        })

            if result["exact_duplicates"] or len(result["near_duplicates"]) > 3:
                result["suspicious"] = True

        except Exception:
            pass
        return result

    def _analyze_palette_ordering(self) -> Dict[str, Any]:
        """Analyze if palette ordering is natural or shuffled.

        Natural palettes cluster similar colors together. Stego tools often
        shuffle palette ordering to embed data in pixel index assignments.
        """
        result: Dict[str, Any] = {
            "has_palette": False,
            "ordering": "unknown",
            "avg_consecutive_distance": 0.0,
            "avg_nearest_neighbor_distance": 0.0,
            "shuffled_indicator": False,
        }
        try:
            img = Image.open(self.filepath)
            if img.mode != "P":
                return result

            palette = img.getpalette()
            if not palette:
                return result

            colors = [(palette[i], palette[i+1], palette[i+2]) for i in range(0, len(palette), 3)]
            if len(colors) < 4:
                return result

            result["has_palette"] = True

            # Average distance between consecutive palette entries
            consec_dists = []
            for i in range(len(colors) - 1):
                dr = colors[i][0] - colors[i+1][0]
                dg = colors[i][1] - colors[i+1][1]
                db = colors[i][2] - colors[i+1][2]
                consec_dists.append(math.sqrt(dr*dr + dg*dg + db*db))

            avg_consec = sum(consec_dists) / max(len(consec_dists), 1)
            result["avg_consecutive_distance"] = round(avg_consec, 2)

            # Average nearest-neighbor distance
            nn_dists = []
            for i in range(min(len(colors), 64)):  # Sample first 64
                min_dist = float('inf')
                for j in range(len(colors)):
                    if i == j:
                        continue
                    dr = colors[i][0] - colors[j][0]
                    dg = colors[i][1] - colors[j][1]
                    db = colors[i][2] - colors[j][2]
                    d = math.sqrt(dr*dr + dg*dg + db*db)
                    if d < min_dist:
                        min_dist = d
                nn_dists.append(min_dist)

            avg_nn = sum(nn_dists) / max(len(nn_dists), 1)
            result["avg_nearest_neighbor_distance"] = round(avg_nn, 2)

            # If consecutive distances >> nearest-neighbor distances,
            # the palette is shuffled (stego indicator)
            if avg_nn > 0 and avg_consec / max(avg_nn, 0.1) > 5:
                result["shuffled_indicator"] = True
                result["ordering"] = "shuffled (possible stego)"
            elif avg_consec < 30:
                result["ordering"] = "clustered (natural)"
            else:
                result["ordering"] = "mixed"

        except Exception:
            pass
        return result

    def analyze(self) -> Dict[str, Any]:
        """Perform full GIF analysis."""
        header = self.parse_header()
        if "error" in header:
            return {"error": header["error"]}

        frames = self.extract_frames()
        delays = self.analyze_frame_delays()
        comments = self.extract_comments()
        apps = self.extract_app_extensions()
        palette_dupes = self._detect_palette_duplicates()
        palette_order = self._analyze_palette_ordering()

        # Build timing_data for scanner compatibility
        timing_data = {
            "delays_ms": delays.get("delays_ms", []),
            "suspicious": bool(delays.get("delays_encoded_binary")),
            "binary_encoding": delays.get("delays_encoded_binary", ""),
        }

        return {
            "header": header,
            "frame_count": len(frames),
            "frame_paths": frames[:10],
            "timing_data": timing_data,
            "delays": delays,
            "comments": comments,
            "application_extensions": apps,
            "palette_analysis": palette_dupes,
            "palette_ordering": palette_order,
        }
