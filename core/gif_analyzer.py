"""
GIF Analyzer for StegXtract.
Parses GIF frames, extracts comment blocks, analyzes frame delays, and inspects application extensions.
"""

import os
from PIL import Image, ImageSequence
from typing import Dict, Any, List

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

    def analyze(self) -> Dict[str, Any]:
        """Perform full GIF analysis."""
        header = self.parse_header()
        if "error" in header:
            return {"error": header["error"]}

        frames = self.extract_frames()
        delays = self.analyze_frame_delays()
        comments = self.extract_comments()
        apps = self.extract_app_extensions()

        return {
            "header": header,
            "frames_count": len(frames),
            "frame_paths": frames[:10], # Report paths of first 10 frames
            "delays": delays,
            "comments": comments,
            "application_extensions": apps
        }
