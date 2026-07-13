"""
StegXtract v2.0 — Video Frame Steganography Analyzer
======================================================

Extracts key frames from GIF/MP4/AVI/MKV/WebM video files and runs
per-frame stego analysis. Supports frame differencing to detect
hidden data across frame transitions.

Dependencies: numpy, Pillow (optional: ffmpeg for non-GIF)
"""

import os
import re
import struct
import logging
import hashlib
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from PIL import Image

logger = logging.getLogger("StegXtract.VideoAnalyzer")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

VIDEO_EXTENSIONS = {".gif", ".mp4", ".avi", ".mkv", ".webm", ".mov", ".flv"}

FLAG_PATTERNS = [
    re.compile(rb"flag\{[^\}]+\}", re.IGNORECASE),
    re.compile(rb"ctf\{[^\}]+\}", re.IGNORECASE),
    re.compile(rb"key\{[^\}]+\}", re.IGNORECASE),
    re.compile(rb"secret\{[^\}]+\}", re.IGNORECASE),
    re.compile(rb"FLAG-[\w-]+", re.IGNORECASE),
]


class VideoAnalyzer:
    """Video steganography analysis — frame extraction and per-frame stego detection.

    Parameters
    ----------
    filepath : str
        Path to the video file.
    output_dir : str
        Directory for saving extracted frames and analysis artifacts.
    max_frames : int
        Maximum number of frames to extract and analyze.
    """

    def __init__(self, filepath: str, output_dir: str = "output",
                 max_frames: int = 100) -> None:
        self.filepath: str = os.path.abspath(filepath)
        self.output_dir: str = output_dir
        self.filename: str = os.path.basename(filepath)
        self.ext: str = os.path.splitext(filepath)[1].lower()
        self.max_frames: int = max_frames
        self._raw_bytes: bytes = b""
        self._frames: List[np.ndarray] = []
        os.makedirs(output_dir, exist_ok=True)

    # ------------------------------------------------------------------ #
    #  Main entry point                                                    #
    # ------------------------------------------------------------------ #

    def analyze(self) -> Dict[str, Any]:
        """Run all video stego analysis techniques and return results."""
        results: Dict[str, Any] = {
            "video_info": {},
            "frames_extracted": 0,
            "frame_files": [],
            "frame_differences": [],
            "lsb_frame_analysis": [],
            "inter_frame_stego": {},
            "strings_found": [],
            "flags_found": [],
            "metadata": {},
            "overall_verdict": "CLEAN",
        }

        try:
            with open(self.filepath, "rb") as f:
                self._raw_bytes = f.read()
        except Exception as e:
            results["error"] = f"Cannot read file: {e}"
            return results

        # Step 1: Video info
        results["video_info"] = self._get_video_info()

        # Step 2: Extract frames
        self._frames = self._extract_frames()
        results["frames_extracted"] = len(self._frames)

        # Step 3: Save frames + analyze each
        if self._frames:
            results["frame_files"] = self._save_frames()
            results["lsb_frame_analysis"] = self._analyze_frame_lsb()
            results["frame_differences"] = self._analyze_frame_differences()
            results["inter_frame_stego"] = self._detect_inter_frame_stego()

        # Step 4: Strings and flags in raw bytes
        results["strings_found"] = self._search_strings()
        results["flags_found"] = self._search_flags()

        # Step 5: Metadata
        results["metadata"] = self._extract_metadata()

        # Verdict
        signals = []
        if results["flags_found"]:
            signals.append("FLAGS_FOUND")
        if results.get("inter_frame_stego", {}).get("suspicious"):
            signals.append("INTER_FRAME_ANOMALY")
        for lsb_f in results.get("lsb_frame_analysis", []):
            if isinstance(lsb_f, dict) and lsb_f.get("readable_text"):
                signals.append("FRAME_LSB_PAYLOAD")
                break

        if signals:
            results["overall_verdict"] = f"SUSPICIOUS - {', '.join(signals)}"

        return results

    # ------------------------------------------------------------------ #
    #  Step 1: Video file info                                             #
    # ------------------------------------------------------------------ #

    def _get_video_info(self) -> Dict[str, Any]:
        """Get basic video file information."""
        info: Dict[str, Any] = {
            "filename": self.filename,
            "file_size": len(self._raw_bytes),
            "format": self.ext.lstrip(".").upper(),
        }

        if self.ext == ".gif":
            info.update(self._parse_gif_info())
        else:
            info.update(self._probe_ffmpeg_info())

        return info

    def _parse_gif_info(self) -> Dict[str, Any]:
        """Parse GIF header for dimensions and frame count."""
        info: Dict[str, Any] = {}
        data = self._raw_bytes
        if len(data) < 13:
            return info

        if data[:3] in (b"GIF",):
            info["version"] = data[:6].decode("ascii", errors="replace")
            info["width"] = struct.unpack_from("<H", data, 6)[0]
            info["height"] = struct.unpack_from("<H", data, 8)[0]
            packed = data[10]
            info["has_global_color_table"] = bool(packed & 0x80)
            info["color_resolution"] = ((packed >> 4) & 0x07) + 1

            # Count frames (image descriptors start with 0x2C)
            frame_count = 0
            pos = 13
            while pos < len(data):
                if data[pos:pos+1] == b"\x2C":
                    frame_count += 1
                    pos += 10  # Skip image descriptor header
                    # Skip image data blocks
                    if pos < len(data):
                        lzw_min = data[pos]
                        pos += 1
                        while pos < len(data):
                            block_size = data[pos]
                            pos += 1
                            if block_size == 0:
                                break
                            pos += block_size
                elif data[pos:pos+1] == b"\x21":
                    # Extension block
                    pos += 2  # Skip extension label
                    if pos < len(data):
                        while pos < len(data):
                            block_size = data[pos]
                            pos += 1
                            if block_size == 0:
                                break
                            pos += block_size
                elif data[pos:pos+1] == b"\x3B":
                    break  # Trailer
                else:
                    pos += 1

            info["frame_count"] = frame_count

        return info

    def _probe_ffmpeg_info(self) -> Dict[str, Any]:
        """Use ffprobe/ffmpeg to get video info."""
        info: Dict[str, Any] = {}
        try:
            cmd = ["ffprobe", "-v", "quiet", "-print_format", "json",
                   "-show_streams", "-show_format", self.filepath]
            result = subprocess.run(cmd, capture_output=True, timeout=15, text=True)
            if result.returncode == 0:
                import json
                data = json.loads(result.stdout)
                fmt = data.get("format", {})
                info["duration"] = fmt.get("duration", "unknown")
                info["format_name"] = fmt.get("format_name", "unknown")
                for stream in data.get("streams", []):
                    if stream.get("codec_type") == "video":
                        info["width"] = stream.get("width", 0)
                        info["height"] = stream.get("height", 0)
                        info["codec"] = stream.get("codec_name", "unknown")
                        info["fps"] = stream.get("r_frame_rate", "unknown")
                        info["frame_count"] = int(stream.get("nb_frames", 0))
                        break
        except Exception as e:
            logger.debug("ffprobe failed: %s", e)
        return info

    # ------------------------------------------------------------------ #
    #  Step 2: Frame extraction                                            #
    # ------------------------------------------------------------------ #

    def _extract_frames(self) -> List[np.ndarray]:
        """Extract frames from video file."""
        if self.ext == ".gif":
            return self._extract_gif_frames()
        else:
            return self._extract_ffmpeg_frames()

    def _extract_gif_frames(self) -> List[np.ndarray]:
        """Extract frames from animated GIF using Pillow."""
        frames = []
        try:
            with Image.open(self.filepath) as img:
                n_frames = getattr(img, "n_frames", 1)
                for i in range(min(n_frames, self.max_frames)):
                    img.seek(i)
                    frame = img.convert("RGB")
                    frames.append(np.array(frame))
        except Exception as e:
            logger.debug("GIF frame extraction failed: %s", e)
        return frames

    def _extract_ffmpeg_frames(self) -> List[np.ndarray]:
        """Extract frames from video using ffmpeg."""
        frames = []
        try:
            tmpdir = os.path.join(self.output_dir, "_video_frames_tmp")
            os.makedirs(tmpdir, exist_ok=True)

            # Extract up to max_frames
            cmd = [
                "ffmpeg", "-y", "-i", self.filepath,
                "-vf", f"select=not(mod(n\\,5))",  # Every 5th frame
                "-vsync", "vfr",
                "-frames:v", str(self.max_frames),
                os.path.join(tmpdir, "frame_%04d.png"),
            ]
            subprocess.run(cmd, capture_output=True, timeout=60)

            # Load frames
            for fname in sorted(os.listdir(tmpdir)):
                if fname.endswith(".png"):
                    fpath = os.path.join(tmpdir, fname)
                    with Image.open(fpath) as img:
                        frames.append(np.array(img.convert("RGB")))
                    if len(frames) >= self.max_frames:
                        break

            # Cleanup
            for fname in os.listdir(tmpdir):
                try:
                    os.remove(os.path.join(tmpdir, fname))
                except OSError:
                    pass
            try:
                os.rmdir(tmpdir)
            except OSError:
                pass

        except Exception as e:
            logger.debug("ffmpeg frame extraction failed: %s", e)
        return frames

    # ------------------------------------------------------------------ #
    #  Step 3: Save frames                                                 #
    # ------------------------------------------------------------------ #

    def _save_frames(self) -> List[str]:
        """Save extracted frames as PNG files."""
        files = []
        frames_dir = os.path.join(self.output_dir, "frames")
        os.makedirs(frames_dir, exist_ok=True)

        for i, frame in enumerate(self._frames):
            path = os.path.join(frames_dir, f"frame_{i:04d}.png")
            try:
                Image.fromarray(frame).save(path)
                files.append(path)
            except Exception as e:
                logger.debug("Failed to save frame %d: %s", i, e)
        return files

    # ------------------------------------------------------------------ #
    #  Step 4: Per-frame LSB analysis                                      #
    # ------------------------------------------------------------------ #

    def _analyze_frame_lsb(self) -> List[Dict[str, Any]]:
        """Quick LSB check on each frame — looks for readable text in bit 0."""
        results = []

        for i, frame in enumerate(self._frames[:20]):  # Limit to first 20 frames
            frame_result: Dict[str, Any] = {
                "frame_index": i,
                "readable_text": "",
                "lsb_entropy": 0.0,
            }

            # Extract LSB from red channel
            if frame.ndim == 3:
                red = frame[:, :, 0]
            else:
                red = frame

            lsb_bits = (red.ravel() & 1).astype(np.uint8)
            n_bytes = len(lsb_bits) // 8
            if n_bytes < 4:
                results.append(frame_result)
                continue

            # Pack to bytes
            bit_matrix = lsb_bits[:n_bytes * 8].reshape(n_bytes, 8)
            weights = np.array([128, 64, 32, 16, 8, 4, 2, 1], dtype=np.uint8)
            byte_values = np.sum(bit_matrix * weights, axis=1).astype(np.uint8)
            raw = byte_values.tobytes()

            # Calculate entropy
            if len(raw) > 0:
                counts = np.bincount(byte_values, minlength=256)
                probs = counts[counts > 0] / counts.sum()
                frame_result["lsb_entropy"] = float(-np.sum(probs * np.log2(probs)))

            # Check for readable text
            null_idx = raw.find(b"\x00")
            candidate = raw[:null_idx] if 4 < null_idx < 512 else raw[:256]
            text = candidate.decode("utf-8", errors="replace")
            printable_ratio = sum(1 for c in text if c.isprintable()) / max(len(text), 1)
            if printable_ratio > 0.7 and len(text.strip()) > 4:
                frame_result["readable_text"] = text.strip()[:200]

            # Check for flags
            for pattern in FLAG_PATTERNS:
                for match in pattern.finditer(raw[:1024]):
                    frame_result["readable_text"] = match.group().decode("utf-8", errors="replace")
                    break

            results.append(frame_result)

        return results

    # ------------------------------------------------------------------ #
    #  Step 5: Frame difference analysis                                   #
    # ------------------------------------------------------------------ #

    def _analyze_frame_differences(self) -> List[Dict[str, Any]]:
        """Compute pixel differences between consecutive frames."""
        diffs = []
        if len(self._frames) < 2:
            return diffs

        for i in range(min(len(self._frames) - 1, 30)):
            f1 = self._frames[i].astype(np.float64)
            f2 = self._frames[i + 1].astype(np.float64)

            # Handle different sized frames
            if f1.shape != f2.shape:
                diffs.append({
                    "frames": f"{i}->{i+1}",
                    "error": "Frame size mismatch",
                })
                continue

            diff = np.abs(f2 - f1)
            mean_diff = float(np.mean(diff))
            max_diff = float(np.max(diff))
            changed_pixels = int(np.sum(np.any(diff > 0, axis=-1) if diff.ndim == 3 else diff > 0))
            total_pixels = f1.shape[0] * f1.shape[1]

            # LSB-only changes (suspicious — exactly 1-bit differences)
            lsb_only_changes = int(np.sum(np.all(diff <= 1, axis=-1) if diff.ndim == 3
                                          else diff <= 1) - np.sum(np.all(diff == 0, axis=-1)
                                          if diff.ndim == 3 else diff == 0))

            diffs.append({
                "frames": f"{i}->{i+1}",
                "mean_diff": round(mean_diff, 4),
                "max_diff": max_diff,
                "changed_pixels": changed_pixels,
                "total_pixels": total_pixels,
                "change_ratio": round(changed_pixels / max(total_pixels, 1), 4),
                "lsb_only_changes": lsb_only_changes,
                "suspicious_lsb": lsb_only_changes > total_pixels * 0.01,
            })

        return diffs

    # ------------------------------------------------------------------ #
    #  Step 6: Inter-frame steganography detection                         #
    # ------------------------------------------------------------------ #

    def _detect_inter_frame_stego(self) -> Dict[str, Any]:
        """Detect steganography hidden across frame transitions."""
        result: Dict[str, Any] = {
            "suspicious": False,
            "technique": "",
            "details": "",
        }

        if len(self._frames) < 3:
            return result

        # Check for frames with ONLY LSB changes (sign of frame-based stego)
        lsb_only_frames = 0
        total_transitions = min(len(self._frames) - 1, 30)

        for i in range(total_transitions):
            f1 = self._frames[i].astype(np.int16)
            f2 = self._frames[i + 1].astype(np.int16)
            if f1.shape != f2.shape:
                continue

            diff = np.abs(f2 - f1)
            max_per_pixel = np.max(diff.reshape(-1, diff.shape[-1]) if diff.ndim == 3
                                    else diff.reshape(-1, 1), axis=-1)

            # If ALL changes are exactly 0 or 1 — classic LSB stego between frames
            if np.all(max_per_pixel <= 1) and np.any(max_per_pixel == 1):
                lsb_only_frames += 1

        if lsb_only_frames > total_transitions * 0.3:
            result["suspicious"] = True
            result["technique"] = "Inter-frame LSB embedding"
            result["details"] = (
                f"{lsb_only_frames}/{total_transitions} frame transitions have "
                f"LSB-only changes (max pixel diff = 1). This is a strong indicator "
                f"of data hidden across video frames."
            )

        # Check for duplicate frames (data hidden in frame ordering)
        frame_hashes = []
        for frame in self._frames[:50]:
            h = hashlib.md5(frame.tobytes()).hexdigest()
            frame_hashes.append(h)

        unique = len(set(frame_hashes))
        if unique < len(frame_hashes) * 0.5:
            result["suspicious"] = True
            dup_info = f"{len(frame_hashes) - unique} duplicate frames detected"
            result["details"] += f" | {dup_info}" if result["details"] else dup_info
            result["technique"] += " + Frame duplication" if result["technique"] else "Frame duplication"

        return result

    # ------------------------------------------------------------------ #
    #  Strings and flags                                                   #
    # ------------------------------------------------------------------ #

    def _search_strings(self) -> List[str]:
        """Search for interesting strings in raw video bytes."""
        found = []
        for match in re.finditer(rb"[\x20-\x7E]{8,}", self._raw_bytes):
            s = match.group().decode("ascii", errors="ignore")
            if any(skip in s.lower() for skip in ("riff", "mdat", "moov", "ftyp")):
                continue
            found.append(s)
            if len(found) >= 50:
                break
        return found

    def _search_flags(self) -> List[str]:
        """Search for CTF flag patterns in raw bytes."""
        flags = []
        for pattern in FLAG_PATTERNS:
            for match in pattern.finditer(self._raw_bytes):
                flag = match.group().decode("utf-8", errors="replace")
                if flag not in flags:
                    flags.append(flag)
        return flags

    # ------------------------------------------------------------------ #
    #  Metadata                                                            #
    # ------------------------------------------------------------------ #

    def _extract_metadata(self) -> Dict[str, Any]:
        """Extract metadata from video file."""
        meta: Dict[str, Any] = {}

        # Try exiftool
        try:
            result = subprocess.run(
                ["exiftool", "-json", self.filepath],
                capture_output=True, timeout=10, text=True
            )
            if result.returncode == 0:
                import json
                data = json.loads(result.stdout)
                if data and isinstance(data, list):
                    meta["exiftool"] = data[0]
        except Exception:
            pass

        # Raw comment search in file header
        header = self._raw_bytes[:4096]
        comments = re.findall(rb"[\x20-\x7E]{10,}", header)
        meta["header_strings"] = [c.decode("ascii") for c in comments[:10]]

        return meta
