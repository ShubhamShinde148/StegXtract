"""
StegXtract v2.0 — Audio Steganography Analyzer
================================================

Professional-grade audio stego analysis module for CTF forensics.
Supports WAV, MP3, FLAC, OGG — spectrogram generation, LSB extraction,
DTMF decoding, Morse code detection, phase encoding analysis.

Dependencies: numpy, scipy, matplotlib (optional for spectrograms)
"""

import os
import re
import wave
import struct
import logging
import hashlib
import tempfile
import subprocess
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

logger = logging.getLogger("StegXtract.AudioAnalyzer")

# Optional imports — graceful degradation
try:
    from scipy.io import wavfile as scipy_wav
    from scipy.signal import spectrogram as scipy_spectrogram
    _HAS_SCIPY = True
except ImportError:
    _HAS_SCIPY = False

try:
    import matplotlib
    matplotlib.use("Agg")  # Non-interactive backend
    import matplotlib.pyplot as plt
    _HAS_MATPLOTLIB = True
except ImportError:
    _HAS_MATPLOTLIB = False


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

AUDIO_EXTENSIONS = {".wav", ".mp3", ".flac", ".ogg", ".aiff", ".aac", ".wma", ".m4a"}

FLAG_PATTERNS = [
    re.compile(rb"flag\{[^\}]+\}", re.IGNORECASE),
    re.compile(rb"ctf\{[^\}]+\}", re.IGNORECASE),
    re.compile(rb"key\{[^\}]+\}", re.IGNORECASE),
    re.compile(rb"secret\{[^\}]+\}", re.IGNORECASE),
    re.compile(rb"FLAG-[\w-]+", re.IGNORECASE),
]

MORSE_CODE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E",
    "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J",
    "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O",
    ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
    "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y",
    "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6",
    "--...": "7", "---..": "8", "----.": "9",
    ".-.-.-": ".", "--..--": ",", "..--..": "?", "-.-.--": "!",
}

# DTMF frequency table (row_freq, col_freq) -> digit
DTMF_FREQS_ROW = [697, 770, 852, 941]
DTMF_FREQS_COL = [1209, 1336, 1477, 1633]
DTMF_MAP = {
    (697, 1209): "1", (697, 1336): "2", (697, 1477): "3", (697, 1633): "A",
    (770, 1209): "4", (770, 1336): "5", (770, 1477): "6", (770, 1633): "B",
    (852, 1209): "7", (852, 1336): "8", (852, 1477): "9", (852, 1633): "C",
    (941, 1209): "*", (941, 1336): "0", (941, 1477): "#", (941, 1633): "D",
}


class AudioAnalyzer:
    """Comprehensive audio steganography analysis for CTF forensics.

    Parameters
    ----------
    filepath : str
        Path to the audio file.
    output_dir : str
        Directory for saving spectrograms and extracted data.
    """

    def __init__(self, filepath: str, output_dir: str = "output") -> None:
        self.filepath: str = os.path.abspath(filepath)
        self.output_dir: str = output_dir
        self.filename: str = os.path.basename(filepath)
        self.ext: str = os.path.splitext(filepath)[1].lower()
        self._raw_bytes: bytes = b""
        self._samples: Optional[np.ndarray] = None
        self._sample_rate: int = 0
        self._channels: int = 0
        self._bit_depth: int = 0
        self._duration: float = 0.0
        os.makedirs(output_dir, exist_ok=True)

    # ------------------------------------------------------------------ #
    #  Main entry point                                                    #
    # ------------------------------------------------------------------ #

    def analyze(self) -> Dict[str, Any]:
        """Run all audio stego analysis techniques and return results."""
        results: Dict[str, Any] = {
            "audio_info": {},
            "spectrogram_files": [],
            "lsb_extraction": {},
            "dtmf_decoded": "",
            "strings_found": [],
            "flags_found": [],
            "morse_decoded": "",
            "phase_analysis": {},
            "metadata": {},
            "overall_verdict": "CLEAN",
        }

        try:
            with open(self.filepath, "rb") as f:
                self._raw_bytes = f.read()
        except Exception as e:
            results["error"] = f"Cannot read file: {e}"
            return results

        # Step 1: Audio info + load samples
        results["audio_info"] = self._get_audio_info()

        # Step 2: Metadata
        results["metadata"] = self._extract_metadata()

        # Step 3: Strings & flags in raw bytes
        results["strings_found"] = self._search_strings()
        results["flags_found"] = self._search_flags()

        # Step 4: Spectrogram (if matplotlib + scipy available)
        if self._samples is not None:
            results["spectrogram_files"] = self._generate_spectrograms()

            # Step 5: LSB extraction
            results["lsb_extraction"] = self._extract_lsb()

            # Step 6: DTMF detection
            results["dtmf_decoded"] = self._detect_dtmf()

            # Step 7: Morse code detection
            results["morse_decoded"] = self._detect_morse()

            # Step 8: Phase encoding detection
            results["phase_analysis"] = self._detect_phase_encoding()

        # Verdict
        signals = []
        if results["flags_found"]:
            signals.append("FLAGS_FOUND")
        if results["dtmf_decoded"]:
            signals.append("DTMF_DETECTED")
        if results["morse_decoded"]:
            signals.append("MORSE_DETECTED")
        lsb_r = results.get("lsb_extraction", {})
        if isinstance(lsb_r, dict) and lsb_r.get("readable_text"):
            signals.append("LSB_PAYLOAD")
        phase_r = results.get("phase_analysis", {})
        if isinstance(phase_r, dict) and phase_r.get("suspicious"):
            signals.append("PHASE_ANOMALY")

        if signals:
            results["overall_verdict"] = f"SUSPICIOUS - {', '.join(signals)}"

        return results

    # ------------------------------------------------------------------ #
    #  Step 1: Audio file info & sample loading                            #
    # ------------------------------------------------------------------ #

    def _get_audio_info(self) -> Dict[str, Any]:
        """Extract audio file info and load samples into numpy array."""
        info: Dict[str, Any] = {
            "filename": self.filename,
            "file_size": len(self._raw_bytes),
            "format": self.ext.lstrip(".").upper(),
            "sample_rate": 0,
            "channels": 0,
            "bit_depth": 0,
            "duration_seconds": 0.0,
            "total_samples": 0,
        }

        loaded = False

        # Try WAV with stdlib wave module first
        if self.ext in (".wav",):
            loaded = self._load_wav(info)

        # Try scipy for WAV/other formats
        if not loaded and _HAS_SCIPY and self.ext in (".wav",):
            try:
                rate, data = scipy_wav.read(self.filepath)
                self._sample_rate = rate
                if data.ndim == 1:
                    self._samples = data.astype(np.float64)
                    self._channels = 1
                else:
                    self._samples = data.astype(np.float64)
                    self._channels = data.shape[1]
                self._bit_depth = data.dtype.itemsize * 8
                self._duration = len(data) / rate
                info.update({
                    "sample_rate": rate,
                    "channels": self._channels,
                    "bit_depth": self._bit_depth,
                    "duration_seconds": round(self._duration, 3),
                    "total_samples": len(data),
                })
                loaded = True
            except Exception as e:
                logger.debug("scipy WAV load failed: %s", e)

        # For non-WAV: try ffmpeg conversion
        if not loaded and self.ext in (".mp3", ".flac", ".ogg", ".aiff", ".aac", ".m4a"):
            loaded = self._convert_and_load(info)

        if not loaded:
            info["error"] = "Could not load audio samples - analysis limited to raw bytes"

        return info

    def _load_wav(self, info: Dict) -> bool:
        """Load WAV file using stdlib wave module."""
        try:
            with wave.open(self.filepath, "rb") as wf:
                self._channels = wf.getnchannels()
                self._sample_rate = wf.getframerate()
                self._bit_depth = wf.getsampwidth() * 8
                n_frames = wf.getnframes()
                self._duration = n_frames / self._sample_rate

                raw = wf.readframes(n_frames)
                bps = wf.getsampwidth()

                if bps == 1:
                    samples = np.frombuffer(raw, dtype=np.uint8).astype(np.float64) - 128
                elif bps == 2:
                    samples = np.frombuffer(raw, dtype=np.int16).astype(np.float64)
                elif bps == 3:
                    # 24-bit: unpack manually
                    n_samples = len(raw) // 3
                    samples = np.zeros(n_samples, dtype=np.float64)
                    for i in range(n_samples):
                        b = raw[i*3:(i+1)*3]
                        val = int.from_bytes(b, byteorder="little", signed=True)
                        samples[i] = val
                elif bps == 4:
                    samples = np.frombuffer(raw, dtype=np.int32).astype(np.float64)
                else:
                    return False

                if self._channels > 1:
                    self._samples = samples.reshape(-1, self._channels)
                else:
                    self._samples = samples

                info.update({
                    "sample_rate": self._sample_rate,
                    "channels": self._channels,
                    "bit_depth": self._bit_depth,
                    "duration_seconds": round(self._duration, 3),
                    "total_samples": n_frames,
                })
                return True
        except Exception as e:
            logger.debug("WAV load failed: %s", e)
            return False

    def _convert_and_load(self, info: Dict) -> bool:
        """Convert non-WAV audio to WAV using ffmpeg, then load."""
        for converter in ("ffmpeg", "sox"):
            if not self._tool_available(converter):
                continue
            try:
                tmp_wav = os.path.join(self.output_dir, "_temp_converted.wav")
                if converter == "ffmpeg":
                    cmd = ["ffmpeg", "-y", "-i", self.filepath, "-acodec", "pcm_s16le",
                           "-ar", "44100", "-ac", "1", tmp_wav]
                else:
                    cmd = ["sox", self.filepath, "-r", "44100", "-c", "1", "-b", "16", tmp_wav]

                subprocess.run(cmd, capture_output=True, timeout=30)
                if os.path.isfile(tmp_wav) and os.path.getsize(tmp_wav) > 44:
                    result = self._load_wav(info)
                    # Re-read from converted file
                    if not result and _HAS_SCIPY:
                        rate, data = scipy_wav.read(tmp_wav)
                        self._sample_rate = rate
                        self._samples = data.astype(np.float64)
                        self._channels = 1 if data.ndim == 1 else data.shape[1]
                        self._bit_depth = data.dtype.itemsize * 8
                        self._duration = len(data) / rate
                        info.update({
                            "sample_rate": rate,
                            "channels": self._channels,
                            "bit_depth": self._bit_depth,
                            "duration_seconds": round(self._duration, 3),
                            "total_samples": len(data),
                            "converted_from": self.ext,
                        })
                        result = True
                    try:
                        os.remove(tmp_wav)
                    except OSError:
                        pass
                    return result
            except Exception as e:
                logger.debug("%s conversion failed: %s", converter, e)
        return False

    @staticmethod
    def _tool_available(name: str) -> bool:
        """Check if a CLI tool is available on PATH."""
        try:
            subprocess.run([name, "--version"], capture_output=True, timeout=5)
            return True
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return False

    # ------------------------------------------------------------------ #
    #  Step 2: Metadata extraction                                         #
    # ------------------------------------------------------------------ #

    def _extract_metadata(self) -> Dict[str, Any]:
        """Extract metadata from audio file (RIFF INFO, ID3 tags)."""
        meta: Dict[str, Any] = {}

        # WAV RIFF INFO chunks
        if self.ext == ".wav":
            meta["riff_info"] = self._parse_riff_info()

        # MP3 ID3 tags (basic v1 parser)
        if self.ext == ".mp3":
            meta["id3"] = self._parse_id3v1()

        # Generic: check for text in file header/footer
        header_text = self._raw_bytes[:512]
        footer_text = self._raw_bytes[-512:]
        meta["header_strings"] = self._extract_printable(header_text)
        meta["footer_strings"] = self._extract_printable(footer_text)

        return meta

    def _parse_riff_info(self) -> Dict[str, str]:
        """Parse RIFF INFO chunks from WAV file."""
        info_chunks: Dict[str, str] = {}
        data = self._raw_bytes
        idx = data.find(b"INFO")
        if idx == -1:
            return info_chunks

        pos = idx + 4
        while pos < len(data) - 8:
            chunk_id = data[pos:pos+4]
            if not chunk_id.isalpha():
                break
            chunk_size = struct.unpack_from("<I", data, pos + 4)[0]
            chunk_data = data[pos+8:pos+8+chunk_size].rstrip(b"\x00")
            try:
                info_chunks[chunk_id.decode("ascii")] = chunk_data.decode("utf-8", errors="replace")
            except Exception:
                pass
            pos += 8 + chunk_size
            if chunk_size % 2:
                pos += 1  # pad byte
        return info_chunks

    def _parse_id3v1(self) -> Dict[str, str]:
        """Parse ID3v1 tag from last 128 bytes of MP3."""
        tags: Dict[str, str] = {}
        if len(self._raw_bytes) < 128:
            return tags
        tail = self._raw_bytes[-128:]
        if tail[:3] != b"TAG":
            return tags
        tags["title"] = tail[3:33].rstrip(b"\x00").decode("utf-8", errors="replace").strip()
        tags["artist"] = tail[33:63].rstrip(b"\x00").decode("utf-8", errors="replace").strip()
        tags["album"] = tail[63:93].rstrip(b"\x00").decode("utf-8", errors="replace").strip()
        tags["year"] = tail[93:97].rstrip(b"\x00").decode("utf-8", errors="replace").strip()
        tags["comment"] = tail[97:127].rstrip(b"\x00").decode("utf-8", errors="replace").strip()
        return {k: v for k, v in tags.items() if v}

    @staticmethod
    def _extract_printable(data: bytes) -> List[str]:
        """Extract printable ASCII strings >= 6 chars from raw bytes."""
        strings = re.findall(rb"[\x20-\x7E]{6,}", data)
        return [s.decode("ascii") for s in strings[:20]]

    # ------------------------------------------------------------------ #
    #  Step 3 & 4: String and flag search                                  #
    # ------------------------------------------------------------------ #

    def _search_strings(self) -> List[str]:
        """Search for interesting strings in raw audio bytes."""
        found = []
        for match in re.finditer(rb"[\x20-\x7E]{8,}", self._raw_bytes):
            s = match.group().decode("ascii", errors="ignore")
            # Filter out common audio headers
            if any(skip in s.lower() for skip in ("riff", "wave", "fmt ", "data", "list")):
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
    #  Step 5: Spectrogram generation                                      #
    # ------------------------------------------------------------------ #

    def _generate_spectrograms(self) -> List[str]:
        """Generate spectrogram images — CTF flags often visible as text."""
        if not _HAS_MATPLOTLIB or not _HAS_SCIPY:
            return []
        if self._samples is None or self._sample_rate == 0:
            return []

        files: List[str] = []

        # Get mono channel
        if self._samples.ndim > 1:
            mono = self._samples[:, 0]
        else:
            mono = self._samples

        # Full spectrogram
        try:
            path = self._save_spectrogram(mono, "full_spectrogram",
                                          "Full Frequency Spectrogram", vmin_pct=5)
            if path:
                files.append(path)
        except Exception as e:
            logger.debug("Full spectrogram failed: %s", e)

        # High-frequency spectrogram (above 15kHz — common stego hiding spot)
        if self._sample_rate >= 32000:
            try:
                path = self._save_spectrogram(mono, "highfreq_spectrogram",
                                              "High Frequency (>15kHz) Spectrogram",
                                              fmin=15000, vmin_pct=5)
                if path:
                    files.append(path)
            except Exception as e:
                logger.debug("High-freq spectrogram failed: %s", e)

        # Inverted spectrogram (sometimes reveals hidden text better)
        try:
            path = self._save_spectrogram(mono, "inverted_spectrogram",
                                          "Inverted Spectrogram", cmap="gray_r", vmin_pct=5)
            if path:
                files.append(path)
        except Exception as e:
            logger.debug("Inverted spectrogram failed: %s", e)

        return files

    def _save_spectrogram(self, samples: np.ndarray, name: str, title: str,
                          fmin: int = 0, cmap: str = "inferno",
                          vmin_pct: int = 5) -> Optional[str]:
        """Compute and save a spectrogram image."""
        nperseg = min(4096, len(samples) // 4)
        if nperseg < 256:
            nperseg = 256

        f, t, Sxx = scipy_spectrogram(samples, fs=self._sample_rate,
                                       nperseg=nperseg, noverlap=nperseg // 2)

        # Apply frequency filter
        if fmin > 0:
            mask = f >= fmin
            f = f[mask]
            Sxx = Sxx[mask, :]

        if Sxx.size == 0:
            return None

        # Convert to dB
        Sxx_db = 10 * np.log10(Sxx + 1e-12)

        fig, ax = plt.subplots(1, 1, figsize=(14, 6), dpi=120)
        vmin = np.percentile(Sxx_db, vmin_pct)
        vmax = np.max(Sxx_db)
        ax.pcolormesh(t, f, Sxx_db, shading="gouraud", cmap=cmap,
                      vmin=vmin, vmax=vmax)
        ax.set_ylabel("Frequency [Hz]")
        ax.set_xlabel("Time [sec]")
        ax.set_title(f"StegXtract - {title}")
        plt.colorbar(ax.collections[0], ax=ax, label="Power [dB]")
        plt.tight_layout()

        filepath = os.path.join(self.output_dir, f"{name}.png")
        fig.savefig(filepath, bbox_inches="tight")
        plt.close(fig)
        return filepath

    # ------------------------------------------------------------------ #
    #  Step 6: Audio LSB extraction                                        #
    # ------------------------------------------------------------------ #

    def _extract_lsb(self) -> Dict[str, Any]:
        """Extract LSB data from audio samples (16-bit PCM)."""
        result: Dict[str, Any] = {
            "readable_text": "",
            "raw_bytes_preview": "",
            "bit_count": 0,
            "method": "audio_lsb",
        }

        if self._samples is None:
            return result

        # Get integer samples
        if self._samples.ndim > 1:
            channel = self._samples[:, 0]
        else:
            channel = self._samples

        # Convert to int if float
        if channel.dtype in (np.float32, np.float64):
            max_val = np.max(np.abs(channel))
            if max_val > 0 and max_val <= 1.0:
                int_samples = (channel * 32767).astype(np.int16)
            else:
                int_samples = channel.astype(np.int16)
        else:
            int_samples = channel.astype(np.int16)

        # Extract LSB from each sample
        lsb_bits = (int_samples & 1).astype(np.uint8)
        result["bit_count"] = len(lsb_bits)

        # Pack bits into bytes
        n_bytes = len(lsb_bits) // 8
        if n_bytes == 0:
            return result

        bit_matrix = lsb_bits[:n_bytes * 8].reshape(n_bytes, 8)
        weights = np.array([128, 64, 32, 16, 8, 4, 2, 1], dtype=np.uint8)
        byte_values = np.sum(bit_matrix * weights, axis=1).astype(np.uint8)
        raw_bytes = byte_values.tobytes()

        # Check for length header (first 32 bits = payload size)
        if len(lsb_bits) >= 32:
            header_bits = lsb_bits[:32]
            h_weights = np.array([1 << i for i in range(31, -1, -1)], dtype=np.uint32)
            payload_len = int(np.sum(header_bits.astype(np.uint32) * h_weights))
            if 1 <= payload_len <= n_bytes - 4:
                payload = raw_bytes[4:4 + payload_len]
                text = payload.decode("utf-8", errors="replace")
                printable_ratio = sum(1 for c in text if c.isprintable()) / max(len(text), 1)
                if printable_ratio > 0.7:
                    result["readable_text"] = text[:500]
                    result["method"] = "audio_lsb_with_length_header"
                    result["payload_length"] = payload_len

        # Also try raw extraction (no length header)
        if not result["readable_text"]:
            # Find first null terminator
            null_idx = raw_bytes.find(b"\x00")
            if null_idx > 4:
                candidate = raw_bytes[:null_idx]
            else:
                candidate = raw_bytes[:min(512, len(raw_bytes))]

            text = candidate.decode("utf-8", errors="replace")
            printable_ratio = sum(1 for c in text if c.isprintable()) / max(len(text), 1)
            if printable_ratio > 0.7 and len(text.strip()) > 4:
                result["readable_text"] = text.strip()[:500]

        result["raw_bytes_preview"] = raw_bytes[:64].hex()

        # Check for flags in LSB data
        for pattern in FLAG_PATTERNS:
            for match in pattern.finditer(raw_bytes):
                result["readable_text"] = match.group().decode("utf-8", errors="replace")
                break

        return result

    # ------------------------------------------------------------------ #
    #  Step 7: DTMF tone detection                                         #
    # ------------------------------------------------------------------ #

    def _detect_dtmf(self) -> str:
        """Detect DTMF (phone keypad) tones using Goertzel algorithm."""
        if self._samples is None or self._sample_rate == 0:
            return ""

        if self._samples.ndim > 1:
            mono = self._samples[:, 0]
        else:
            mono = self._samples

        # Normalize
        max_amp = np.max(np.abs(mono))
        if max_amp > 0:
            mono = mono / max_amp

        # Process in 50ms windows with 25ms step
        window_size = int(self._sample_rate * 0.05)
        step_size = int(self._sample_rate * 0.025)
        if window_size < 100:
            return ""

        digits: List[str] = []
        prev_digit = ""

        all_freqs = DTMF_FREQS_ROW + DTMF_FREQS_COL

        for start in range(0, len(mono) - window_size, step_size):
            window = mono[start:start + window_size]

            # Compute Goertzel magnitude for each DTMF frequency
            magnitudes = {}
            for freq in all_freqs:
                mag = self._goertzel(window, freq, self._sample_rate)
                magnitudes[freq] = mag

            # Find dominant row and column frequency
            row_mags = {f: magnitudes[f] for f in DTMF_FREQS_ROW}
            col_mags = {f: magnitudes[f] for f in DTMF_FREQS_COL}

            best_row = max(row_mags, key=row_mags.get)
            best_col = max(col_mags, key=col_mags.get)

            # Threshold: both must be significantly above noise
            threshold = np.mean(list(magnitudes.values())) * 3
            if row_mags[best_row] > threshold and col_mags[best_col] > threshold:
                digit = DTMF_MAP.get((best_row, best_col), "")
                if digit and digit != prev_digit:
                    digits.append(digit)
                    prev_digit = digit
            else:
                prev_digit = ""

        return "".join(digits)

    @staticmethod
    def _goertzel(samples: np.ndarray, target_freq: float, sample_rate: int) -> float:
        """Goertzel algorithm — efficient single-frequency DFT."""
        n = len(samples)
        k = int(0.5 + n * target_freq / sample_rate)
        omega = 2.0 * np.pi * k / n
        coeff = 2.0 * np.cos(omega)

        s0, s1, s2 = 0.0, 0.0, 0.0
        for sample in samples:
            s0 = sample + coeff * s1 - s2
            s2 = s1
            s1 = s0

        power = s1 * s1 + s2 * s2 - coeff * s1 * s2
        return abs(power)

    # ------------------------------------------------------------------ #
    #  Step 8: Morse code detection                                        #
    # ------------------------------------------------------------------ #

    def _detect_morse(self) -> str:
        """Detect Morse code patterns in audio amplitude."""
        if self._samples is None or self._sample_rate == 0:
            return ""

        if self._samples.ndim > 1:
            mono = np.abs(self._samples[:, 0])
        else:
            mono = np.abs(self._samples)

        if len(mono) == 0:
            return ""

        # Normalize
        max_amp = np.max(mono)
        if max_amp == 0:
            return ""
        mono = mono / max_amp

        # Downsample to ~1000 Hz for envelope detection
        downsample = max(1, int(self._sample_rate / 1000))
        envelope = mono[::downsample]

        # Compute RMS in small windows
        win = max(10, len(envelope) // 500)
        n_windows = len(envelope) // win
        if n_windows < 5:
            return ""

        rms = np.zeros(n_windows)
        for i in range(n_windows):
            chunk = envelope[i * win:(i + 1) * win]
            rms[i] = np.sqrt(np.mean(chunk ** 2))

        # Binarize: sound vs silence
        threshold = np.mean(rms) * 0.5
        binary = (rms > threshold).astype(int)

        # Run-length encode
        runs = []
        current = binary[0]
        count = 1
        for i in range(1, len(binary)):
            if binary[i] == current:
                count += 1
            else:
                runs.append((current, count))
                current = binary[i]
                count = 1
        runs.append((current, count))

        if len(runs) < 3:
            return ""

        # Estimate unit length (shortest sound burst)
        sound_lengths = [c for v, c in runs if v == 1]
        if not sound_lengths:
            return ""
        unit = min(sound_lengths)
        if unit == 0:
            return ""

        # Convert to dots and dashes
        morse_chars = []
        current_letter = []
        for value, count in runs:
            ratio = count / unit
            if value == 1:  # sound
                if ratio < 2:
                    current_letter.append(".")
                else:
                    current_letter.append("-")
            else:  # silence
                if ratio >= 5:  # word gap
                    if current_letter:
                        code = "".join(current_letter)
                        letter = MORSE_CODE.get(code, "?")
                        morse_chars.append(letter)
                        current_letter = []
                    morse_chars.append(" ")
                elif ratio >= 2:  # letter gap
                    if current_letter:
                        code = "".join(current_letter)
                        letter = MORSE_CODE.get(code, "?")
                        morse_chars.append(letter)
                        current_letter = []

        # Last letter
        if current_letter:
            code = "".join(current_letter)
            letter = MORSE_CODE.get(code, "?")
            morse_chars.append(letter)

        decoded = "".join(morse_chars).strip()

        # Validate: at least some real letters, not all '?'
        if decoded and decoded.count("?") / max(len(decoded.replace(" ", "")), 1) < 0.5:
            return decoded
        return ""

    # ------------------------------------------------------------------ #
    #  Step 9: Phase encoding detection                                    #
    # ------------------------------------------------------------------ #

    def _detect_phase_encoding(self) -> Dict[str, Any]:
        """Detect phase encoding steganography via phase discontinuities."""
        result: Dict[str, Any] = {
            "suspicious": False,
            "phase_jumps": 0,
            "details": "",
        }

        if self._samples is None or self._sample_rate == 0:
            return result

        if self._samples.ndim > 1:
            mono = self._samples[:, 0]
        else:
            mono = self._samples

        if len(mono) < 2048:
            result["details"] = "Audio too short for phase analysis"
            return result

        # Analyze phase in overlapping segments
        seg_size = 1024
        n_segments = min(100, len(mono) // seg_size)
        if n_segments < 4:
            return result

        phases = []
        for i in range(n_segments):
            segment = mono[i * seg_size:(i + 1) * seg_size]
            fft = np.fft.rfft(segment)
            phase = np.angle(fft)
            # Use phase of dominant frequency
            dominant_idx = np.argmax(np.abs(fft[1:])) + 1
            phases.append(phase[dominant_idx])

        phases = np.array(phases)

        # Check for sudden phase jumps (> pi/2)
        diffs = np.abs(np.diff(phases))
        jumps = np.sum(diffs > np.pi / 2)

        result["phase_jumps"] = int(jumps)
        if jumps > n_segments * 0.3:
            result["suspicious"] = True
            result["details"] = (
                f"Detected {jumps}/{n_segments} segments with phase discontinuities "
                f"(>{n_segments * 0.3:.0f} expected for phase encoding)"
            )

        return result
