"""
LSB (Least Significant Bit) Analyzer — the core steganography extraction engine for StegXtract.

This module implements comprehensive LSB extraction across every axis that matters
in CTF steganography challenges:
  - Per-channel extraction (R, G, B, A) at any bit plane (0–7)
  - Interleaved multi-channel extraction with all 6 channel orderings
  - Multiple pixel traversal orders (row, column, zigzag, spiral, Hilbert)
  - Multi-bit-plane extraction
  - Statistical randomness analysis to detect hidden payloads
  - Bit-plane visualisation images
  - Automatic brute-force of all reasonable combinations

Supports: RGB, RGBA, grayscale, palette (P-mode), and LA images — all converted
internally to a canonical form before processing.

Dependencies: Pillow, numpy (both in project requirements).
"""

from __future__ import annotations

import os
import re
import string
import logging
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple, Union

import numpy as np
from PIL import Image

logger = logging.getLogger("StegXtract.lsb")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CHANNEL_MAP = {"R": 0, "G": 1, "B": 2, "A": 3}
CHANNEL_ORDERINGS = ["RGB", "RBG", "GRB", "GBR", "BRG", "BGR"]
PIXEL_ORDERS = ["row", "column", "zigzag", "spiral", "hilbert"]
# Common CTF flag prefixes — extend as needed
FLAG_PATTERNS: List[re.Pattern] = [
    re.compile(r"[A-Za-z0-9_]+\{[^\}]{1,200}\}", re.ASCII),
    re.compile(r"flag\{", re.IGNORECASE),
    re.compile(r"ctf\{", re.IGNORECASE),
    re.compile(r"picoCTF\{", re.IGNORECASE),
    re.compile(r"HTB\{", re.IGNORECASE),
    re.compile(r"THM\{", re.IGNORECASE),
    re.compile(r"DUCTF\{", re.IGNORECASE),
    re.compile(r"corctf\{", re.IGNORECASE),
    re.compile(r"lactf\{", re.IGNORECASE),
    re.compile(r"uiuctf\{", re.IGNORECASE),
]

PRINTABLE_SET = set(string.printable)


# ---------------------------------------------------------------------------
# Pixel traversal generators
# ---------------------------------------------------------------------------

def _zigzag_indices(rows: int, cols: int) -> np.ndarray:
    """Return (row, col) pairs following a zigzag scan across the image."""
    indices = []
    for r in range(rows):
        if r % 2 == 0:
            indices.extend((r, c) for c in range(cols))
        else:
            indices.extend((r, c) for c in range(cols - 1, -1, -1))
    return np.array(indices, dtype=np.intp)


def _spiral_indices(rows: int, cols: int) -> np.ndarray:
    """Return (row, col) pairs following an inward spiral from top-left."""
    indices = []
    top, bottom, left, right = 0, rows - 1, 0, cols - 1
    while top <= bottom and left <= right:
        # →
        for c in range(left, right + 1):
            indices.append((top, c))
        top += 1
        # ↓
        for r in range(top, bottom + 1):
            indices.append((r, right))
        right -= 1
        # ←
        if top <= bottom:
            for c in range(right, left - 1, -1):
                indices.append((bottom, c))
            bottom -= 1
        # ↑
        if left <= right:
            for r in range(bottom, top - 1, -1):
                indices.append((r, left))
            left += 1
    return np.array(indices, dtype=np.intp)


def _hilbert_d2xy(n: int, d: int) -> Tuple[int, int]:
    """Convert Hilbert curve index *d* to (x, y) for an n×n grid (n power of 2)."""
    x = y = 0
    s = 1
    while s < n:
        rx = 1 if (d & 2) else 0
        ry = 1 if ((d & 1) ^ rx) else 0  # (d & 1) XOR rx
        # rotate
        if ry == 0:
            if rx == 1:
                x = s - 1 - x
                y = s - 1 - y
            x, y = y, x
        x += s * rx
        y += s * ry
        d >>= 2
        s <<= 1
    return x, y


def _hilbert_indices(rows: int, cols: int) -> np.ndarray:
    """Approximate Hilbert-curve traversal for an arbitrary-sized image.

    We use the next power-of-two square that covers the image, walk the full
    Hilbert curve, and discard coordinates that fall outside the image bounds.
    """
    n = 1
    max_dim = max(rows, cols)
    while n < max_dim:
        n <<= 1
    total = n * n
    indices = []
    for d in range(total):
        x, y = _hilbert_d2xy(n, d)
        if y < rows and x < cols:
            indices.append((y, x))  # (row, col)
    return np.array(indices, dtype=np.intp)


# ---------------------------------------------------------------------------
# Main class
# ---------------------------------------------------------------------------

class LSBAnalyzer:
    """Comprehensive LSB steganography analyser for images.

    Parameters
    ----------
    filepath : str or Path
        Path to the image file to analyse.
    output_dir : str or Path or None
        Directory for generated artefacts (bit-plane images, etc.).
        Defaults to ``'output'`` relative to *filepath*'s parent.
    """

    def __init__(self, filepath: Union[str, Path], output_dir: Optional[Union[str, Path]] = None):
        self.filepath = Path(filepath).resolve()
        if not self.filepath.is_file():
            raise FileNotFoundError(f"Image not found: {self.filepath}")

        self.output_dir = Path(output_dir).resolve() if output_dir else self.filepath.parent / "output"
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self._original_image: Image.Image = Image.open(self.filepath)
        self.mode: str = self._original_image.mode

        # Normalise to RGB / RGBA so we always have channel arrays.
        if self.mode in ("P", "PA"):
            self.image = self._original_image.convert("RGBA")
        elif self.mode in ("L",):
            self.image = self._original_image.convert("RGB")
        elif self.mode in ("LA",):
            self.image = self._original_image.convert("RGBA")
        elif self.mode == "1":
            self.image = self._original_image.convert("RGB")
        elif self.mode in ("RGB", "RGBA"):
            self.image = self._original_image.copy()
        else:
            # CMYK, YCbCr, etc. — best-effort conversion
            try:
                self.image = self._original_image.convert("RGB")
            except Exception:
                self.image = self._original_image.convert("RGBA")

        self.pixels: np.ndarray = np.array(self.image, dtype=np.uint8)
        self.height: int = self.pixels.shape[0]
        self.width: int = self.pixels.shape[1]
        self.num_channels: int = self.pixels.shape[2] if self.pixels.ndim == 3 else 1

        # Ensure 3-D even for single-channel leftovers
        if self.pixels.ndim == 2:
            self.pixels = self.pixels[:, :, np.newaxis]
            self.num_channels = 1

        logger.info(
            "Loaded %s  (%dx%d, %d channels, original mode=%s)",
            self.filepath.name, self.width, self.height, self.num_channels, self.mode,
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _channel_index(self, channel: str) -> int:
        """Resolve a channel name to an array index, with bounds checking."""
        channel = channel.upper()
        if channel not in CHANNEL_MAP:
            raise ValueError(f"Unknown channel '{channel}'. Expected one of R, G, B, A.")
        idx = CHANNEL_MAP[channel]
        if idx >= self.num_channels:
            raise ValueError(
                f"Channel '{channel}' (index {idx}) not available — image has {self.num_channels} channel(s)."
            )
        return idx

    def _get_ordered_pixels(self, order: str = "row") -> np.ndarray:
        """Return pixel indices as an (N, 2) array of (row, col) for the requested traversal order."""
        order = order.lower()
        if order == "row":
            rows, cols = np.mgrid[0:self.height, 0:self.width]
            return np.column_stack((rows.ravel(), cols.ravel()))
        elif order == "column":
            cols, rows = np.mgrid[0:self.width, 0:self.height]
            return np.column_stack((rows.ravel(), cols.ravel()))
        elif order == "zigzag":
            return _zigzag_indices(self.height, self.width)
        elif order == "spiral":
            return _spiral_indices(self.height, self.width)
        elif order == "hilbert":
            return _hilbert_indices(self.height, self.width)
        else:
            raise ValueError(f"Unknown pixel order '{order}'. Choose from: {PIXEL_ORDERS}")

    @staticmethod
    def _bits_array_to_bytes(bits: np.ndarray) -> bytes:
        """Pack a 1-D array of 0/1 values into bytes (MSB first within each byte)."""
        # Truncate to a multiple of 8
        usable = len(bits) - (len(bits) % 8)
        if usable == 0:
            return b""
        bits = bits[:usable].astype(np.uint8)
        # Reshape to (N, 8) and pack
        byte_matrix = bits.reshape(-1, 8)
        powers = np.array([128, 64, 32, 16, 8, 4, 2, 1], dtype=np.uint8)
        return bytes((byte_matrix * powers).sum(axis=1).astype(np.uint8))

    # ------------------------------------------------------------------
    # 1. extract_lsb_by_channel
    # ------------------------------------------------------------------

    def extract_lsb_by_channel(
        self,
        channel: str = "R",
        bit: int = 0,
        order: str = "row",
    ) -> bytes:
        """Extract bit-plane data from a single colour channel.

        Parameters
        ----------
        channel : str
            One of ``'R'``, ``'G'``, ``'B'``, ``'A'``.
        bit : int
            Bit position (0 = LSB, 7 = MSB).
        order : str
            Pixel traversal order — ``'row'``, ``'column'``, ``'zigzag'``,
            ``'spiral'``, or ``'hilbert'``.

        Returns
        -------
        bytes
            Extracted raw bytes assembled from the specified bit plane.
        """
        if not 0 <= bit <= 7:
            raise ValueError(f"Bit must be 0–7, got {bit}.")
        ch_idx = self._channel_index(channel)
        indices = self._get_ordered_pixels(order)
        channel_data = self.pixels[:, :, ch_idx]
        ordered_values = channel_data[indices[:, 0], indices[:, 1]]
        bits = (ordered_values >> bit) & 1
        return self._bits_array_to_bytes(bits)

    # ------------------------------------------------------------------
    # 2. extract_lsb_all_channels
    # ------------------------------------------------------------------

    def extract_lsb_all_channels(
        self,
        bit: int = 0,
        channel_order: str = "RGB",
        order: str = "row",
    ) -> bytes:
        """Extract LSB data interleaving bits from multiple channels per pixel.

        For each pixel (in the specified traversal *order*), bits are taken
        from each channel in *channel_order*, producing ``len(channel_order)``
        bits per pixel.

        Parameters
        ----------
        bit : int
            Bit position to extract (0 = LSB).
        channel_order : str
            Channel interleaving sequence, e.g. ``'RGB'``, ``'BGR'``.
        order : str
            Pixel traversal order.

        Returns
        -------
        bytes
            Extracted raw bytes.
        """
        if not 0 <= bit <= 7:
            raise ValueError(f"Bit must be 0–7, got {bit}.")
        ch_indices = [self._channel_index(c) for c in channel_order.upper()]
        indices = self._get_ordered_pixels(order)
        all_bits: list[np.ndarray] = []
        for row, col in indices:
            for ci in ch_indices:
                all_bits.append((int(self.pixels[row, col, ci]) >> bit) & 1)
        bits_arr = np.array(all_bits, dtype=np.uint8)
        return self._bits_array_to_bytes(bits_arr)

    # ------------------------------------------------------------------
    # 3. extract_multi_bit
    # ------------------------------------------------------------------

    def extract_multi_bit(
        self,
        channels: str = "RGB",
        bits: Sequence[int] = (0,),
        order: str = "row",
    ) -> bytes:
        """Extract multiple bit planes from multiple channels.

        For each pixel (in *order*), for each channel (in *channels*),
        bits are read from the highest requested plane down to the lowest
        (big-endian within the group).

        Parameters
        ----------
        channels : str
            Which channels to use, e.g. ``'RGB'``, ``'R'``.
        bits : sequence of int
            Bit positions to extract per channel, e.g. ``[0, 1]``.
        order : str
            Pixel traversal order.

        Returns
        -------
        bytes
            Extracted raw bytes.
        """
        bits_sorted = sorted(bits, reverse=True)  # MSB first for packing
        for b in bits_sorted:
            if not 0 <= b <= 7:
                raise ValueError(f"Bit must be 0–7, got {b}.")
        ch_indices = [self._channel_index(c) for c in channels.upper()]
        indices = self._get_ordered_pixels(order)
        all_bits: list[int] = []
        for row, col in indices:
            for ci in ch_indices:
                val = int(self.pixels[row, col, ci])
                for b in bits_sorted:
                    all_bits.append((val >> b) & 1)
        bits_arr = np.array(all_bits, dtype=np.uint8)
        return self._bits_array_to_bytes(bits_arr)

    # ------------------------------------------------------------------
    # 4. bits_to_text
    # ------------------------------------------------------------------

    @staticmethod
    def bits_to_text(bits_data: bytes, keep_unprintable: bool = False) -> str:
        """Decode raw bytes to text, optionally filtering to printable ASCII.

        Parameters
        ----------
        bits_data : bytes
            Raw byte string (output of an extraction method).
        keep_unprintable : bool
            If ``True`` return the full decoded string; otherwise strip
            non-printable characters (except common whitespace).

        Returns
        -------
        str
            Decoded text.
        """
        try:
            text = bits_data.decode("ascii", errors="replace")
        except Exception:
            text = bits_data.decode("latin-1", errors="replace")

        if keep_unprintable:
            return text

        allowed = set(string.printable)
        return "".join(ch if ch in allowed else "" for ch in text)

    # ------------------------------------------------------------------
    # 5. check_lsb_randomness
    # ------------------------------------------------------------------

    def check_lsb_randomness(self) -> Dict[str, dict]:
        """Statistical analysis of LSB planes to detect steganographic content.

        For each colour channel the method computes:
        - **ratio_ones**: fraction of 1-bits in the LSB plane (≈0.5 for natural).
        - **chi_square**: simplified χ² statistic against uniform distribution.
        - **run_test**: ratio of actual bit-runs to expected runs (Wald–Wolfowitz).
        - **verdict**: ``'natural'``, ``'suspicious'``, or ``'likely_stego'``.

        Returns
        -------
        dict
            ``{channel_name: {ratio_ones, chi_square, run_ratio, verdict, …}}``
        """
        results: Dict[str, dict] = {}
        channel_names = ["R", "G", "B", "A"][: self.num_channels]

        for ch_name, ch_idx in zip(channel_names, range(self.num_channels)):
            plane = (self.pixels[:, :, ch_idx].ravel() & 1).astype(np.int8)
            n = len(plane)
            if n == 0:
                results[ch_name] = {"error": "empty channel"}
                continue

            n1 = int(plane.sum())
            n0 = n - n1
            ratio_ones = n1 / n

            # --- χ² against uniform (expected 50/50) -----------------------
            expected = n / 2.0
            chi_sq = ((n0 - expected) ** 2 + (n1 - expected) ** 2) / expected if expected > 0 else 0.0

            # --- Runs test (Wald–Wolfowitz) --------------------------------
            runs = 1 + int(np.sum(np.diff(plane) != 0))
            expected_runs = (2.0 * n0 * n1 / n) + 1 if n > 0 else 1
            run_ratio = runs / expected_runs if expected_runs > 0 else 0.0

            # --- Adjacent-pair analysis ------------------------------------
            # Count pairs of identical consecutive bits — highly ordered data
            # produces more consecutive-same pairs than random.
            pairs_same = int(np.sum(plane[:-1] == plane[1:]))
            pairs_total = n - 1 if n > 1 else 1
            pair_ratio = pairs_same / pairs_total  # ≈0.5 for random

            # --- Byte-value entropy (of assembled LSB bytes) ---------------
            usable = n - (n % 8)
            entropy = 0.0
            if usable >= 8:
                byte_vals = np.packbits(plane[:usable])
                counts = np.bincount(byte_vals, minlength=256).astype(np.float64)
                probs = counts / counts.sum()
                probs = probs[probs > 0]
                entropy = -float(np.sum(probs * np.log2(probs)))  # max = 8.0

            # --- Verdict ---------------------------------------------------
            stego_score = 0
            if abs(ratio_ones - 0.5) > 0.05:
                stego_score += 1
            if chi_sq > 10.0:
                stego_score += 1
            if abs(run_ratio - 1.0) > 0.05:
                stego_score += 1
            if entropy < 7.0:
                stego_score += 1
            if abs(pair_ratio - 0.5) > 0.05:
                stego_score += 1

            if stego_score >= 3:
                verdict = "likely_stego"
            elif stego_score >= 1:
                verdict = "suspicious"
            else:
                verdict = "natural"

            results[ch_name] = {
                "ratio_ones": round(ratio_ones, 6),
                "chi_square": round(chi_sq, 4),
                "run_ratio": round(run_ratio, 6),
                "pair_ratio": round(pair_ratio, 6),
                "byte_entropy": round(entropy, 4),
                "stego_score": stego_score,
                "verdict": verdict,
            }

        return results

    # ------------------------------------------------------------------
    # 6. extract_lsb_image
    # ------------------------------------------------------------------

    def extract_lsb_image(self, channel: str = "R", bit: int = 0) -> Path:
        """Generate a black-and-white visualisation of a single bit plane.

        Pixels with bit=1 are drawn white; bit=0 are drawn black.

        Parameters
        ----------
        channel : str
            Colour channel.
        bit : int
            Bit position (0–7).

        Returns
        -------
        Path
            Absolute path to the saved PNG image.
        """
        if not 0 <= bit <= 7:
            raise ValueError(f"Bit must be 0–7, got {bit}.")
        ch_idx = self._channel_index(channel)
        plane = (self.pixels[:, :, ch_idx] >> bit) & 1
        img_array = (plane * 255).astype(np.uint8)
        img = Image.fromarray(img_array, mode="L")
        stem = self.filepath.stem
        out_path = self.output_dir / f"{stem}_bitplane_{channel}{bit}.png"
        img.save(str(out_path))
        logger.info("Saved bit-plane image → %s", out_path)
        return out_path

    # ------------------------------------------------------------------
    # 7. extract_by_pixel_order
    # ------------------------------------------------------------------

    def extract_by_pixel_order(
        self,
        order: str = "zigzag",
        channel: str = "R",
        bit: int = 0,
    ) -> bytes:
        """Extract LSB using a non-standard pixel traversal order.

        Parameters
        ----------
        order : str
            ``'zigzag'``, ``'spiral'``, or ``'hilbert'``.
        channel : str
            Colour channel.
        bit : int
            Bit position (0–7).

        Returns
        -------
        bytes
            Extracted raw bytes.
        """
        return self.extract_lsb_by_channel(channel=channel, bit=bit, order=order)

    # ------------------------------------------------------------------
    # 8. try_all_combinations
    # ------------------------------------------------------------------

    def try_all_combinations(
        self,
        max_bit: int = 3,
        text_preview_len: int = 256,
        readability_threshold: float = 0.65,
    ) -> List[Dict]:
        """Brute-force ALL reasonable LSB extraction combinations.

        This is the workhorse method for CTF solving.  It tries:

        1. Each channel (R, G, B) × bits 0–*max_bit* × row/column order.
        2. All 6 channel-interleaving orderings × bits 0–*max_bit*.
        3. Special traversal orders (zigzag, spiral, hilbert) × each channel × bit 0.

        Every extraction is checked for readable text and CTF flag patterns.
        Only extractions that pass the readability test **or** contain a flag
        are returned.

        Parameters
        ----------
        max_bit : int
            Highest bit plane to test (inclusive). Default 3.
        text_preview_len : int
            Max characters to include in the preview.
        readability_threshold : float
            Minimum printable ratio to count as *readable*.

        Returns
        -------
        list of dict
            Each dict contains ``method``, ``params``, ``preview``, ``readable``,
            ``flags``, ``raw_length``.
        """
        hits: List[Dict] = []
        channel_names = ["R", "G", "B"][: min(self.num_channels, 3)]

        def _evaluate(raw: bytes, method: str, params: dict) -> None:
            if not raw:
                return
            text = self.bits_to_text(raw)
            # Quick length sanity — skip completely empty extractions
            stripped = text.strip("\x00").strip()
            if len(stripped) < 4:
                return
            readable = self._is_readable(text, threshold=readability_threshold)
            flags = self._contains_flag(text)
            if readable or flags:
                hits.append({
                    "method": method,
                    "params": params,
                    "preview": text[:text_preview_len],
                    "readable": readable,
                    "flags": flags,
                    "raw_length": len(raw),
                })

        # --- 1. Single channel, per bit, row/column -------------------------
        for ch in channel_names:
            for bit in range(max_bit + 1):
                for order in ("row", "column"):
                    try:
                        raw = self.extract_lsb_by_channel(channel=ch, bit=bit, order=order)
                        _evaluate(raw, "single_channel", {"channel": ch, "bit": bit, "order": order})
                    except Exception as exc:
                        logger.debug("Skipping %s bit%d %s: %s", ch, bit, order, exc)

        # --- 2. Interleaved channels, all orderings -------------------------
        for co in CHANNEL_ORDERINGS:
            # Only try orderings whose channels are all available
            if any(CHANNEL_MAP.get(c, 99) >= self.num_channels for c in co):
                continue
            for bit in range(max_bit + 1):
                for order in ("row", "column"):
                    try:
                        raw = self.extract_lsb_all_channels(bit=bit, channel_order=co, order=order)
                        _evaluate(raw, "interleaved", {"channel_order": co, "bit": bit, "order": order})
                    except Exception as exc:
                        logger.debug("Skipping interleaved %s bit%d: %s", co, bit, exc)

        # --- 3. Multi-bit (bits 0+1, 0+1+2) per channel --------------------
        for ch in channel_names:
            for bit_combo in ([0, 1], [0, 1, 2]):
                for order in ("row", "column"):
                    try:
                        raw = self.extract_multi_bit(channels=ch, bits=bit_combo, order=order)
                        _evaluate(raw, "multi_bit", {"channels": ch, "bits": bit_combo, "order": order})
                    except Exception as exc:
                        logger.debug("Skipping multi-bit %s %s: %s", ch, bit_combo, exc)

        # --- 4. Special traversal orders (bit 0 only to avoid explosion) ----
        for pord in ("zigzag", "spiral", "hilbert"):
            for ch in channel_names:
                try:
                    raw = self.extract_by_pixel_order(order=pord, channel=ch, bit=0)
                    _evaluate(raw, "pixel_order", {"order": pord, "channel": ch, "bit": 0})
                except Exception as exc:
                    logger.debug("Skipping %s %s: %s", pord, ch, exc)

        # De-duplicate by preview content (same data can appear via different params)
        seen_previews: set = set()
        unique_hits: List[Dict] = []
        for h in hits:
            key = h["preview"][:64]
            if key not in seen_previews:
                seen_previews.add(key)
                unique_hits.append(h)

        # Sort: flag hits first, then by readability ratio
        unique_hits.sort(key=lambda h: (not h["flags"], not h["readable"]))
        return unique_hits

    # ------------------------------------------------------------------
    # 9. _is_readable
    # ------------------------------------------------------------------

    @staticmethod
    def _is_readable(text: str, threshold: float = 0.7) -> bool:
        """Check whether *text* is mostly printable ASCII.

        Parameters
        ----------
        text : str
            The candidate text string.
        threshold : float
            Minimum fraction of printable characters to pass.

        Returns
        -------
        bool
        """
        if not text:
            return False
        # Consider only the first 1 KiB — large blobs slow things down
        sample = text[:1024]
        printable_count = sum(1 for ch in sample if ch in PRINTABLE_SET)
        return (printable_count / len(sample)) >= threshold

    # ------------------------------------------------------------------
    # 10. _contains_flag
    # ------------------------------------------------------------------

    @staticmethod
    def _contains_flag(text: str) -> List[str]:
        """Search *text* for common CTF flag patterns.

        Returns
        -------
        list of str
            All matched flag-like strings, or an empty list.
        """
        if not text:
            return []
        found: List[str] = []
        for pat in FLAG_PATTERNS:
            for m in pat.finditer(text):
                candidate = m.group(0)
                if candidate not in found:
                    found.append(candidate)
        return found

    # ------------------------------------------------------------------
    # 11. analyze  — top-level orchestrator
    # ------------------------------------------------------------------

    def analyze(self) -> Dict:
        """Run the full LSB analysis pipeline and return a structured report.

        Returns
        -------
        dict
            Keys:

            - **image_info**: basic image metadata.
            - **lsb_randomness**: per-channel statistical analysis.
            - **extractions**: all successful text / flag extractions.
            - **flags_found**: deduplicated list of all flag strings.
            - **bit_plane_images**: paths to generated bit-plane PNGs.
        """
        report: Dict = {
            "image_info": {
                "filepath": str(self.filepath),
                "original_mode": self.mode,
                "working_mode": self.image.mode,
                "width": self.width,
                "height": self.height,
                "num_channels": self.num_channels,
            },
            "lsb_randomness": {},
            "extractions": [],
            "flags_found": [],
            "bit_plane_images": [],
        }

        # --- Statistical analysis -----------------------------------------
        logger.info("Running LSB randomness analysis …")
        try:
            report["lsb_randomness"] = self.check_lsb_randomness()
        except Exception as exc:
            logger.error("Randomness check failed: %s", exc)
            report["lsb_randomness"] = {"error": str(exc)}

        # --- Bit-plane images (bits 0–1 for R, G, B) ----------------------
        channel_names = ["R", "G", "B"][: min(self.num_channels, 3)]
        for ch in channel_names:
            for bit in (0, 1):
                try:
                    path = self.extract_lsb_image(channel=ch, bit=bit)
                    report["bit_plane_images"].append(str(path))
                except Exception as exc:
                    logger.warning("Bit-plane image %s bit%d failed: %s", ch, bit, exc)

        # --- Brute-force extraction ----------------------------------------
        logger.info("Trying all LSB combinations …")
        try:
            extractions = self.try_all_combinations()
            report["extractions"] = extractions
        except Exception as exc:
            logger.error("Combination search failed: %s", exc)
            report["extractions"] = [{"error": str(exc)}]

        # --- Collect all unique flags from extractions ----------------------
        all_flags: List[str] = []
        for ext in report["extractions"]:
            for f in ext.get("flags", []):
                if f not in all_flags:
                    all_flags.append(f)
        report["flags_found"] = all_flags

        if all_flags:
            logger.info("🚩  FLAGS FOUND: %s", all_flags)
        else:
            logger.info("No flags found (text extractions: %d).", len(report["extractions"]))

        return report

    # ------------------------------------------------------------------
    # Convenience repr
    # ------------------------------------------------------------------

    def __repr__(self) -> str:
        return (
            f"LSBAnalyzer(filepath={str(self.filepath)!r}, "
            f"size={self.width}x{self.height}, channels={self.num_channels})"
        )
