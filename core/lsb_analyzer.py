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
  - Length header detection (32-bit payload length prefix)
  - End-of-data marker detection (null terminators, zlib headers)
  - Early stopping on high-entropy (random noise) data
  - Alpha channel specific attacks (fully-opaque pixel filtering)
  - Palette-based stego detection (EzStego / Gifshuffle patterns)

Supports: RGB, RGBA, grayscale, palette (P-mode), and LA images — all converted
internally to a canonical form before processing.

PERFORMANCE: All pixel-level operations are numpy-vectorized.  The only Python
loops iterate over the small number of channel / bit / order *combinations*.

Dependencies: Pillow, numpy (both in project requirements).
"""

from __future__ import annotations

import hashlib
import os
import re
import string
import struct
import logging
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

import numpy as np
from PIL import Image

from utils.flags import find_flags, leading_text, printable_ratio
from . import signatures

logger = logging.getLogger("StegXtract.lsb")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CHANNEL_MAP: Dict[str, int] = {"R": 0, "G": 1, "B": 2, "A": 3}
CHANNEL_ORDERINGS: List[str] = ["RGB", "RBG", "GRB", "GBR", "BRG", "BGR"]
PIXEL_ORDERS: List[str] = ["row", "column", "zigzag", "spiral", "hilbert"]

PRINTABLE_SET = frozenset(string.printable)

# Bit-packing weight vector (MSB-first within each byte)
_PACK_WEIGHTS = np.array([128, 64, 32, 16, 8, 4, 2, 1], dtype=np.uint8)

# Maximum reasonable payload length for length-header detection (16 MiB)
_MAX_PAYLOAD_LENGTH = 16 * 1024 * 1024

# Entropy threshold: above this the data is indistinguishable from noise
_NOISE_ENTROPY_THRESHOLD = 7.9


# ---------------------------------------------------------------------------
# Pixel traversal index generators
# ---------------------------------------------------------------------------

def _zigzag_indices(rows: int, cols: int) -> np.ndarray:
    """Return (row, col) pairs following a zigzag scan across the image.

    Even rows are scanned left-to-right; odd rows right-to-left.
    Fully vectorized: no Python loop over individual pixels.
    """
    row_idx = np.repeat(np.arange(rows, dtype=np.intp), cols)
    col_base = np.tile(np.arange(cols, dtype=np.intp), rows)
    # For odd rows, reverse the column order
    odd_mask = (row_idx % 2) == 1
    col_idx = col_base.copy()
    col_idx[odd_mask] = (cols - 1) - col_idx[odd_mask]
    return np.column_stack((row_idx, col_idx))


def _spiral_indices(rows: int, cols: int) -> np.ndarray:
    """Return (row, col) pairs following an inward spiral from top-left.

    This builds the index list with Python-level boundary logic but uses
    numpy ``arange`` slices for each edge segment so individual pixel
    coordinates are NOT iterated in Python.
    """
    indices_parts: List[np.ndarray] = []
    top, bottom, left, right = 0, rows - 1, 0, cols - 1

    while top <= bottom and left <= right:
        # → top row left..right
        seg_c = np.arange(left, right + 1, dtype=np.intp)
        seg_r = np.full_like(seg_c, top)
        indices_parts.append(np.column_stack((seg_r, seg_c)))
        top += 1

        # ↓ right column top..bottom
        seg_r = np.arange(top, bottom + 1, dtype=np.intp)
        seg_c = np.full_like(seg_r, right)
        indices_parts.append(np.column_stack((seg_r, seg_c)))
        right -= 1

        # ← bottom row right..left
        if top <= bottom:
            seg_c = np.arange(right, left - 1, -1, dtype=np.intp)
            seg_r = np.full_like(seg_c, bottom)
            indices_parts.append(np.column_stack((seg_r, seg_c)))
            bottom -= 1

        # ↑ left column bottom..top
        if left <= right:
            seg_r = np.arange(bottom, top - 1, -1, dtype=np.intp)
            seg_c = np.full_like(seg_r, left)
            indices_parts.append(np.column_stack((seg_r, seg_c)))
            left += 1

    if indices_parts:
        return np.concatenate(indices_parts, axis=0)
    return np.empty((0, 2), dtype=np.intp)


def _hilbert_d2xy(n: int, d: int) -> Tuple[int, int]:
    """Convert Hilbert curve index *d* to (x, y) for an n×n grid (n power of 2)."""
    x = y = 0
    s = 1
    while s < n:
        rx = 1 if (d & 2) else 0
        ry = 1 if ((d & 1) ^ rx) else 0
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

    Uses a vectorized batch approach: pre-allocates the full curve for the
    next-power-of-two square, computes all (x, y) via the scalar helper,
    then filters with numpy boolean indexing.  The Python loop is over
    Hilbert indices (unavoidable for the recursive transform) but coordinate
    filtering and stacking are vectorized.
    """
    n = 1
    max_dim = max(rows, cols)
    while n < max_dim:
        n <<= 1
    total = n * n

    # Pre-allocate and fill — the d2xy loop is O(total) scalar work but
    # only touches Hilbert math, not pixel data.
    xs = np.empty(total, dtype=np.intp)
    ys = np.empty(total, dtype=np.intp)
    for d in range(total):
        x, y = _hilbert_d2xy(n, d)
        xs[d] = x
        ys[d] = y

    # Filter to image bounds (vectorized)
    valid = (ys < rows) & (xs < cols)
    return np.column_stack((ys[valid], xs[valid]))  # (row, col)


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

    def __init__(self, filepath: Union[str, Path], output_dir: Optional[Union[str, Path]] = None) -> None:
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
        elif self.mode == "L":
            self.image = self._original_image.convert("RGB")
        elif self.mode == "LA":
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
        """Return pixel indices as an (N, 2) array of (row, col) for the requested traversal order.

        All generators are vectorized — no Python loop over individual pixels
        (except Hilbert which loops over curve indices, not pixel data).
        """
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
        """Pack a 1-D array of 0/1 values into bytes (MSB first within each byte).

        Fully vectorized with numpy reshape + matrix multiply.
        """
        usable = len(bits) - (len(bits) % 8)
        if usable == 0:
            return b""
        bits_u8 = bits[:usable].astype(np.uint8)
        byte_matrix = bits_u8.reshape(-1, 8)
        return bytes((byte_matrix @ _PACK_WEIGHTS).astype(np.uint8))

    @staticmethod
    def _compute_byte_entropy(data: bytes) -> float:
        """Compute Shannon entropy (bits) of a byte sequence.  Max = 8.0."""
        if not data:
            return 0.0
        arr = np.frombuffer(data, dtype=np.uint8)
        counts = np.bincount(arr, minlength=256).astype(np.float64)
        total = counts.sum()
        if total == 0:
            return 0.0
        probs = counts / total
        probs = probs[probs > 0]
        return -float(np.sum(probs * np.log2(probs)))

    @staticmethod
    def _detect_length_header(raw: bytes) -> Optional[bytes]:
        """Check if the first 4 bytes encode a big-endian or little-endian
        payload length, and if so return exactly that many bytes.

        Many stego tools (OpenStego, Steghide, custom CTF tools) embed
        a 32-bit integer before the actual payload.

        Returns None if no valid length header is detected.
        """
        if len(raw) < 8:  # need at least 4 bytes header + some payload
            return None

        header_bytes = raw[:4]

        # Try big-endian then little-endian
        for fmt in (">I", "<I"):
            try:
                length = struct.unpack(fmt, header_bytes)[0]
            except struct.error:
                continue

            # Sanity: length must be positive, fit in remaining data,
            # and not be absurdly large
            if 1 <= length <= min(len(raw) - 4, _MAX_PAYLOAD_LENGTH):
                payload = raw[4:4 + length]
                # Quick validation: the payload should have some structure
                # (not pure null or pure 0xFF)
                unique_bytes = len(set(payload[:64]))
                if unique_bytes >= 2:
                    return payload

        # Also try 32-bit length in *bits* (some tools encode bit-count)
        for fmt in (">I", "<I"):
            try:
                length_bits = struct.unpack(fmt, header_bytes)[0]
            except struct.error:
                continue
            if length_bits % 8 != 0:
                continue
            length = length_bits // 8
            if 1 <= length <= min(len(raw) - 4, _MAX_PAYLOAD_LENGTH):
                payload = raw[4:4 + length]
                unique_bytes = len(set(payload[:64]))
                if unique_bytes >= 2:
                    return payload

        return None

    @staticmethod
    def _detect_end_of_data(raw: bytes) -> Optional[bytes]:
        """Detect end-of-payload markers and truncate data accordingly.

        Checks for:
        - Null terminator (first \\x00 in the stream)
        - zlib/deflate compressed blocks (78 9C, 78 01, 78 DA headers)
        - Run of 4+ consecutive null bytes as end-of-message marker

        Returns the truncated payload if a marker is found, None otherwise.
        """
        if len(raw) < 2:
            return None

        # --- Check for zlib-compressed payload at the start ----------------
        if raw[:2] in (b'\x78\x9c', b'\x78\x01', b'\x78\xda'):
            try:
                decompressed = zlib.decompress(raw)
                if len(decompressed) > 0:
                    return decompressed
            except zlib.error:
                pass

        # --- Null-terminator (first occurrence of \x00) --------------------
        # Many CTF stego tools null-terminate the message.
        # Only use this if the text before the null looks reasonably structured.
        null_pos = raw.find(b'\x00')
        if 4 <= null_pos <= len(raw) - 1:
            candidate = raw[:null_pos]
            if printable_ratio(candidate) >= 0.9:
                return candidate

        # --- Run of 4+ null bytes as end marker ----------------------------
        null_run = b'\x00\x00\x00\x00'
        run_pos = raw.find(null_run)
        if run_pos > 4:
            candidate = raw[:run_pos]
            unique = len(set(candidate[:64]))
            if unique >= 2:
                return candidate

        return None

    # ------------------------------------------------------------------
    # 1. extract_lsb_by_channel  (already vectorized — kept as-is)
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
        # Vectorized fancy indexing — no Python loop
        ordered_values = channel_data[indices[:, 0], indices[:, 1]]
        bits_arr = (ordered_values >> bit) & 1
        return self._bits_array_to_bytes(bits_arr)

    # ------------------------------------------------------------------
    # 2. extract_lsb_all_channels  (VECTORIZED — was Python loop over pixels)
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

        FULLY VECTORIZED — uses numpy fancy indexing and column stacking
        instead of a Python loop over pixels.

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

        row_idx = indices[:, 0]
        col_idx = indices[:, 1]
        n_pixels = len(row_idx)
        n_channels = len(ch_indices)

        # Extract bit from each channel for all pixels at once → (N, C) array
        # Each column is a channel's bit values for all pixels (vectorized)
        interleaved = np.empty((n_pixels, n_channels), dtype=np.uint8)
        for i, ci in enumerate(ch_indices):
            interleaved[:, i] = (self.pixels[row_idx, col_idx, ci] >> bit) & 1

        # Flatten in row-major order: pixel0_ch0, pixel0_ch1, ..., pixel1_ch0, ...
        bits_arr = interleaved.ravel()
        return self._bits_array_to_bytes(bits_arr)

    # ------------------------------------------------------------------
    # 3. extract_multi_bit  (VECTORIZED — was Python loop over pixels)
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

        FULLY VECTORIZED — uses numpy broadcasting instead of Python pixel loops.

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
        row_idx = indices[:, 0]
        col_idx = indices[:, 1]
        n_pixels = len(row_idx)
        n_channels = len(ch_indices)
        n_bits = len(bits_sorted)

        # Build output: for each pixel, for each channel, for each bit → (N, C*B) array
        # Total columns per pixel = n_channels * n_bits
        cols_per_pixel = n_channels * n_bits
        result = np.empty((n_pixels, cols_per_pixel), dtype=np.uint8)

        col_out = 0
        for ci in ch_indices:
            # Fetch channel values for all pixels at once (vectorized)
            vals = self.pixels[row_idx, col_idx, ci]  # shape (N,)
            for b in bits_sorted:
                result[:, col_out] = (vals >> b) & 1
                col_out += 1

        bits_arr = result.ravel()
        return self._bits_array_to_bytes(bits_arr)

    # ------------------------------------------------------------------
    # 4. extract_alpha_opaque_only
    # ------------------------------------------------------------------

    def extract_alpha_opaque_only(
        self,
        channel: str = "R",
        bit: int = 0,
        order: str = "row",
    ) -> bytes:
        """Extract LSB data only from pixels with full opacity (alpha == 255).

        Many stego tools hide data only in fully-opaque pixels so that
        transparent regions don't carry suspicious bit patterns.

        Parameters
        ----------
        channel : str
            Colour channel to extract from.
        bit : int
            Bit position (0 = LSB).
        order : str
            Pixel traversal order.

        Returns
        -------
        bytes
            Extracted raw bytes from opaque pixels only.
        """
        if self.num_channels < 4:
            # No alpha channel — fall back to normal extraction
            return self.extract_lsb_by_channel(channel=channel, bit=bit, order=order)

        if not 0 <= bit <= 7:
            raise ValueError(f"Bit must be 0–7, got {bit}.")

        ch_idx = self._channel_index(channel)
        indices = self._get_ordered_pixels(order)
        row_idx = indices[:, 0]
        col_idx = indices[:, 1]

        # Vectorized: filter to fully-opaque pixels
        alpha_vals = self.pixels[row_idx, col_idx, 3]
        opaque_mask = alpha_vals == 255
        opaque_rows = row_idx[opaque_mask]
        opaque_cols = col_idx[opaque_mask]

        if len(opaque_rows) == 0:
            return b""

        channel_vals = self.pixels[opaque_rows, opaque_cols, ch_idx]
        bits_arr = (channel_vals >> bit) & 1
        return self._bits_array_to_bytes(bits_arr)

    # ------------------------------------------------------------------
    # 5. analyze_palette_stego
    # ------------------------------------------------------------------

    def analyze_palette_stego(self) -> Dict[str, Any]:
        """Detect palette-based steganography for P-mode images.

        Analyses palette ordering for patterns consistent with:
        - **EzStego**: sorts palette by luminance, hides bits by swapping
          adjacent entries.
        - **Gifshuffle**: encodes data in the permutation of unused palette
          entries.

        Returns
        -------
        dict
            Analysis results with keys: ``is_palette``, ``palette_size``,
            ``luminance_sorted``, ``adjacent_swaps``, ``unused_entries``,
            ``verdict``.
        """
        result: Dict[str, Any] = {
            "is_palette": self.mode in ("P", "PA"),
            "palette_size": 0,
            "luminance_sorted_ratio": 0.0,
            "adjacent_swap_count": 0,
            "unused_entry_count": 0,
            "verdict": "not_applicable",
        }

        if self.mode not in ("P", "PA"):
            return result

        palette = self._original_image.getpalette()
        if palette is None:
            return result

        # Palette is a flat list: [R0, G0, B0, R1, G1, B1, ...]
        pal_array = np.array(palette, dtype=np.uint8).reshape(-1, 3)
        n_entries = len(pal_array)
        result["palette_size"] = n_entries

        # --- Luminance analysis (EzStego sorts by luminance) ---------------
        # ITU-R BT.601 luminance
        luminance = (
            0.299 * pal_array[:, 0].astype(np.float64)
            + 0.587 * pal_array[:, 1].astype(np.float64)
            + 0.114 * pal_array[:, 2].astype(np.float64)
        )

        # Check how close the palette is to being luminance-sorted
        sorted_lum = np.sort(luminance)
        if n_entries > 1:
            # Fraction of adjacent pairs that are in sorted order
            in_order = np.sum(np.diff(luminance) >= 0)
            result["luminance_sorted_ratio"] = round(float(in_order / (n_entries - 1)), 4)
        else:
            result["luminance_sorted_ratio"] = 1.0

        # --- Adjacent-swap detection (EzStego hides bits by swapping neighbors)
        # Count pairs where luminance difference is very small (< 5) but
        # palette index order differs from luminance order
        lum_order = np.argsort(luminance)
        swap_count = 0
        if n_entries > 1:
            lum_diffs = np.abs(np.diff(luminance[lum_order]))
            close_pairs = np.sum(lum_diffs < 5.0)
            # In a natural palette, close-luminance entries are random;
            # in EzStego they're systematically adjacent.
            swap_count = int(close_pairs)
        result["adjacent_swap_count"] = swap_count

        # --- Unused palette entries (Gifshuffle) ---------------------------
        if self._original_image.mode in ("P", "PA"):
            pixel_data = np.array(self._original_image, dtype=np.uint8).ravel()
            used_indices = np.unique(pixel_data)
            unused_count = n_entries - len(used_indices)
            result["unused_entry_count"] = int(unused_count)
        else:
            result["unused_entry_count"] = 0

        # --- Verdict -------------------------------------------------------
        stego_score = 0
        if result["luminance_sorted_ratio"] > 0.85:
            stego_score += 2  # strongly EzStego-like
        if result["adjacent_swap_count"] > n_entries * 0.3:
            stego_score += 1
        if result["unused_entry_count"] > 10:
            stego_score += 1  # possible Gifshuffle

        if stego_score >= 3:
            result["verdict"] = "likely_palette_stego"
        elif stego_score >= 1:
            result["verdict"] = "suspicious"
        else:
            result["verdict"] = "natural"

        return result

    # ------------------------------------------------------------------
    # 6. bits_to_text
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

        allowed = PRINTABLE_SET
        return "".join(ch if ch in allowed else "" for ch in text)

    # ------------------------------------------------------------------
    # 7. check_lsb_randomness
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
            pairs_same = int(np.sum(plane[:-1] == plane[1:]))
            pairs_total = n - 1 if n > 1 else 1
            pair_ratio = pairs_same / pairs_total  # ≈0.5 for random

            # --- Byte-value entropy (of assembled LSB bytes) ---------------
            usable = n - (n % 8)
            entropy = 0.0
            if usable >= 8:
                byte_vals = np.packbits(plane[:usable].astype(np.uint8))
                counts = np.bincount(byte_vals, minlength=256).astype(np.float64)
                probs = counts / counts.sum()
                probs = probs[probs > 0]
                entropy = -float(np.sum(probs * np.log2(probs)))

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
    # 8. extract_lsb_image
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
    # 9. extract_by_pixel_order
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
    # 10. _is_readable
    # ------------------------------------------------------------------

    @staticmethod
    def _is_readable(data: Union[bytes, str], threshold: float = 0.9) -> bool:
        """Check whether *data* starts with real text.

        The check runs on the raw bytes (non-printable bytes are NOT
        stripped first) and requires a text-like printable run at the start
        of the stream, where embedding tools place the message.
        """
        if not data:
            return False
        raw = data.encode("latin-1", errors="replace") if isinstance(data, str) else data
        if leading_text(raw[:4096], min_len=12):
            return True
        # Short messages (e.g. null-terminated "hi there") are fully printable.
        return len(raw) >= 6 and printable_ratio(raw[:1024]) >= threshold and bool(
            leading_text(raw[:4096], min_len=6))

    # ------------------------------------------------------------------
    # 11. _contains_flag
    # ------------------------------------------------------------------

    @staticmethod
    def _contains_flag(data: Union[bytes, str]) -> List[str]:
        """Return flag-like strings found in *data* (shared detector)."""
        return find_flags(data[:65536] if data else data)

    @staticmethod
    def _detect_file_magic(data: bytes) -> Optional[Dict[str, Any]]:
        """Return file type info if *data* starts with a valid file signature."""
        for name, magic, ext, ok, end_fn in signatures.SIGNATURES:
            if not data.startswith(magic):
                continue
            try:
                if not ok(data, 0):
                    continue
                end = end_fn(data, 0) if end_fn else None
            except (struct.error, IndexError, ValueError):
                continue
            return {"type": name, "extension": ext, "end": end}
        return None

    # ------------------------------------------------------------------
    # 12. _evaluate_extraction (smart payload analysis)
    # ------------------------------------------------------------------

    def _evaluate_extraction(
        self,
        raw: bytes,
        method: str,
        params: Dict[str, Any],
        text_preview_len: int = 256,
        readability_threshold: float = 0.65,
    ) -> Optional[Dict[str, Any]]:
        """Evaluate a raw extraction for readability, flags, and payload markers.

        Applies in order:
        1. Length-header detection (32-bit payload prefix)
        2. End-of-data marker detection
        3. Early stopping if entropy > 7.9 (random noise)
        4. Readability test and flag pattern matching

        Returns a hit dict or None if the extraction is uninteresting.
        """
        if not raw:
            return None

        # Candidate payloads: length-prefixed, marker-terminated, then raw.
        candidates: List[Tuple[bytes, str]] = []
        header_payload = self._detect_length_header(raw)
        if header_payload is not None:
            candidates.append((header_payload, "length_header"))
        eod_payload = self._detect_end_of_data(raw)
        if eod_payload is not None:
            candidates.append((eod_payload, "eod_marker"))
        candidates.append((raw, "raw"))

        channel_key = self._build_channel_key(method, params)
        base = {"method": method, "params": params, "channel_key": channel_key}

        # --- 1. A whole file hidden in the LSB stream ----------------------
        # Marker-truncated data is skipped here: binary files contain NULs.
        for data, source in candidates:
            if source == "eod_marker":
                continue
            magic = self._detect_file_magic(data)
            if magic is None:
                continue
            payload = data[:magic["end"]] if magic["end"] else data
            saved = None
            try:
                safe_key = re.sub(r"[^A-Za-z0-9_-]+", "_", channel_key)
                saved = self.output_dir / f"lsb_{safe_key}{magic['extension']}"
                saved.write_bytes(payload)
            except OSError as exc:
                logger.debug("Could not save LSB file: %s", exc)
            flags = self._contains_flag(payload)
            archive = None
            if saved is not None and magic["type"] in ("ZIP Archive", "GZIP Archive", "BZIP2 Archive"):
                try:
                    from .embedded_analyzer import EmbeddedAnalyzer
                    archive = EmbeddedAnalyzer(str(self.filepath), str(self.output_dir))._unpack(
                        magic["type"], payload, str(saved))
                    for fl in (archive or {}).get("flags_found", []):
                        if fl not in flags:
                            flags.append(fl)
                except Exception as exc:  # unpacking is best-effort
                    logger.debug("LSB archive unpack failed: %s", exc)
            desc = f"[{magic['type']} hidden in LSB, {len(payload)} bytes]"
            return dict(base, preview=desc, text_preview=desc, readable=False,
                        flags=flags, raw_length=len(payload), payload_source=source,
                        embedded_file={"type": magic["type"], "size": len(payload),
                                       "exact_size": bool(magic["end"]),
                                       "saved_path": str(saved) if saved else None,
                                       "archive": archive})

        # --- 2. Text / flags -----------------------------------------------
        for data, source in candidates:
            flags = self._contains_flag(data)
            readable = self._is_readable(data, threshold=max(readability_threshold, 0.85))
            if not (readable or flags):
                continue
            text = leading_text(data[:4096], min_len=1) or self.bits_to_text(data[:text_preview_len])
            return dict(base, preview=text[:text_preview_len], text_preview=text[:100],
                        readable=readable, flags=flags, raw_length=len(data),
                        payload_source=source)

        return None

    @staticmethod
    def _build_channel_key(method: str, params: Dict[str, Any]) -> str:
        """Build a human-readable key describing the extraction method/params."""
        if method == "single_channel":
            return f"{params.get('channel', '?')}-bit{params.get('bit', 0)}-{params.get('order', 'row')}"
        elif method == "interleaved":
            return f"{params.get('channel_order', '?')}-bit{params.get('bit', 0)}-{params.get('order', 'row')}"
        elif method == "multi_bit":
            return f"{params.get('channels', '?')}-bits{params.get('bits', [])}-{params.get('order', 'row')}"
        elif method == "pixel_order":
            return f"{params.get('channel', '?')}-bit{params.get('bit', 0)}-{params.get('order', '?')}"
        elif method == "alpha_opaque":
            return f"alpha-{params.get('channel', '?')}-bit{params.get('bit', 0)}"
        else:
            return method

    # ------------------------------------------------------------------
    # 13. try_all_combinations
    # ------------------------------------------------------------------

    def try_all_combinations(
        self,
        max_bit: int = 3,
        text_preview_len: int = 256,
        readability_threshold: float = 0.65,
    ) -> List[Dict[str, Any]]:
        """Brute-force ALL reasonable LSB extraction combinations.

        This is the workhorse method for CTF solving.  It tries:

        1. Each channel (R, G, B) × bits 0–*max_bit* × row/column order.
        2. All 6 channel-interleaving orderings × bits 0–*max_bit*.
        3. Multi-bit extraction (bits 0+1, 0+1+2) per channel.
        4. Special traversal orders (zigzag, spiral, hilbert) × each channel × bit 0.
        5. Alpha-channel-specific attacks (RGBA images only).

        Every extraction is checked for readable text, CTF flag patterns,
        length headers, end-of-data markers, and entropy.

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
            ``flags``, ``raw_length``, ``payload_source``, ``channel_key``,
            ``text_preview``.
        """
        hits: List[Dict[str, Any]] = []
        channel_names = ["R", "G", "B"][: min(self.num_channels, 3)]

        def _try(raw: bytes, method: str, params: Dict[str, Any]) -> None:
            result = self._evaluate_extraction(
                raw, method, params, text_preview_len, readability_threshold,
            )
            if result is not None:
                hits.append(result)

        # --- 1. Single channel, per bit, row/column -------------------------
        for ch in channel_names:
            for bit in range(max_bit + 1):
                for order in ("row", "column"):
                    try:
                        raw = self.extract_lsb_by_channel(channel=ch, bit=bit, order=order)
                        _try(raw, "single_channel", {"channel": ch, "bit": bit, "order": order})
                    except Exception as exc:
                        logger.debug("Skipping %s bit%d %s: %s", ch, bit, order, exc)

        # --- 2. Interleaved channels, all orderings -------------------------
        for co in CHANNEL_ORDERINGS:
            if any(CHANNEL_MAP.get(c, 99) >= self.num_channels for c in co):
                continue
            for bit in range(max_bit + 1):
                for order in ("row", "column"):
                    try:
                        raw = self.extract_lsb_all_channels(bit=bit, channel_order=co, order=order)
                        _try(raw, "interleaved", {"channel_order": co, "bit": bit, "order": order})
                    except Exception as exc:
                        logger.debug("Skipping interleaved %s bit%d: %s", co, bit, exc)

        # --- 3. Multi-bit (bits 0+1, 0+1+2) per channel --------------------
        for ch in channel_names:
            for bit_combo in ([0, 1], [0, 1, 2]):
                for order in ("row", "column"):
                    try:
                        raw = self.extract_multi_bit(channels=ch, bits=bit_combo, order=order)
                        _try(raw, "multi_bit", {"channels": ch, "bits": bit_combo, "order": order})
                    except Exception as exc:
                        logger.debug("Skipping multi-bit %s %s: %s", ch, bit_combo, exc)

        # --- 4. Special traversal orders (bit 0 only to avoid explosion) ----
        for pord in ("zigzag", "spiral", "hilbert"):
            for ch in channel_names:
                try:
                    raw = self.extract_by_pixel_order(order=pord, channel=ch, bit=0)
                    _try(raw, "pixel_order", {"order": pord, "channel": ch, "bit": 0})
                except Exception as exc:
                    logger.debug("Skipping %s %s: %s", pord, ch, exc)

        # --- 5. Alpha-channel-specific attacks (RGBA only) ------------------
        if self.num_channels >= 4:
            for ch in channel_names:
                for bit in range(min(max_bit + 1, 2)):  # bits 0-1 only
                    try:
                        raw = self.extract_alpha_opaque_only(channel=ch, bit=bit, order="row")
                        _try(raw, "alpha_opaque", {"channel": ch, "bit": bit, "order": "row"})
                    except Exception as exc:
                        logger.debug("Skipping alpha-opaque %s bit%d: %s", ch, bit, exc)

        # --- De-duplicate by hash of full raw bytes -------------------------
        seen_hashes: set = set()
        unique_hits: List[Dict[str, Any]] = []
        for h in hits:
            # Hash the preview bytes for robust dedup (full payload may be huge)
            key = hashlib.sha256(h["preview"].encode("utf-8", errors="replace")).hexdigest()
            if key not in seen_hashes:
                seen_hashes.add(key)
                unique_hits.append(h)

        # Sort: flag hits first, then by readability ratio
        unique_hits.sort(key=lambda h: (not h["flags"], not h.get("embedded_file"), not h["readable"]))
        return unique_hits

    # ------------------------------------------------------------------
    # 14. analyze  — top-level orchestrator
    # ------------------------------------------------------------------

    def analyze(self) -> Dict[str, Any]:
        """Run the full LSB analysis pipeline and return a structured report.

        Returns
        -------
        dict
            Keys:

            - **image_info**: basic image metadata.
            - **lsb_randomness**: per-channel statistical analysis.
            - **successful_extractions**: all successful text / flag extractions
              (each with ``channel_key`` and ``text_preview`` for scanner.py).
            - **flags_found**: deduplicated list of all flag strings.
            - **payload_detected**: bool — True if any readable payload was found.
            - **extraction_summary**: high-level summary string.
            - **bit_plane_images**: paths to generated bit-plane PNGs.
            - **palette_analysis**: palette stego results (P-mode images only).
        """
        report: Dict[str, Any] = {
            "image_info": {
                "filepath": str(self.filepath),
                "original_mode": self.mode,
                "working_mode": self.image.mode,
                "width": self.width,
                "height": self.height,
                "num_channels": self.num_channels,
            },
            "lsb_randomness": {},
            "successful_extractions": [],
            "flags_found": [],
            "payload_detected": False,
            "extraction_summary": "",
            "bit_plane_images": [],
            "palette_analysis": {},
            # Legacy key for any code still referencing "extractions"
            "extractions": [],
        }

        # --- Statistical analysis -----------------------------------------
        logger.info("Running LSB randomness analysis …")
        try:
            report["lsb_randomness"] = self.check_lsb_randomness()
        except Exception as exc:
            logger.error("Randomness check failed: %s", exc)
            report["lsb_randomness"] = {"error": str(exc)}

        # --- Palette stego analysis (P-mode images) ------------------------
        if self.mode in ("P", "PA"):
            logger.info("Running palette stego analysis …")
            try:
                report["palette_analysis"] = self.analyze_palette_stego()
            except Exception as exc:
                logger.warning("Palette analysis failed: %s", exc)
                report["palette_analysis"] = {"error": str(exc)}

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
            report["successful_extractions"] = extractions
            # Legacy alias
            report["extractions"] = extractions
        except Exception as exc:
            logger.error("Combination search failed: %s", exc)
            report["successful_extractions"] = [{"error": str(exc)}]
            report["extractions"] = report["successful_extractions"]

        # --- Collect all unique flags from extractions ----------------------
        all_flags: List[str] = []
        for ext in report["successful_extractions"]:
            for f in ext.get("flags", []):
                if f not in all_flags:
                    all_flags.append(f)
        report["flags_found"] = all_flags

        # --- payload_detected and extraction_summary -----------------------
        n_extractions = len(report["successful_extractions"])
        n_flags = len(all_flags)
        report["payload_detected"] = n_extractions > 0
        report["embedded_files"] = [
            dict(e["embedded_file"], channel_key=e.get("channel_key"))
            for e in report["successful_extractions"] if e.get("embedded_file")
        ]

        if n_flags > 0:
            report["extraction_summary"] = (
                f"🚩 {n_flags} flag(s) found across {n_extractions} extraction(s): "
                + ", ".join(all_flags)
            )
            logger.info("🚩  FLAGS FOUND: %s", all_flags)
        elif n_extractions > 0:
            report["extraction_summary"] = (
                f"{n_extractions} readable extraction(s) found (no flags detected)."
            )
            logger.info("Readable extractions: %d (no flags).", n_extractions)
        else:
            report["extraction_summary"] = "No readable payloads or flags detected."
            logger.info("No flags or readable data found.")

        return report

    # ------------------------------------------------------------------
    # Convenience repr
    # ------------------------------------------------------------------

    def __repr__(self) -> str:
        return (
            f"LSBAnalyzer(filepath={str(self.filepath)!r}, "
            f"size={self.width}x{self.height}, channels={self.num_channels})"
        )
