"""
StegXtract — JPEG DCT Steganography Analyzer
=============================================

Detects JPEG-specific steganography by analyzing DCT (Discrete Cosine
Transform) coefficients. Identifies embedding by JSteg, F5, OutGuess,
and other JPEG stego tools.

Techniques:
  1. JSteg detection  — Chi-square on AC coefficient LSBs
  2. F5 detection      — Histogram shrinkage (zero-coefficient anomaly)
  3. OutGuess detection — Histogram discontinuity in unused coefficients
  4. Quantization table fingerprinting — known stego tool signatures
  5. DCT histogram visualization

Dependencies: numpy, Pillow, scipy (optional for chi-square CDF)
"""

import os
import struct
import logging
import hashlib
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from PIL import Image

logger = logging.getLogger("StegXtract.DCTAnalyzer")

# Try scipy for chi-square CDF
try:
    from scipy.stats import chi2 as scipy_chi2
    _HAS_SCIPY = True
except ImportError:
    _HAS_SCIPY = False

# Try matplotlib for histogram visualization
try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    _HAS_MPL = True
except ImportError:
    _HAS_MPL = False


# ---------------------------------------------------------------------------
# Standard JPEG quantization tables (quality 50)
# ---------------------------------------------------------------------------

STANDARD_LUMINANCE_QT = np.array([
    16, 11, 10, 16, 24, 40, 51, 61,
    12, 12, 14, 19, 26, 58, 60, 55,
    14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62,
    18, 22, 37, 56, 68, 109, 103, 77,
    24, 35, 55, 64, 81, 104, 113, 92,
    49, 64, 78, 87, 103, 121, 120, 101,
    72, 92, 95, 98, 112, 100, 103, 99,
], dtype=np.float64).reshape(8, 8)

STANDARD_CHROMINANCE_QT = np.array([
    17, 18, 24, 47, 99, 99, 99, 99,
    18, 21, 26, 66, 99, 99, 99, 99,
    24, 26, 56, 99, 99, 99, 99, 99,
    47, 66, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
], dtype=np.float64).reshape(8, 8)

# Zigzag scan order for 8x8 block
ZIGZAG_ORDER = [
    0,  1,  8, 16,  9,  2,  3, 10,
    17, 24, 32, 25, 18, 11,  4,  5,
    12, 19, 26, 33, 40, 48, 41, 34,
    27, 20, 13,  6,  7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36,
    29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46,
    53, 60, 61, 54, 47, 55, 62, 63,
]


class DCTAnalyzer:
    """JPEG DCT coefficient steganography analyzer.

    Parameters
    ----------
    filepath : str
        Path to the JPEG file.
    output_dir : str
        Directory for saving analysis artifacts (histograms, etc).
    """

    def __init__(self, filepath: str, output_dir: str = "output") -> None:
        self.filepath: str = os.path.abspath(filepath)
        self.output_dir: str = output_dir
        self.filename: str = os.path.basename(filepath)
        self._raw_bytes: bytes = b""
        self._quant_tables: List[np.ndarray] = []
        self._ac_coefficients: np.ndarray = np.array([])
        self._dc_coefficients: np.ndarray = np.array([])
        os.makedirs(output_dir, exist_ok=True)

    # ------------------------------------------------------------------ #
    #  Main entry point                                                    #
    # ------------------------------------------------------------------ #

    def analyze(self) -> Dict[str, Any]:
        """Run full DCT steganography analysis."""
        results: Dict[str, Any] = {
            "dct_info": {},
            "jsteg_detection": {"detected": False, "confidence": 0},
            "f5_detection": {"detected": False, "confidence": 0},
            "outguess_detection": {"detected": False, "confidence": 0},
            "quantization_tables": [],
            "histogram_file": None,
            "overall_verdict": "CLEAN",
            "flags_found": [],
            "confidence_score": 0,
        }

        try:
            with open(self.filepath, "rb") as f:
                self._raw_bytes = f.read()
        except Exception as e:
            results["error"] = f"Cannot read file: {e}"
            return results

        # Verify JPEG
        if self._raw_bytes[:2] != b"\xff\xd8":
            results["error"] = "Not a valid JPEG file"
            return results

        # Step 1: Extract quantization tables from JPEG markers
        self._quant_tables = self._extract_quantization_tables()
        results["quantization_tables"] = self._analyze_quant_tables()

        # Step 2: Extract DCT coefficients via pixel-domain approach
        try:
            self._extract_dct_coefficients()
        except Exception as e:
            logger.debug("DCT extraction failed: %s", e)
            results["error"] = f"DCT extraction failed: {e}"
            return results

        # Step 3: DCT info
        n_ac = len(self._ac_coefficients)
        n_dc = len(self._dc_coefficients)
        zero_ac = int(np.sum(self._ac_coefficients == 0)) if n_ac > 0 else 0
        results["dct_info"] = {
            "total_blocks": n_dc,
            "total_ac_coefficients": n_ac,
            "total_dc_coefficients": n_dc,
            "zero_ac_count": zero_ac,
            "zero_ac_ratio": round(zero_ac / max(n_ac, 1), 4),
        }

        # Step 4: Run detection algorithms
        if n_ac > 100:
            results["jsteg_detection"] = self._detect_jsteg()
            results["f5_detection"] = self._detect_f5()
            results["outguess_detection"] = self._detect_outguess()

        # Step 5: Generate histogram
        results["histogram_file"] = self._generate_histogram()

        # Step 6: Overall verdict
        detections = []
        max_conf = 0
        for key in ("jsteg_detection", "f5_detection", "outguess_detection"):
            det = results[key]
            if det.get("detected"):
                detections.append(key.replace("_detection", "").upper())
                max_conf = max(max_conf, det.get("confidence", 0))

        if detections:
            results["overall_verdict"] = f"STEGO_DETECTED ({', '.join(detections)})"
            results["confidence_score"] = max_conf
        else:
            results["confidence_score"] = max(
                results["jsteg_detection"].get("confidence", 0),
                results["f5_detection"].get("confidence", 0),
                results["outguess_detection"].get("confidence", 0),
            )

        return results

    # ------------------------------------------------------------------ #
    #  Quantization Table Extraction                                       #
    # ------------------------------------------------------------------ #

    def _extract_quantization_tables(self) -> List[np.ndarray]:
        """Parse DQT markers from JPEG to extract quantization tables."""
        tables = []
        data = self._raw_bytes
        pos = 2  # Skip SOI

        while pos < len(data) - 1:
            if data[pos] != 0xFF:
                pos += 1
                continue

            marker = data[pos:pos + 2]
            pos += 2

            if marker == b"\xff\xd9":  # EOI
                break
            if marker == b"\xff\xda":  # SOS — start of scan, stop parsing
                break

            if pos + 2 > len(data):
                break
            length = struct.unpack(">H", data[pos:pos + 2])[0]

            if marker == b"\xff\xdb":  # DQT
                dqt_data = data[pos + 2:pos + length]
                offset = 0
                while offset < len(dqt_data):
                    pq_tq = dqt_data[offset]
                    precision = (pq_tq >> 4) & 0x0F  # 0=8-bit, 1=16-bit
                    table_id = pq_tq & 0x0F
                    offset += 1

                    if precision == 0:
                        # 8-bit values
                        if offset + 64 > len(dqt_data):
                            break
                        values = np.array(list(dqt_data[offset:offset + 64]), dtype=np.float64)
                        offset += 64
                    else:
                        # 16-bit values
                        if offset + 128 > len(dqt_data):
                            break
                        values = np.array(
                            [struct.unpack(">H", dqt_data[offset + i * 2:offset + i * 2 + 2])[0]
                             for i in range(64)],
                            dtype=np.float64,
                        )
                        offset += 128

                    # Reorder from zigzag to natural order
                    qt = np.zeros(64, dtype=np.float64)
                    for i, zi in enumerate(ZIGZAG_ORDER):
                        if i < len(values):
                            qt[zi] = values[i]
                    tables.append(qt.reshape(8, 8))

            pos += length

        return tables

    def _analyze_quant_tables(self) -> List[Dict[str, Any]]:
        """Analyze quantization tables and estimate quality factor."""
        analysis = []
        for i, qt in enumerate(self._quant_tables):
            info: Dict[str, Any] = {
                "table_id": i,
                "values_flat": qt.ravel().tolist()[:16],  # First 16 for report
            }

            # Estimate JPEG quality from luminance table
            ref = STANDARD_LUMINANCE_QT if i == 0 else STANDARD_CHROMINANCE_QT

            # Quality estimation: compare qt[0,0] (DC quantizer) against standard
            if qt[0, 0] > 0:
                # Simplified quality estimation
                ratio = ref[0, 0] / qt[0, 0]
                if ratio >= 1:
                    quality = min(int(50 * ratio), 100)
                else:
                    quality = max(int(50 * ratio), 1)
                info["estimated_quality"] = quality
            else:
                info["estimated_quality"] = -1

            # Check for stego tool fingerprints
            info["known_tool_match"] = self._fingerprint_qt(qt, i)

            analysis.append(info)

        return analysis

    def _fingerprint_qt(self, qt: np.ndarray, table_idx: int) -> str:
        """Check if quantization table matches known stego tool signatures."""
        flat = qt.ravel()

        # Steghide uses specific patterns at low quality
        # F5 typically preserves original QT
        # JSteg doesn't modify QT

        # Check if all values are 1 (quality 100 — suspicious for stego)
        if np.all(flat == 1):
            return "Quality-100 (suspicious — possible stego preparation)"

        # Check if table is standard (unmodified)
        ref = STANDARD_LUMINANCE_QT if table_idx == 0 else STANDARD_CHROMINANCE_QT
        if np.allclose(flat, ref.ravel()):
            return "Standard JPEG (quality 50)"

        return "Custom/Unknown"

    # ------------------------------------------------------------------ #
    #  DCT Coefficient Extraction (Pixel-domain approach)                  #
    # ------------------------------------------------------------------ #

    def _extract_dct_coefficients(self) -> None:
        """Extract DCT coefficients by converting pixel blocks to frequency domain.

        Since direct Huffman decoding is complex, we use Pillow to decode
        the JPEG, split into 8x8 blocks, apply forward DCT, then quantize
        with the extracted quantization tables to recover approximate
        coefficients that would have been in the compressed stream.
        """
        with Image.open(self.filepath) as img:
            # Ask the decoder for YCbCr directly: skipping the RGB round trip
            # keeps the luminance values the IDCT produced.
            try:
                img.draft("YCbCr", img.size)
            except Exception:
                pass
            if img.mode == "RGBA":
                img = img.convert("RGB")
            if img.mode == "L":
                y_channel = np.array(img).astype(np.float64)
            else:
                y_channel = np.array(img.convert("YCbCr"))[:, :, 0].astype(np.float64)

        self._y_channel = y_channel
        quantized = self._quantize_blocks(y_channel)
        self._blocks = quantized

        # Separate DC (index [0,0]) and AC coefficients
        self._dc_coefficients = quantized[:, 0, 0].ravel()

        # AC coefficients: everything except [0,0] in zigzag order
        flat = quantized.reshape(quantized.shape[0], 64)
        self._ac_coefficients = flat[:, ZIGZAG_ORDER[1:]].ravel().astype(np.int32)

    def _quantize_blocks(self, y_channel: np.ndarray) -> np.ndarray:
        """DCT-transform 8x8 luminance blocks and quantize with the file's table."""
        h, w = y_channel.shape
        # Crop to multiple of 8
        h8 = (h // 8) * 8
        w8 = (w // 8) * 8
        y_channel = y_channel[:h8, :w8]

        # Split into 8x8 blocks
        n_blocks_h = h8 // 8
        n_blocks_w = w8 // 8
        blocks = y_channel.reshape(n_blocks_h, 8, n_blocks_w, 8).transpose(0, 2, 1, 3)
        blocks = blocks.reshape(-1, 8, 8)

        # Level shift (subtract 128)
        blocks = blocks - 128.0

        # Apply DCT to each block (vectorized)
        # DCT-II formula for 8x8: C * block * C^T
        dct_matrix = self._build_dct_matrix(8)
        dct_blocks = np.einsum("ij,bjk,lk->bil", dct_matrix, blocks, dct_matrix)

        # Quantize with extracted table
        if self._quant_tables:
            qt = self._quant_tables[0]  # Luminance table
            qt_safe = np.where(qt == 0, 1, qt)  # Avoid division by zero
            return np.round(dct_blocks / qt_safe).astype(np.int32)
        # No QT found, use raw DCT (less accurate but still useful)
        return np.round(dct_blocks).astype(np.int32)

    @staticmethod
    def _build_dct_matrix(n: int) -> np.ndarray:
        """Build an NxN DCT-II transform matrix."""
        mat = np.zeros((n, n), dtype=np.float64)
        for i in range(n):
            for j in range(n):
                if i == 0:
                    mat[i, j] = 1.0 / np.sqrt(n)
                else:
                    mat[i, j] = np.sqrt(2.0 / n) * np.cos(np.pi * (2 * j + 1) * i / (2 * n))
        return mat

    # ------------------------------------------------------------------ #
    #  JSteg Detection                                                     #
    # ------------------------------------------------------------------ #

    def _detect_jsteg(self) -> Dict[str, Any]:
        """Detect JSteg embedding via chi-square test on AC coefficient LSBs.

        JSteg replaces the LSB of non-zero AC coefficients with message bits.
        This creates pairs (2k, 2k+1) with roughly equal frequencies.
        A chi-square test on these pairs reveals the embedding.
        """
        result: Dict[str, Any] = {
            "detected": False,
            "chi_square_stat": 0.0,
            "p_value": 0.0,
            "confidence": 0,
            "details": "",
        }

        # Filter: JSteg only uses non-zero, non-one AC coefficients
        ac = self._ac_coefficients
        usable = ac[(ac != 0) & (ac != 1) & (ac != -1)]

        if len(usable) < 100:
            result["details"] = "Insufficient AC coefficients for JSteg test"
            return result

        # Build histogram of absolute values
        abs_vals = np.abs(usable)
        max_val = min(int(np.max(abs_vals)), 127)

        if max_val < 4:
            result["details"] = "Coefficient range too narrow"
            return result

        # Chi-square on pairs (2k, 2k+1) for k >= 1
        chi_sq = 0.0
        df = 0
        for k in range(1, max_val // 2 + 1):
            count_2k = int(np.sum(abs_vals == 2 * k))
            count_2k1 = int(np.sum(abs_vals == 2 * k + 1))
            expected = (count_2k + count_2k1) / 2.0
            if expected > 5:  # Standard chi-square requirement
                chi_sq += (count_2k - expected) ** 2 / expected
                chi_sq += (count_2k1 - expected) ** 2 / expected
                df += 1

        if df == 0:
            result["details"] = "No valid pairs for chi-square test"
            return result

        result["chi_square_stat"] = round(chi_sq, 4)

        # Calculate p-value
        if _HAS_SCIPY:
            p_value = 1.0 - scipy_chi2.cdf(chi_sq, df)
        else:
            # Approximation: for large df, chi2 ~ Normal(df, sqrt(2*df))
            z = (chi_sq - df) / max(np.sqrt(2 * df), 1e-10)
            p_value = 0.5 * (1 + np.math.erf(-z / np.sqrt(2)))  # type: ignore

        result["p_value"] = round(float(p_value), 6)

        # JSteg embedding makes pairs MORE equal → higher p-value
        # Natural images: pairs are unequal → low p-value
        # Threshold: p > 0.05 suggests JSteg
        if p_value > 0.05:
            result["detected"] = True
            result["confidence"] = min(int(p_value * 100), 95)
            result["details"] = (
                f"Chi-square p-value={p_value:.4f} (>{0.05}) on {df} coefficient pairs. "
                f"AC coefficient LSBs show suspicious uniformity consistent with JSteg embedding."
            )
        else:
            result["confidence"] = max(0, int(p_value * 100))
            result["details"] = f"Chi-square p-value={p_value:.4f} — no JSteg pattern detected"

        return result

    # ------------------------------------------------------------------ #
    #  F5 Detection                                                        #
    # ------------------------------------------------------------------ #

    def _detect_f5(self) -> Dict[str, Any]:
        """Detect F5 embedding via histogram shrinkage analysis.

        F5 uses matrix encoding that causes 'histogram shrinkage':
        the count of zero AC coefficients increases because F5 decrements
        coefficient magnitudes, pushing more values toward zero.
        """
        result: Dict[str, Any] = {
            "detected": False,
            "beta_estimate": 0.0,
            "per_mode_beta": {},
            "actual_zero_ratio": 0.0,
            "confidence": 0,
            "details": "",
        }

        ac = self._ac_coefficients
        blocks = getattr(self, "_blocks", None)
        y = getattr(self, "_y_channel", None)
        if len(ac) < 100 or blocks is None or y is None or blocks.shape[0] < 64:
            result["details"] = "Insufficient coefficients"
            return result
        result["actual_zero_ratio"] = round(float(np.mean(ac == 0)), 4)

        # Coefficients here are recomputed from decoded pixels. With very small
        # quantization steps (quality above ~85) the rounding error swamps the
        # 0/1/2 histogram the estimator relies on, and clean photos score high.
        # F5 writes quality-80 files by default (steps of 4-5 at these modes).
        if self._quant_tables:
            qt = self._quant_tables[0]
            low_steps = min(qt[0, 1], qt[1, 0], qt[1, 1])
            result["low_frequency_q_step"] = float(low_steps)
            if low_steps < 4:
                result["details"] = (
                    f"Skipped: JPEG quality too high for calibration (q-step {low_steps:.0f} < 4); "
                    "F5 output is normally quality ~80."
                )
                result["applicable"] = False
                return result
        result["applicable"] = True

        # Calibration (Fridrich, Goljan & Hogea 2002): cropping 4 pixels breaks
        # the 8x8 grid, and re-quantizing gives an estimate of the cover histogram.
        cal = self._quantize_blocks(y[4:, 4:])
        betas = {}
        for (r, c) in ((0, 1), (1, 0), (1, 1)):
            obs = np.abs(blocks[:, r, c])
            ref = np.abs(cal[:, r, c])
            h0, h1 = float(np.sum(obs == 0)), float(np.sum(obs == 1))
            c0, c1, c2 = (float(np.sum(ref == k)) * obs.size / max(ref.size, 1) for k in (0, 1, 2))
            denom = c1 * c1 + (c2 - c1) ** 2
            if denom <= 0:
                continue
            beta = (c1 * (h0 - c0) + (h1 - c1) * (c2 - c1)) / denom
            betas[f"{r}{c}"] = round(float(beta), 4)
        if not betas:
            result["details"] = "Low-frequency coefficients too sparse for calibration"
            return result

        beta = float(max(0.0, min(1.0, float(np.mean(list(betas.values()))))))
        result["beta_estimate"] = round(beta, 4)
        result["per_mode_beta"] = betas

        # Clean quality-80 photos estimate up to ~0.17 here, so 0.25 is the cut.
        if beta > 0.25:
            result["detected"] = True
            result["confidence"] = min(int(40 + beta * 100), 90)
            result["details"] = (
                f"Calibrated histogram estimate beta={beta:.3f}: low-frequency AC coefficients "
                f"shrank toward zero, consistent with F5 embedding."
            )
        else:
            result["confidence"] = int(beta * 100)
            result["details"] = f"Calibrated F5 estimate beta={beta:.3f} (no shrinkage detected)"

        return result

    # ------------------------------------------------------------------ #
    #  OutGuess Detection                                                  #
    # ------------------------------------------------------------------ #

    def _detect_outguess(self) -> Dict[str, Any]:
        """Detect OutGuess embedding via histogram discontinuity analysis.

        OutGuess embeds data, then corrects the histogram of unused
        coefficients. This correction creates subtle discontinuities
        (step-function patterns) in the coefficient histogram.
        """
        result: Dict[str, Any] = {
            "detected": False,
            "histogram_discontinuity": 0.0,
            "confidence": 0,
            "details": "",
        }

        ac = self._ac_coefficients
        if len(ac) < 500:
            result["details"] = "Insufficient coefficients"
            return result

        # Build histogram of AC coefficients in range [-63, 63]
        hist_range = 63
        bins = np.arange(-hist_range, hist_range + 2)
        hist, _ = np.histogram(ac, bins=bins)

        if len(hist) < 10:
            result["details"] = "Histogram too sparse"
            return result

        # Only well-populated bins carry signal; the sparse tails (counts of
        # 0-10) zigzag by chance in every image. Natural histograms fall off
        # monotonically on each side of zero, so look at |c| >= 1 per side.
        populated = hist >= 50
        zero_idx = hist_range  # bin index of coefficient 0
        sides = []
        right = hist[zero_idx + 1:][populated[zero_idx + 1:]]
        left = hist[:zero_idx][populated[:zero_idx]][::-1]
        for side in (left, right):
            if side.size >= 6:
                sides.append(side.astype(np.float64))
        if not sides:
            result["details"] = "Too few populated histogram bins for OutGuess test"
            return result

        sign_changes = 0
        n_diffs = 0
        diffs_all = []
        for side in sides:
            d = np.diff(side)
            diffs_all.append(d)
            sign_changes += int(np.sum(np.abs(np.diff(np.sign(d))) > 0))
            n_diffs += d.size
        diffs = np.concatenate(diffs_all)
        expected_changes = n_diffs * 0.5  # Random expectation

        discontinuity = sign_changes / max(expected_changes, 1)
        result["histogram_discontinuity"] = round(float(discontinuity), 4)

        # Also check for unnaturally smooth regions (overcorrected)
        smoothness = np.sum(np.abs(diffs) < 2) / max(len(diffs), 1)

        if discontinuity > 1.3 and smoothness > 0.3:
            result["detected"] = True
            result["confidence"] = min(int(discontinuity * 40 + smoothness * 30), 85)
            result["details"] = (
                f"Histogram shows {sign_changes} sign changes (expected ~{expected_changes:.0f}) "
                f"with {smoothness:.1%} unnaturally smooth regions. "
                f"Pattern consistent with OutGuess statistical correction."
            )
        else:
            result["confidence"] = max(0, int((discontinuity - 0.8) * 30))
            result["details"] = f"No significant OutGuess pattern (discontinuity={discontinuity:.2f})"

        return result

    # ------------------------------------------------------------------ #
    #  Histogram Visualization                                             #
    # ------------------------------------------------------------------ #

    def _generate_histogram(self) -> Optional[str]:
        """Generate and save DCT AC coefficient histogram."""
        if not _HAS_MPL or len(self._ac_coefficients) < 10:
            return None

        try:
            ac = self._ac_coefficients
            # Limit range for visualization
            ac_clipped = ac[(ac >= -50) & (ac <= 50)]

            fig, ax = plt.subplots(1, 1, figsize=(10, 4), dpi=100)
            ax.hist(ac_clipped, bins=101, range=(-50, 50), color="#3b82f6",
                    edgecolor="#1e40af", alpha=0.8)
            ax.set_title("DCT AC Coefficient Histogram", fontsize=12, fontweight="bold")
            ax.set_xlabel("Coefficient Value")
            ax.set_ylabel("Frequency")
            ax.axvline(x=0, color="red", linestyle="--", alpha=0.5, label="Zero")
            ax.legend()
            fig.tight_layout()

            path = os.path.join(self.output_dir, "dct_histogram.png")
            fig.savefig(path)
            plt.close(fig)
            return path
        except Exception as e:
            logger.debug("Histogram generation failed: %s", e)
            return None
