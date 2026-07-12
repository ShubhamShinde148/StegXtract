"""
StegXtract - Pixel Analyzer Module
====================================

Statistical pixel-level analysis for steganography detection in images.

Implements multiple well-known steganalysis techniques:
- Histogram analysis with anomaly detection
- Chi-square statistical attack for LSB embedding detection
- Regular-Singular (RS) analysis for message length estimation
- Shannon entropy per channel
- Unique color ratio analysis

Dependencies: Pillow, numpy, scipy
"""

from __future__ import annotations

import logging
import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np
from PIL import Image
from scipy import stats as scipy_stats

logger = logging.getLogger(__name__)


class PixelAnalyzer:
    """Perform statistical pixel-level analysis on an image for stego detection.

    This class loads an image once and provides multiple analysis methods, each
    returning structured dict results.  The ``analyze()`` convenience method
    runs every available technique and aggregates the verdicts.

    Parameters
    ----------
    image_path : str or Path
        Path to the image file to analyse.

    Raises
    ------
    FileNotFoundError
        If *image_path* does not exist.
    ValueError
        If the file cannot be opened as an image.
    """

    # -- Thresholds (class-level so they can be overridden) -------------------
    CHI_SQUARE_CLEAN_THRESHOLD = 0.05
    CHI_SQUARE_STEGO_THRESHOLD = 0.95
    RS_STEGO_THRESHOLD = 0.05  # deviation ratio between R/S under M and -M
    UNIQUE_COLOR_SUSPICIOUS_RATIO = 0.95  # fraction of max possible colours
    ENTROPY_HIGH_THRESHOLD = 7.9  # per-channel, max is 8.0
    HISTOGRAM_SPIKE_ZSCORE = 6.0  # z-score to flag individual bin spikes

    def __init__(self, image_path: Union[str, Path]) -> None:
        self.image_path = Path(image_path).resolve()
        if not self.image_path.is_file():
            raise FileNotFoundError(f"Image not found: {self.image_path}")

        try:
            self._img: Image.Image = Image.open(self.image_path)
            self._img.load()  # force full decode
        except Exception as exc:
            raise ValueError(f"Cannot open image: {exc}") from exc

        # Normalise to RGB / RGBA numpy array (uint8)
        if self._img.mode not in ("RGB", "RGBA", "L", "LA", "P"):
            self._img = self._img.convert("RGB")
        if self._img.mode == "P":
            self._img = self._img.convert("RGB")
        if self._img.mode in ("L", "LA"):
            self._img = self._img.convert("RGB")

        self._pixels: np.ndarray = np.array(self._img, dtype=np.uint8)
        self._channels: List[str] = list(self._img.mode)  # e.g. ['R','G','B']
        self._width, self._height = self._img.size

    # ------------------------------------------------------------------ #
    #  Public analysis methods                                            #
    # ------------------------------------------------------------------ #

    def histogram_analysis(self) -> Dict[str, Any]:
        """Calculate per-channel histograms and flag anomalies.

        Returns
        -------
        dict
            ``histograms``   – 256-bin histogram per channel (list of ints).
            ``stats``        – mean, median, std, min, max per channel.
            ``anomalies``    – list of flagged anomaly descriptions.
            ``verdict``      – 'suspicious' | 'normal'.
        """
        result: Dict[str, Any] = {
            "histograms": {},
            "stats": {},
            "anomalies": [],
            "verdict": "normal",
        }

        for idx, ch_name in enumerate(self._channels):
            channel_data = self._get_channel(idx).ravel()
            hist, _ = np.histogram(channel_data, bins=256, range=(0, 256))
            hist_list = hist.tolist()

            ch_mean = float(np.mean(channel_data))
            ch_median = float(np.median(channel_data))
            ch_std = float(np.std(channel_data))
            ch_min = int(np.min(channel_data))
            ch_max = int(np.max(channel_data))

            result["histograms"][ch_name] = hist_list
            result["stats"][ch_name] = {
                "mean": round(ch_mean, 4),
                "median": round(ch_median, 4),
                "std": round(ch_std, 4),
                "min": ch_min,
                "max": ch_max,
            }

            # --- anomaly checks ---
            # 1) Every value used exactly once → strong indicator of constructed data
            non_zero_bins = int(np.count_nonzero(hist))
            total_pixels = channel_data.size
            if non_zero_bins == 256 and total_pixels == 256:
                result["anomalies"].append(
                    f"Channel {ch_name}: every intensity appears exactly once "
                    f"(permutation pattern)."
                )

            # 2) Perfectly uniform histogram
            if ch_std < 0.01 and total_pixels > 1:
                result["anomalies"].append(
                    f"Channel {ch_name}: near-zero standard deviation ({ch_std:.6f}); "
                    f"flat channel."
                )

            # 3) Individual bin spikes (z-score based)
            if total_pixels > 256:
                hist_mean = np.mean(hist[hist > 0]) if np.any(hist > 0) else 0
                hist_std = np.std(hist[hist > 0]) if np.any(hist > 0) else 1
                if hist_std > 0:
                    z_scores = (hist.astype(np.float64) - hist_mean) / hist_std
                    spike_bins = np.where(z_scores > self.HISTOGRAM_SPIKE_ZSCORE)[0]
                    if spike_bins.size > 0 and spike_bins.size <= 8:
                        result["anomalies"].append(
                            f"Channel {ch_name}: unusual spikes at values "
                            f"{spike_bins.tolist()} (z>{self.HISTOGRAM_SPIKE_ZSCORE:.1f})."
                        )

            # 4) Pairs-of-values (PoV) test: in clean images the counts for
            #    adjacent even/odd pairs are typically similar; large systematic
            #    differences can indicate LSB replacement.
            even_counts = hist[0::2].astype(np.float64)
            odd_counts = hist[1::2].astype(np.float64)
            pair_sums = even_counts + odd_counts
            nonzero_mask = pair_sums > 0
            if np.any(nonzero_mask):
                pair_diffs = np.abs(even_counts - odd_counts)[nonzero_mask]
                pair_sums_nz = pair_sums[nonzero_mask]
                avg_ratio = float(np.mean(pair_diffs / pair_sums_nz))
                if avg_ratio < 0.01 and total_pixels > 1024:
                    result["anomalies"].append(
                        f"Channel {ch_name}: even/odd pair counts almost identical "
                        f"(avg diff ratio {avg_ratio:.6f}); possible LSB embedding."
                    )

        if result["anomalies"]:
            result["verdict"] = "suspicious"

        return result

    def chi_square_attack(self) -> Dict[str, Any]:
        """Chi-square statistical test for LSB steganography detection.

        For each colour channel the pixel intensity histogram is divided into
        128 pairs ``(2i, 2i+1)`` for ``i ∈ [0, 127]``.  Under the hypothesis
        that LSB replacement embedding has occurred, the expected frequency of
        each member of a pair is the average of the pair's observed frequencies.

        A high p-value (close to 1) suggests the even/odd distribution is
        unnaturally balanced → likely LSB stego.

        Returns
        -------
        dict
            Per-channel ``p_value``, ``chi2_statistic``, ``verdict``.
            ``overall_verdict`` – combined assessment.
        """
        results: Dict[str, Any] = {"channels": {}, "overall_verdict": "clean"}
        stego_votes = 0

        for idx, ch_name in enumerate(self._channels):
            channel_data = self._get_channel(idx).ravel()
            hist, _ = np.histogram(channel_data, bins=256, range=(0, 256))

            # Build observed (even and odd bins) and expected arrays
            even_bins = hist[0::2].astype(np.float64)   # values 0,2,4,...,254
            odd_bins  = hist[1::2].astype(np.float64)   # values 1,3,5,...,255
            pair_avgs = (even_bins + odd_bins) / 2.0

            # Filter out pairs where the average is 0 (no data)
            mask = pair_avgs > 0
            if mask.sum() < 2:
                results["channels"][ch_name] = {
                    "chi2_statistic": None,
                    "p_value": None,
                    "degrees_of_freedom": 0,
                    "verdict": "inconclusive",
                    "reason": "insufficient data in histogram pairs",
                }
                continue

            # We must include BOTH even and odd bins in the chi-square test.
            # For each active pair, we have 2 observed categories (even, odd) 
            # and 2 expected categories (avg, avg).
            obs_filtered = np.empty(2 * mask.sum(), dtype=np.float64)
            exp_filtered = np.empty(2 * mask.sum(), dtype=np.float64)
            
            obs_filtered[0::2] = even_bins[mask]
            obs_filtered[1::2] = odd_bins[mask]
            exp_filtered[0::2] = pair_avgs[mask]
            exp_filtered[1::2] = pair_avgs[mask]

            # Since observed and expected contain both even and odd bins,
            # sum(obs_filtered) == sum(exp_filtered) is guaranteed.
            chi2_stat, p_value = scipy_stats.chisquare(obs_filtered, exp_filtered)
            chi2_stat = float(chi2_stat)
            p_value = float(p_value)
            # The degrees of freedom is k - 1 - parameters_estimated.
            # Here k = 2 * mask.sum(). Since we estimate mask.sum() expected values (one for each pair),
            # dof = 2 * mask.sum() - 1 - mask.sum() = mask.sum() - 1.
            dof = int(mask.sum() - 1)

            if p_value > self.CHI_SQUARE_STEGO_THRESHOLD:
                verdict = "likely_stego"
                stego_votes += 1
            elif p_value < self.CHI_SQUARE_CLEAN_THRESHOLD:
                verdict = "clean"
            else:
                verdict = "inconclusive"

            results["channels"][ch_name] = {
                "chi2_statistic": round(chi2_stat, 4),
                "p_value": round(p_value, 6),
                "degrees_of_freedom": dof,
                "verdict": verdict,
            }

        # Overall verdict
        num_channels = len([c for c in results["channels"].values()
                           if c["verdict"] != "inconclusive"])
        if stego_votes > 0 and num_channels > 0:
            if stego_votes / max(num_channels, 1) >= 0.5:
                results["overall_verdict"] = "likely_stego"
            else:
                results["overall_verdict"] = "inconclusive"
        elif all(
            c["verdict"] == "clean"
            for c in results["channels"].values()
            if c["verdict"] != "inconclusive"
        ):
            results["overall_verdict"] = "clean"
        else:
            results["overall_verdict"] = "inconclusive"

        return results

    def rs_analysis(self, group_size: int = 4) -> Dict[str, Any]:
        """Regular-Singular (RS) steganalysis.

        Divides each channel into consecutive groups of *group_size* pixels,
        applies positive and negative flipping masks, computes group smoothness,
        and classifies each group as Regular (R), Singular (S), or Unusable (U).

        By comparing ``R_M`` vs ``R_{-M}`` and ``S_M`` vs ``S_{-M}`` we can
        estimate whether (and how much) LSB embedding has occurred.

        Parameters
        ----------
        group_size : int
            Number of consecutive pixels per group (default 4).

        Returns
        -------
        dict
            Per-channel R, S, U counts under M and -M masks, estimated
            embedded message length (as fraction of capacity), and verdict.
        """
        results: Dict[str, Any] = {"channels": {}, "overall_verdict": "clean"}
        stego_votes = 0

        # Mask M = [0, 1, 1, 0, ...] alternating pattern
        mask_m = np.array([((i + 1) % 2) for i in range(group_size)], dtype=np.int8)
        mask_neg_m = -mask_m

        for idx, ch_name in enumerate(self._channels):
            channel_data = self._get_channel(idx).ravel().astype(np.float64)

            # Trim to a multiple of group_size
            n = (channel_data.size // group_size) * group_size
            if n < group_size * 2:
                results["channels"][ch_name] = {
                    "verdict": "inconclusive",
                    "reason": "image too small for RS analysis",
                }
                continue
            groups = channel_data[:n].reshape(-1, group_size)

            rm, sm, um = self._rs_count(groups, mask_m)
            r_neg_m, s_neg_m, u_neg_m = self._rs_count(groups, mask_neg_m)

            total_groups = groups.shape[0]

            # Estimate message length p̂ using Fridrich et al. formulae
            # Simplified: if R_M ≈ R_{-M} and S_M ≈ S_{-M} → clean
            # If R_M > S_M and R_{-M} ≈ S_{-M} → some embedding
            rm_f = rm / total_groups
            sm_f = sm / total_groups
            r_neg_f = r_neg_m / total_groups
            s_neg_f = s_neg_m / total_groups

            # Estimate using the quadratic method (simplified)
            d0 = rm_f - sm_f
            d1 = r_neg_f - s_neg_f

            estimated_length = 0.0
            if abs(d0 + d1) > 1e-10:
                # p ≈ (d0 - d1) / (d0 + d1) / 2  — simplified linear estimator
                p_hat = (d0 - d1) / (2.0 * (d0 + d1))
                estimated_length = max(0.0, min(1.0, p_hat))
            else:
                # Fallback: check if R and S counts diverge significantly
                estimated_length = 0.0

            if estimated_length > self.RS_STEGO_THRESHOLD:
                verdict = "likely_stego"
                stego_votes += 1
            elif estimated_length > 0.01:
                verdict = "inconclusive"
            else:
                verdict = "clean"

            results["channels"][ch_name] = {
                "R_M": int(rm),
                "S_M": int(sm),
                "U_M": int(um),
                "R_neg_M": int(r_neg_m),
                "S_neg_M": int(s_neg_m),
                "U_neg_M": int(u_neg_m),
                "total_groups": int(total_groups),
                "R_M_fraction": round(rm_f, 6),
                "S_M_fraction": round(sm_f, 6),
                "R_neg_M_fraction": round(r_neg_f, 6),
                "S_neg_M_fraction": round(s_neg_f, 6),
                "estimated_message_length": round(estimated_length, 6),
                "verdict": verdict,
            }

        # Overall
        num_channels = len([c for c in results["channels"].values()
                           if c.get("verdict") != "inconclusive"])
        if stego_votes > 0:
            results["overall_verdict"] = "likely_stego"
        elif num_channels > 0:
            results["overall_verdict"] = "clean"
        else:
            results["overall_verdict"] = "inconclusive"

        return results

    def unique_color_analysis(self) -> Dict[str, Any]:
        """Count unique colours and compare to maximum possible.

        An unusually high ratio of unique colours relative to pixel count
        (especially in small images) can indicate payload embedding.

        Returns
        -------
        dict
            ``unique_colors``, ``total_pixels``, ``max_possible``,
            ``ratio``, ``verdict``.
        """
        # Ensure we work with RGB (drop alpha if present)
        if self._pixels.ndim == 2:
            flat = self._pixels.ravel()
            unique = int(np.unique(flat).size)
            max_possible = 256
        else:
            # Use only first 3 channels (RGB) even if RGBA
            rgb = self._pixels[..., :3].reshape(-1, 3)
            # Pack into single uint32 for fast uniqueness
            packed = (rgb[:, 0].astype(np.uint32) << 16 |
                      rgb[:, 1].astype(np.uint32) << 8 |
                      rgb[:, 2].astype(np.uint32))
            unique = int(np.unique(packed).size)
            max_possible = 256 ** 3  # 16,777,216

        total_pixels = self._width * self._height
        # Effective max is min(total_pixels, max_possible)
        effective_max = min(total_pixels, max_possible)
        ratio = unique / effective_max if effective_max > 0 else 0.0

        if ratio >= self.UNIQUE_COLOR_SUSPICIOUS_RATIO and total_pixels > 256:
            verdict = "suspicious"
        else:
            verdict = "normal"

        return {
            "unique_colors": unique,
            "total_pixels": total_pixels,
            "max_possible_colors": max_possible,
            "effective_max": effective_max,
            "ratio": round(ratio, 6),
            "verdict": verdict,
        }

    def entropy_per_channel(self) -> Dict[str, Any]:
        """Compute Shannon entropy for each colour channel.

        Entropy close to 8.0 bits indicates near-random data, which can be
        a sign of encrypted payload in the LSBs.

        Returns
        -------
        dict
            Per-channel entropy values and a combined verdict.
        """
        results: Dict[str, Any] = {"channels": {}, "verdict": "normal"}
        high_count = 0

        for idx, ch_name in enumerate(self._channels):
            channel_data = self._get_channel(idx).ravel()
            entropy = self._shannon_entropy(channel_data)
            is_high = entropy >= self.ENTROPY_HIGH_THRESHOLD

            results["channels"][ch_name] = {
                "entropy": round(entropy, 6),
                "max_entropy": 8.0,
                "is_high": is_high,
            }
            if is_high:
                high_count += 1

        if high_count > 0:
            results["verdict"] = "suspicious"
            results["note"] = (
                f"{high_count} channel(s) have near-maximum entropy "
                f"(≥{self.ENTROPY_HIGH_THRESHOLD}), suggesting random/encrypted data."
            )

        return results

    def analyze(self) -> Dict[str, Any]:
        """Run all analysis techniques and return aggregated results.

        Returns
        -------
        dict
            Keys: ``image_info``, ``histogram``, ``chi_square``, ``rs_analysis``,
            ``unique_colors``, ``entropy``, ``overall_verdict``.
        """
        logger.info("Running full pixel analysis on %s", self.image_path.name)

        hist = self.histogram_analysis()
        chi2 = self.chi_square_attack()
        rs = self.rs_analysis()
        colors = self.unique_color_analysis()
        entropy = self.entropy_per_channel()

        # Aggregate verdict via majority vote across sub-tests
        verdicts = [
            hist.get("verdict", "normal"),
            chi2.get("overall_verdict", "clean"),
            rs.get("overall_verdict", "clean"),
            colors.get("verdict", "normal"),
            entropy.get("verdict", "normal"),
        ]
        stego_signals = sum(
            1 for v in verdicts if v in ("suspicious", "likely_stego")
        )

        if stego_signals >= 3:
            overall = "likely_stego"
        elif stego_signals >= 1:
            overall = "inconclusive"
        else:
            overall = "clean"

        return {
            "image_info": {
                "path": str(self.image_path),
                "width": self._width,
                "height": self._height,
                "mode": self._img.mode,
                "channels": self._channels,
                "total_pixels": self._width * self._height,
            },
            "histogram": hist,
            "chi_square": chi2,
            "rs_analysis": rs,
            "unique_colors": colors,
            "entropy": entropy,
            "overall_verdict": overall,
            "stego_signals": stego_signals,
            "total_tests": len(verdicts),
        }

    # ------------------------------------------------------------------ #
    #  Private helpers                                                    #
    # ------------------------------------------------------------------ #

    def _get_channel(self, index: int) -> np.ndarray:
        """Return a single channel as a 2-D uint8 array.

        For greyscale images the same data is returned regardless of *index*.
        """
        if self._pixels.ndim == 2:
            return self._pixels
        return self._pixels[..., index]

    @staticmethod
    def _shannon_entropy(data: np.ndarray) -> float:
        """Compute Shannon entropy (bits) of a uint8 array."""
        hist, _ = np.histogram(data, bins=256, range=(0, 256))
        probs = hist.astype(np.float64) / data.size
        # Filter zeros to avoid log2(0)
        probs = probs[probs > 0]
        return float(-np.sum(probs * np.log2(probs)))

    @staticmethod
    def _group_smoothness(group: np.ndarray) -> float:
        """Variation / smoothness of a pixel group.

        Defined as the sum of absolute differences between consecutive pixels.
        """
        return float(np.sum(np.abs(np.diff(group))))

    @staticmethod
    def _flip(value: float, direction: int) -> float:
        """Apply the flipping function used in RS analysis.

        F1:  2k   ↔ 2k+1   (increment least-significant bit)
        F-1: 2k+1 ↔ 2k     (decrement least-significant bit)

        Parameters
        ----------
        value : float
            Pixel intensity.
        direction : int
            +1 for positive flip, -1 for negative flip.
        """
        v = int(round(value))
        if direction == 1:
            # F1: flip LSB  →  XOR with 1 for non-negative, special for 255
            return float(v ^ 1) if 0 <= v <= 255 else value
        elif direction == -1:
            # F-1: shift then flip  →  equivalent to XOR with 1 after adding 1
            # More precisely: F_{-1}(x) = F_1(x) if x is even, F_1(x) if x is odd
            # Standard definition: F_{-1}(2k) = 2k-1, F_{-1}(2k+1) = 2k+2
            # bounded to [0, 255]
            if v % 2 == 0:
                return float(max(0, v - 1))
            else:
                return float(min(255, v + 1))
        return value

    def _apply_mask_flip(
        self, group: np.ndarray, mask: np.ndarray
    ) -> np.ndarray:
        """Apply the RS flipping mask to a pixel group.

        For each position, if mask[i] == 1 apply F1, if mask[i] == -1 apply
        F-1, if 0 leave unchanged.
        """
        result = group.copy()
        for i, m in enumerate(mask):
            if m != 0:
                result[i] = self._flip(result[i], int(m))
        return result

    def _rs_count(
        self, groups: np.ndarray, mask: np.ndarray
    ) -> Tuple[int, int, int]:
        """Count Regular, Singular, Unusable groups under a given mask.

        Parameters
        ----------
        groups : ndarray, shape (n_groups, group_size)
        mask : ndarray, shape (group_size,)

        Returns
        -------
        tuple of (R_count, S_count, U_count)
        """
        r_count = 0
        s_count = 0
        u_count = 0

        for g in groups:
            original_smoothness = self._group_smoothness(g)
            flipped = self._apply_mask_flip(g, mask)
            flipped_smoothness = self._group_smoothness(flipped)

            if flipped_smoothness > original_smoothness:
                r_count += 1
            elif flipped_smoothness < original_smoothness:
                s_count += 1
            else:
                u_count += 1

        return r_count, s_count, u_count
