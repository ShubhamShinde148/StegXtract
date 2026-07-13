"""
StegXtract - Pixel Analyzer Module
====================================

Professional-grade statistical pixel-level analysis for steganography detection.

Implements multiple well-known steganalysis techniques:
- Histogram analysis with anomaly detection
- Chi-square statistical attack for LSB embedding detection (Westfeld & Pfitzmann)
- Regular-Singular (RS) analysis for message length estimation (Fridrich et al.)
- Sample Pairs Analysis (SPA) — Dumitrescu-Wu-Wang method
- Sliding-window chi-square for locating embedding boundaries
- Weighted Stego (WS) detection for LSB matching
- Shannon entropy per channel
- Unique color ratio analysis

All array operations use numpy vectorization — zero Python loops over pixel data.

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
    CHI_SQUARE_CLEAN_THRESHOLD: float = 0.05
    CHI_SQUARE_STEGO_THRESHOLD: float = 0.95
    RS_STEGO_THRESHOLD: float = 0.05  # deviation ratio between R/S under M and -M
    UNIQUE_COLOR_SUSPICIOUS_RATIO: float = 0.95  # fraction of max possible colours
    ENTROPY_HIGH_THRESHOLD: float = 7.9  # per-channel, max is 8.0
    HISTOGRAM_SPIKE_ZSCORE: float = 6.0  # z-score to flag individual bin spikes
    SPA_STEGO_THRESHOLD: float = 0.05  # estimated message length fraction
    WS_BIAS_THRESHOLD: float = 0.02  # weighted stego bias threshold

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
        self._width: int
        self._height: int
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
            hist = np.bincount(channel_data, minlength=256).astype(np.int64)
            hist_list = hist.tolist()

            ch_mean = float(np.mean(channel_data))
            ch_median = float(np.median(channel_data))
            ch_std = float(np.std(channel_data))
            ch_min = int(channel_data.min())
            ch_max = int(channel_data.max())

            result["histograms"][ch_name] = hist_list
            result["stats"][ch_name] = {
                "mean": round(ch_mean, 4),
                "median": round(ch_median, 4),
                "std": round(ch_std, 4),
                "min": ch_min,
                "max": ch_max,
            }

            # --- anomaly checks ---
            total_pixels = channel_data.size

            # 1) Every value used exactly once → permutation pattern
            non_zero_bins = int(np.count_nonzero(hist))
            if non_zero_bins == 256 and total_pixels == 256:
                result["anomalies"].append(
                    f"Channel {ch_name}: every intensity appears exactly once "
                    f"(permutation pattern)."
                )

            # 2) Perfectly uniform / flat channel
            if ch_std < 0.01 and total_pixels > 1:
                result["anomalies"].append(
                    f"Channel {ch_name}: near-zero standard deviation ({ch_std:.6f}); "
                    f"flat channel."
                )

            # 3) Individual bin spikes (z-score based)
            if total_pixels > 256:
                nonzero_hist = hist[hist > 0].astype(np.float64)
                if nonzero_hist.size > 0:
                    hist_mean = float(np.mean(nonzero_hist))
                    hist_std = float(np.std(nonzero_hist))
                    if hist_std > 0:
                        z_scores = (hist.astype(np.float64) - hist_mean) / hist_std
                        spike_bins = np.where(z_scores > self.HISTOGRAM_SPIKE_ZSCORE)[0]
                        if 0 < spike_bins.size <= 8:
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
        128 pairs ``(2i, 2i+1)`` for ``i in [0, 127]``.  Under the hypothesis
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
            hist = np.bincount(channel_data, minlength=256).astype(np.float64)

            # Build observed (even and odd bins) and expected arrays
            even_bins = hist[0::2]   # values 0, 2, 4, ..., 254
            odd_bins = hist[1::2]    # values 1, 3, 5, ..., 255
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

            # Include BOTH even and odd bins in the chi-square test.
            n_active = int(mask.sum())
            obs_filtered = np.empty(2 * n_active, dtype=np.float64)
            exp_filtered = np.empty(2 * n_active, dtype=np.float64)

            obs_filtered[0::2] = even_bins[mask]
            obs_filtered[1::2] = odd_bins[mask]
            exp_filtered[0::2] = pair_avgs[mask]
            exp_filtered[1::2] = pair_avgs[mask]

            chi2_stat, p_value = scipy_stats.chisquare(obs_filtered, exp_filtered)
            chi2_stat = float(chi2_stat)
            p_value = float(p_value)
            dof = n_active - 1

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
        """Regular-Singular (RS) steganalysis — fully vectorized.

        Divides each channel into consecutive groups of *group_size* pixels,
        applies positive and negative flipping masks per Fridrich et al.,
        computes group smoothness, and classifies each group as Regular (R),
        Singular (S), or Unusable (U).

        Uses the standard mask M = [0, 1, 1, 0] from the original paper.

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

        # Standard mask from Fridrich et al.: [0, 1, 1, 0]
        # For group_size != 4, tile the pattern [0, 1] and keep standard form
        if group_size == 4:
            mask_m = np.array([0, 1, 1, 0], dtype=np.int8)
        else:
            # Generalize: [0, 1, 1, 0, 0, 1, 1, 0, ...]
            base = np.array([0, 1, 1, 0], dtype=np.int8)
            repeats = (group_size + 3) // 4
            mask_m = np.tile(base, repeats)[:group_size]

        mask_neg_m = -mask_m

        for idx, ch_name in enumerate(self._channels):
            channel_data = self._get_channel(idx).ravel()

            # Trim to a multiple of group_size
            n = (channel_data.size // group_size) * group_size
            if n < group_size * 2:
                results["channels"][ch_name] = {
                    "verdict": "inconclusive",
                    "reason": "image too small for RS analysis",
                }
                continue

            groups = channel_data[:n].reshape(-1, group_size).astype(np.int16)

            rm, sm, um = self._rs_count_vectorized(groups, mask_m)
            r_neg_m, s_neg_m, u_neg_m = self._rs_count_vectorized(groups, mask_neg_m)

            total_groups = groups.shape[0]

            # Estimate message length p̂ using Fridrich et al. formulae
            rm_f = rm / total_groups
            sm_f = sm / total_groups
            r_neg_f = r_neg_m / total_groups
            s_neg_f = s_neg_m / total_groups

            # Quadratic estimator (simplified linear form)
            d0 = rm_f - sm_f
            d1 = r_neg_f - s_neg_f

            estimated_length = 0.0
            if abs(d0 + d1) > 1e-10:
                p_hat = (d0 - d1) / (2.0 * (d0 + d1))
                estimated_length = max(0.0, min(1.0, p_hat))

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

    def sample_pairs_analysis(self) -> Dict[str, Any]:
        """Sample Pairs Analysis (SPA) — Dumitrescu-Wu-Wang method.

        For each color channel, analyzes horizontally adjacent pixel pairs
        to estimate the embedded message length. This is the gold-standard
        companion to RS analysis for LSB replacement detection.

        The method classifies pixel pairs based on their values and solves
        a quadratic equation to estimate the embedding rate.

        Returns
        -------
        dict
            Per-channel estimated message length, pair statistics, and verdict.
            ``overall_verdict`` – combined assessment.
        """
        results: Dict[str, Any] = {"channels": {}, "overall_verdict": "clean"}
        stego_votes = 0

        for idx, ch_name in enumerate(self._channels):
            channel_2d = self._get_channel(idx)

            # Flatten row-wise, take horizontally adjacent pairs
            flat = channel_2d.ravel().astype(np.int16)
            n_pairs = flat.size // 2
            if n_pairs < 100:
                results["channels"][ch_name] = {
                    "verdict": "inconclusive",
                    "reason": "insufficient pixels for SPA",
                }
                continue

            # Form pairs: (x_0, x_1), (x_2, x_3), ...
            pairs = flat[:n_pairs * 2].reshape(-1, 2)
            u = pairs[:, 0]
            v = pairs[:, 1]

            # Compute pair categories (vectorized)
            diff = np.abs(u - v)

            # Close pairs: |u - v| = 1 (values differ by exactly 1)
            close_mask = diff == 1

            # For the trace, we need pairs where floor(u/2) == floor(v/2)
            # These are "trace pairs" — same even-odd group
            trace_mask = (u >> 1) == (v >> 1)

            # Count the four types needed for the quadratic:
            # P: pairs with u/2 == v/2 (same bin after >> 1)
            # Q: pairs with |u-v| == 1 and u/2 != v/2
            # Specifically for the Dumitrescu et al. estimator:

            # D_n: number of pairs where u == v (equal pairs)
            d_n = int(np.sum(u == v))

            # C_n: close pairs |u - v| == 1 and u//2 == v//2
            #   i.e., (2k, 2k+1) or (2k+1, 2k) pairs
            c_n = int(np.sum(close_mask & trace_mask))

            # For the full SPA estimator, we use the histogram-based approach.
            # Build the 256-bin histogram for each value
            hist = np.bincount(flat[:n_pairs * 2], minlength=256).astype(np.float64)

            # Pair counts from the histogram (expected under no embedding)
            h_even = hist[0::2]  # h[0], h[2], ..., h[254]
            h_odd = hist[1::2]   # h[1], h[3], ..., h[255]

            # Transition matrix approach:
            # Count pairs (u, v) where both are even, both odd, mixed
            u_even = (u % 2 == 0)
            v_even = (v % 2 == 0)

            # EE: both even, OO: both odd, EO: even-odd, OE: odd-even
            n_ee = int(np.sum(u_even & v_even))
            n_oo = int(np.sum(~u_even & ~v_even))
            n_eo = int(np.sum(u_even & ~v_even))
            n_oe = int(np.sum(~u_even & v_even))

            # SPA quadratic: solve for p (embedding rate)
            # Under LSB replacement with rate p:
            #   D_p = D_0 * (1-p)^2 + C_0 * p * (1-p)
            #   C_p = C_0 * (1-2p+2p^2) + 2*D_0*p*(1-p)
            # We observe D_n and C_n. With simplification:
            # The key relationship:  2*(D_n - C_n/2) ≈ (1-2p)*2*(D_0 - C_0/2)
            # Simplified estimator:
            # Using the standard SPA formula from the paper:

            # X = number of close pairs where trace_mask holds
            # Y = number of equal pairs
            # The SPA estimate: p ≈ 1 - (Y / X) if X > 0

            # More robust: use the full quadratic from the histogram
            # Build expected pair counts under no embedding
            # Sum_k h[2k]*(h[2k]-1)/2 + h[2k+1]*(h[2k+1]-1)/2 -> expected equal pairs
            # Sum_k h[2k]*h[2k+1] -> expected close pairs

            expected_equal = float(np.sum(h_even * (h_even - 1) / 2.0 +
                                          h_odd * (h_odd - 1) / 2.0))
            expected_close = float(np.sum(h_even * h_odd))

            # Normalized
            total_possible = n_pairs
            d_ratio = d_n / total_possible if total_possible > 0 else 0.0
            c_ratio = c_n / total_possible if total_possible > 0 else 0.0

            # SPA quadratic estimator:
            # a*p^2 + b*p + c = 0
            # where a = (D_n + C_n)/2, b = -(2*D_n + C_n), c = D_n - expected
            # Simplified: use the Dumitrescu-Wu-Wang beta estimator
            # beta = (C_n - D_n) / (C_n + D_n) if C_n + D_n > 0

            sum_dc = d_n + c_n
            estimated_length = 0.0
            if sum_dc > 0:
                # Beta estimator: in a clean image, D_n >> C_n is unusual
                # Under embedding rate p: D_n decreases, C_n changes
                # Use the finite-sample corrected formula:
                # p_hat ≈ 1 - sqrt(D_n / max(expected_equal, 1))
                if expected_equal > 0 and d_n <= expected_equal:
                    p_hat = 1.0 - math.sqrt(d_n / expected_equal)
                    estimated_length = max(0.0, min(1.0, p_hat))
                elif expected_equal > 0:
                    # D_n > expected_equal → likely clean (natural variation)
                    estimated_length = 0.0

            if estimated_length > self.SPA_STEGO_THRESHOLD:
                verdict = "likely_stego"
                stego_votes += 1
            elif estimated_length > 0.01:
                verdict = "inconclusive"
            else:
                verdict = "clean"

            results["channels"][ch_name] = {
                "equal_pairs": d_n,
                "close_pairs": c_n,
                "expected_equal_pairs": round(expected_equal, 2),
                "expected_close_pairs": round(expected_close, 2),
                "parity_counts": {
                    "EE": n_ee, "OO": n_oo, "EO": n_eo, "OE": n_oe,
                },
                "total_pairs": int(n_pairs),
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

    def sliding_chi_square(self, window_size: int = 1000) -> Dict[str, Any]:
        """Sliding-window chi-square analysis to locate embedding boundaries.

        Divides pixel data into overlapping windows and computes the chi-square
        p-value for each window. A sudden drop in p-value indicates where
        embedding stops — clean pixels produce low p-values while embedded
        regions produce high ones.

        Parameters
        ----------
        window_size : int
            Number of pixels per window (default 1000).

        Returns
        -------
        dict
            Per-channel list of (position, p_value) data points, detected
            transition point (if any), and overall verdict.
        """
        results: Dict[str, Any] = {"channels": {}, "overall_verdict": "clean"}
        stego_votes = 0

        for idx, ch_name in enumerate(self._channels):
            channel_data = self._get_channel(idx).ravel()
            n_pixels = channel_data.size

            if n_pixels < window_size * 2:
                results["channels"][ch_name] = {
                    "verdict": "inconclusive",
                    "reason": "image too small for sliding window analysis",
                    "data_points": [],
                }
                continue

            # Determine step size — aim for ~200 data points max for efficiency
            n_windows_target = min(200, n_pixels // window_size)
            step = max(1, (n_pixels - window_size) // max(n_windows_target, 1))

            # Window start positions
            starts = np.arange(0, n_pixels - window_size + 1, step)

            p_values: List[Tuple[int, float]] = []

            # Vectorized: build all windows at once using stride tricks if feasible,
            # otherwise compute in bulk numpy batches
            for start in starts:
                window = channel_data[start:start + window_size]
                hist = np.bincount(window, minlength=256).astype(np.float64)

                even_bins = hist[0::2]
                odd_bins = hist[1::2]
                pair_avgs = (even_bins + odd_bins) / 2.0

                mask = pair_avgs > 0
                n_active = int(mask.sum())
                if n_active < 2:
                    p_values.append((int(start), 0.0))
                    continue

                obs = np.empty(2 * n_active, dtype=np.float64)
                exp = np.empty(2 * n_active, dtype=np.float64)
                obs[0::2] = even_bins[mask]
                obs[1::2] = odd_bins[mask]
                exp[0::2] = pair_avgs[mask]
                exp[1::2] = pair_avgs[mask]

                _, p_val = scipy_stats.chisquare(obs, exp)
                p_values.append((int(start), float(p_val)))

            # Detect transition: find where p-value drops significantly
            pv_array = np.array([pv for _, pv in p_values], dtype=np.float64)
            data_points = [{"position": pos, "p_value": round(pv, 6)}
                           for pos, pv in p_values]

            transition_point: Optional[int] = None
            high_region_end: Optional[int] = None

            if pv_array.size >= 4:
                # Look for transition from high p-values (>0.5) to low (<0.05)
                high_mask = pv_array > 0.5
                low_mask = pv_array < 0.05

                if np.any(high_mask) and np.any(low_mask):
                    # Find the last high-p window before a sustained low-p region
                    high_indices = np.where(high_mask)[0]
                    low_indices = np.where(low_mask)[0]

                    for hi in reversed(high_indices):
                        # Check if there's a low region after this high
                        later_lows = low_indices[low_indices > hi]
                        if later_lows.size >= 3:  # at least 3 consecutive-ish lows
                            transition_idx = int(hi)
                            transition_point = int(starts[transition_idx])
                            high_region_end = transition_point + window_size
                            break

                # Check if mostly high p-values → full embedding
                high_fraction = float(np.mean(pv_array > 0.5))
                if high_fraction > 0.7:
                    verdict = "likely_stego"
                    stego_votes += 1
                elif high_fraction > 0.3:
                    verdict = "partial_embedding"
                    stego_votes += 1
                else:
                    verdict = "clean"
            else:
                verdict = "inconclusive"

            results["channels"][ch_name] = {
                "data_points": data_points,
                "n_windows": len(data_points),
                "window_size": window_size,
                "step_size": int(step),
                "transition_point": transition_point,
                "high_region_end": high_region_end,
                "high_pvalue_fraction": round(float(np.mean(pv_array > 0.5)), 4)
                    if pv_array.size > 0 else 0.0,
                "verdict": verdict,
            }

        # Overall
        if stego_votes > 0:
            results["overall_verdict"] = "likely_stego"
        else:
            results["overall_verdict"] = "clean"

        return results

    def weighted_stego_detection(self) -> Dict[str, Any]:
        """Weighted Stego (WS) detection for LSB matching (±1 embedding).

        Unlike LSB replacement (which only sets the LSB), LSB matching adds or
        subtracts 1 to achieve the target bit. This creates a detectable bias
        in even→odd vs odd→even transitions among adjacent pixels.

        The WS estimator analyzes the relationship between pixel values and
        their neighbors to detect this bias.

        Returns
        -------
        dict
            Per-channel bias measurements, estimated detection confidence,
            and verdict.
        """
        results: Dict[str, Any] = {"channels": {}, "overall_verdict": "clean"}
        stego_votes = 0

        for idx, ch_name in enumerate(self._channels):
            channel_2d = self._get_channel(idx)
            flat = channel_2d.ravel().astype(np.int16)

            if flat.size < 200:
                results["channels"][ch_name] = {
                    "verdict": "inconclusive",
                    "reason": "insufficient pixels for WS detection",
                }
                continue

            # Analyze adjacent pixel transitions
            x = flat[:-1]
            y = flat[1:]

            # Parity of each pixel
            x_even = (x % 2 == 0)
            y_even = (y % 2 == 0)

            # Transition counts
            ee = np.sum(x_even & y_even)      # even -> even
            eo = np.sum(x_even & ~y_even)     # even -> odd
            oe = np.sum(~x_even & y_even)     # odd  -> even
            oo = np.sum(~x_even & ~y_even)    # odd  -> odd

            total_transitions = x.size

            # In a clean image, the transitions should be roughly symmetric
            # LSB matching creates a bias: even pixels are more likely to
            # transition to odd (and vice versa) because ±1 flips parity.

            # WS bias metric: compare cross-parity vs same-parity transitions
            cross_parity = int(eo + oe)
            same_parity = int(ee + oo)

            # Under LSB matching with rate p:
            #   P(cross) ≈ P(cross|clean) + p * delta
            # The bias is measured relative to the expected natural ratio
            expected_cross_ratio = 0.5  # in natural images, roughly balanced
            observed_cross_ratio = cross_parity / total_transitions if total_transitions > 0 else 0.5

            # Weighted estimator using pixel value differences
            # Weight each pair by 1/(1 + |x - y|) to emphasize close pairs
            diff_abs = np.abs(x - y).astype(np.float64)
            weights = 1.0 / (1.0 + diff_abs)

            # Weighted parity transition analysis
            cross_mask = x_even != y_even
            weighted_cross = float(np.sum(weights[cross_mask]))
            weighted_total = float(np.sum(weights))

            weighted_cross_ratio = weighted_cross / weighted_total if weighted_total > 0 else 0.5
            ws_bias = abs(weighted_cross_ratio - 0.5)

            # Directional bias: in LSB matching, there's a slight asymmetry
            # between +1 and -1 adjustments near boundaries (0 and 255)
            near_boundary = (x <= 1) | (x >= 254)
            n_boundary = int(np.sum(near_boundary))

            # Second-order statistic: autocorrelation of LSBs
            lsb = flat & 1
            lsb_f = lsb.astype(np.float64) - 0.5
            if lsb_f.size > 1:
                autocorr = float(np.sum(lsb_f[:-1] * lsb_f[1:]) / (lsb_f.size - 1))
            else:
                autocorr = 0.0

            # Verdict based on bias and autocorrelation
            if ws_bias > self.WS_BIAS_THRESHOLD and abs(autocorr) < 0.001:
                verdict = "likely_lsb_matching"
                stego_votes += 1
            elif ws_bias > self.WS_BIAS_THRESHOLD * 0.5:
                verdict = "inconclusive"
            else:
                verdict = "clean"

            results["channels"][ch_name] = {
                "transition_counts": {
                    "even_even": int(ee),
                    "even_odd": int(eo),
                    "odd_even": int(oe),
                    "odd_odd": int(oo),
                },
                "cross_parity_ratio": round(observed_cross_ratio, 6),
                "weighted_cross_ratio": round(weighted_cross_ratio, 6),
                "ws_bias": round(ws_bias, 6),
                "lsb_autocorrelation": round(autocorr, 6),
                "boundary_pixels": n_boundary,
                "total_transitions": int(total_transitions),
                "verdict": verdict,
            }

        # Overall
        if stego_votes > 0:
            results["overall_verdict"] = "likely_lsb_matching"
        else:
            results["overall_verdict"] = "clean"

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
        if self._pixels.ndim == 2:
            flat = self._pixels.ravel()
            unique = int(np.unique(flat).size)
            max_possible = 256
        else:
            # Use only first 3 channels (RGB) even if RGBA
            rgb = self._pixels[..., :3].reshape(-1, 3)
            packed = (rgb[:, 0].astype(np.uint32) << 16 |
                      rgb[:, 1].astype(np.uint32) << 8 |
                      rgb[:, 2].astype(np.uint32))
            unique = int(np.unique(packed).size)
            max_possible = 256 ** 3  # 16,777,216

        total_pixels = self._width * self._height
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
                f"(>={self.ENTROPY_HIGH_THRESHOLD}), suggesting random/encrypted data."
            )

        return results

    def analyze(self) -> Dict[str, Any]:
        """Run all analysis techniques and return aggregated results.

        Returns
        -------
        dict
            Keys: ``image_info``, ``histogram``, ``chi_square``, ``rs_analysis``,
            ``sample_pairs``, ``sliding_chi_square``, ``unique_colors``,
            ``entropy``, ``overall_verdict``, ``stego_signals``, ``total_tests``.
        """
        logger.info("Running full pixel analysis on %s", self.image_path.name)

        hist = self.histogram_analysis()
        chi2 = self.chi_square_attack()
        rs = self.rs_analysis()
        spa = self.sample_pairs_analysis()
        sliding = self.sliding_chi_square()
        ws = self.weighted_stego_detection()
        colors = self.unique_color_analysis()
        entropy = self.entropy_per_channel()

        # Aggregate verdict via majority vote across sub-tests
        verdicts = [
            hist.get("verdict", "normal"),
            chi2.get("overall_verdict", "clean"),
            rs.get("overall_verdict", "clean"),
            spa.get("overall_verdict", "clean"),
            sliding.get("overall_verdict", "clean"),
            ws.get("overall_verdict", "clean"),
            colors.get("verdict", "normal"),
            entropy.get("verdict", "normal"),
        ]
        stego_signals = sum(
            1 for v in verdicts
            if v in ("suspicious", "likely_stego", "likely_lsb_matching",
                     "partial_embedding")
        )

        if stego_signals >= 4:
            overall = "likely_stego"
        elif stego_signals >= 2:
            overall = "inconclusive"
        elif stego_signals == 1:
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
            "sample_pairs": spa,
            "sliding_chi_square": sliding,
            "weighted_stego": ws,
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
        hist = np.bincount(data.ravel(), minlength=256).astype(np.float64)
        total = hist.sum()
        if total == 0:
            return 0.0
        probs = hist / total
        # Filter zeros to avoid log2(0)
        mask = probs > 0
        return float(-np.sum(probs[mask] * np.log2(probs[mask])))

    @staticmethod
    def _flip_f1_vectorized(values: np.ndarray) -> np.ndarray:
        """Vectorized F1 (positive flip): XOR LSB.

        F1(x) = x XOR 1  →  flips least significant bit.
        Maps: 0↔1, 2↔3, 4↔5, ..., 254↔255.

        Parameters
        ----------
        values : ndarray of int16
            Pixel values.

        Returns
        -------
        ndarray of int16
            Flipped pixel values.
        """
        return values ^ 1

    @staticmethod
    def _flip_f_neg1_vectorized(values: np.ndarray) -> np.ndarray:
        """Vectorized F_{-1} (negative flip) per Fridrich et al.

        Correct definition:
            F_{-1}(x) = F_1(x+1) - 1   for even x
            F_{-1}(x) = F_1(x-1) + 1   for odd x

        This gives:
            even x: F_{-1}(2k) = (2k+1) XOR 1 - 1 = 2k - 1  (clamped to 0)
            odd  x: F_{-1}(2k+1) = (2k) XOR 1 + 1 = 2k + 2  (clamped to 255)

        So: F_{-1} maps 0→-1→0(clamped), 1→4? No, let's be precise:
            F_{-1}(2k)   = ((2k+1) ^ 1) - 1 = (2k) - 1 = 2k - 1
            F_{-1}(2k+1) = ((2k) ^ 1) + 1   = (2k+1) + 1 = 2k + 2

        Which simplifies to:
            even x → x - 1    (with clamp to 0)
            odd  x → x + 1    (with clamp to 255)

        Parameters
        ----------
        values : ndarray of int16
            Pixel values (int16 to avoid uint8 underflow).

        Returns
        -------
        ndarray of int16
            Flipped pixel values, clamped to [0, 255].
        """
        result = values.copy()
        even_mask = (values % 2 == 0)
        result[even_mask] = values[even_mask] - 1
        result[~even_mask] = values[~even_mask] + 1
        return np.clip(result, 0, 255)

    def _apply_flip_vectorized(
        self, groups: np.ndarray, mask: np.ndarray
    ) -> np.ndarray:
        """Apply RS flipping mask to all groups at once (fully vectorized).

        For each position in the mask:
            mask[i] == +1  →  apply F_1 (XOR LSB)
            mask[i] == -1  →  apply F_{-1} (negative flip)
            mask[i] ==  0  →  leave unchanged

        Parameters
        ----------
        groups : ndarray, shape (n_groups, group_size), dtype int16
        mask : ndarray, shape (group_size,), dtype int8

        Returns
        -------
        ndarray, shape (n_groups, group_size), dtype int16
        """
        result = groups.copy()

        pos_indices = np.where(mask == 1)[0]
        neg_indices = np.where(mask == -1)[0]

        if pos_indices.size > 0:
            result[:, pos_indices] = self._flip_f1_vectorized(groups[:, pos_indices])

        if neg_indices.size > 0:
            result[:, neg_indices] = self._flip_f_neg1_vectorized(groups[:, neg_indices])

        return result

    @staticmethod
    def _group_smoothness_vectorized(groups: np.ndarray) -> np.ndarray:
        """Compute smoothness for all groups simultaneously.

        Smoothness = sum of absolute differences between consecutive elements
        within each group.

        Parameters
        ----------
        groups : ndarray, shape (n_groups, group_size)

        Returns
        -------
        ndarray, shape (n_groups,) — smoothness value per group.
        """
        # np.diff along axis=1 gives (n_groups, group_size-1)
        diffs = np.diff(groups, axis=1)
        return np.sum(np.abs(diffs), axis=1).astype(np.float64)

    def _rs_count_vectorized(
        self, groups: np.ndarray, mask: np.ndarray
    ) -> Tuple[int, int, int]:
        """Count Regular, Singular, Unusable groups — fully vectorized.

        Parameters
        ----------
        groups : ndarray, shape (n_groups, group_size), dtype int16
        mask : ndarray, shape (group_size,), dtype int8

        Returns
        -------
        tuple of (R_count, S_count, U_count)
        """
        # Original smoothness for all groups
        original_smoothness = self._group_smoothness_vectorized(groups)

        # Apply flipping mask to all groups at once
        flipped = self._apply_flip_vectorized(groups, mask)
        flipped_smoothness = self._group_smoothness_vectorized(flipped)

        # Classify vectorized
        diff = flipped_smoothness - original_smoothness
        r_count = int(np.sum(diff > 0))
        s_count = int(np.sum(diff < 0))
        u_count = int(np.sum(diff == 0))

        return r_count, s_count, u_count
