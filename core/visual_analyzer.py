"""
StegXtract - Visual Analyzer Module
=====================================

Generates visual representations and transformations of an image to aid
steganography detection.  Every method saves one or more output images to
``self.output_dir`` and returns metadata about the generated files.

Techniques include:
- Bit-plane extraction (all 8 planes per channel)
- Channel separation (R, G, B, A as grayscale)
- Image inversion (negative)
- Contrast enhancement / histogram equalization
- Sobel edge detection (pure numpy, no OpenCV)
- Random colour-map application for palette analysis
- Pixel-difference images (against a reference)
- Composite visualisation combining channels and key bit planes

Dependencies: Pillow, numpy (NO OpenCV)
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np
from PIL import Image, ImageDraw, ImageFont

logger = logging.getLogger(__name__)


class VisualAnalyzer:
    """Generate visual analysis images for steganography forensics.

    Parameters
    ----------
    image_path : str or Path
        Path to the source image.
    output_dir : str or Path
        Directory where generated images will be saved.  Created automatically
        if it does not exist.

    Raises
    ------
    FileNotFoundError
        If *image_path* does not exist.
    ValueError
        If the file cannot be opened as a valid image.
    """

    # Channel names we always work with internally (RGB, plus A if present)
    _RGB = ("R", "G", "B")
    _RGBA = ("R", "G", "B", "A")

    def __init__(
        self,
        image_path: Union[str, Path],
        output_dir: Union[str, Path],
    ) -> None:
        self.image_path = Path(image_path).resolve()
        self.output_dir = Path(output_dir).resolve()

        if not self.image_path.is_file():
            raise FileNotFoundError(f"Image not found: {self.image_path}")

        try:
            self._img: Image.Image = Image.open(self.image_path)
            self._img.load()
        except Exception as exc:
            raise ValueError(f"Cannot open image: {exc}") from exc

        # Normalise mode
        self._original_mode = self._img.mode
        if self._img.mode == "P":
            self._img = self._img.convert("RGBA")
        elif self._img.mode in ("L", "LA"):
            self._img = self._img.convert("RGB")
        elif self._img.mode not in ("RGB", "RGBA"):
            self._img = self._img.convert("RGB")

        self._has_alpha = self._img.mode == "RGBA"
        self._pixels: np.ndarray = np.array(self._img, dtype=np.uint8)
        self._width, self._height = self._img.size
        self._channel_names: Tuple[str, ...] = (
            self._RGBA if self._has_alpha else self._RGB
        )

        # Ensure output directory exists
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ #
    #  Public methods                                                     #
    # ------------------------------------------------------------------ #

    def generate_bit_planes(
        self, channels: str = "RGB"
    ) -> Dict[str, Any]:
        """Extract and save all 8 bit planes for the requested channels.

        Parameters
        ----------
        channels : str
            Which channels to process.  Any combination of ``R``, ``G``,
            ``B``, ``A``.  Default ``"RGB"`` (24 images).

        Returns
        -------
        dict
            ``files`` – list of saved file paths.
            ``observations`` – any automatically detected notes.
        """
        files: List[str] = []
        observations: List[str] = []

        for ch_char in channels.upper():
            ch_idx = self._channel_index(ch_char)
            if ch_idx is None:
                logger.warning("Channel '%s' not available; skipping.", ch_char)
                continue
            channel_data = self._pixels[..., ch_idx]

            for bit in range(8):
                plane = ((channel_data >> bit) & 1).astype(np.uint8) * 255
                fname = f"bit_plane_{ch_char}_{bit}.png"
                out_path = self.output_dir / fname
                Image.fromarray(plane, mode="L").save(str(out_path))
                files.append(str(out_path))

                # Quick check: if LSB plane has very low or very high density
                if bit == 0:
                    ones_ratio = float(np.count_nonzero(plane) / plane.size)
                    if 0.48 <= ones_ratio <= 0.52:
                        observations.append(
                            f"Channel {ch_char} LSB plane has ~50% ones "
                            f"({ones_ratio:.4f}); possible random payload."
                        )

        return {"files": files, "observations": observations}

    def separate_channels(self) -> Dict[str, Any]:
        """Save each channel as a separate grayscale image.

        Returns
        -------
        dict
            ``files`` – list of saved file paths.
        """
        files: List[str] = []

        for idx, ch_name in enumerate(self._channel_names):
            channel_data = self._pixels[..., idx]
            fname = f"channel_{ch_name}.png"
            out_path = self.output_dir / fname
            Image.fromarray(channel_data, mode="L").save(str(out_path))
            files.append(str(out_path))

        return {"files": files}

    def generate_inverted(self) -> Dict[str, Any]:
        """Generate and save the inverted (negative) image.

        Alpha channel (if present) is preserved unchanged.

        Returns
        -------
        dict
            ``file`` – path to the saved image.
        """
        inverted = self._pixels.copy()
        n_channels = 3  # invert RGB only, not alpha
        inverted[..., :n_channels] = 255 - inverted[..., :n_channels]

        fname = "inverted.png"
        out_path = self.output_dir / fname
        Image.fromarray(inverted, mode=self._img.mode).save(str(out_path))

        return {"file": str(out_path)}

    def enhance_contrast(self) -> Dict[str, Any]:
        """Apply histogram equalisation to each channel independently.

        This reveals hidden patterns that exist at very low contrast.

        Returns
        -------
        dict
            ``file`` – path to the saved enhanced image.
        """
        enhanced = self._pixels.copy()
        n_channels = min(3, enhanced.shape[2]) if enhanced.ndim == 3 else 1

        if enhanced.ndim == 2:
            enhanced = self._histogram_equalize_channel(enhanced)
        else:
            for c in range(n_channels):
                enhanced[..., c] = self._histogram_equalize_channel(
                    enhanced[..., c]
                )

        fname = "enhanced_contrast.png"
        out_path = self.output_dir / fname
        Image.fromarray(enhanced, mode=self._img.mode).save(str(out_path))

        return {"file": str(out_path)}

    def edge_detection(self) -> Dict[str, Any]:
        """Apply Sobel edge detection using pure numpy convolution.

        Converts the image to grayscale, applies horizontal and vertical Sobel
        kernels, and combines the magnitudes.

        Returns
        -------
        dict
            ``file`` – path to the saved edge image.
        """
        # Convert to grayscale using standard luminance weights
        if self._pixels.ndim == 3:
            gray = (
                0.2989 * self._pixels[..., 0].astype(np.float64)
                + 0.5870 * self._pixels[..., 1].astype(np.float64)
                + 0.1140 * self._pixels[..., 2].astype(np.float64)
            )
        else:
            gray = self._pixels.astype(np.float64)

        # Sobel kernels
        kx = np.array([[-1, 0, 1],
                        [-2, 0, 2],
                        [-1, 0, 1]], dtype=np.float64)
        ky = np.array([[-1, -2, -1],
                        [ 0,  0,  0],
                        [ 1,  2,  1]], dtype=np.float64)

        gx = self._convolve2d(gray, kx)
        gy = self._convolve2d(gray, ky)

        magnitude = np.sqrt(gx ** 2 + gy ** 2)
        # Normalise to 0-255
        mag_max = magnitude.max()
        if mag_max > 0:
            magnitude = (magnitude / mag_max * 255).astype(np.uint8)
        else:
            magnitude = magnitude.astype(np.uint8)

        fname = "edge_detection.png"
        out_path = self.output_dir / fname
        Image.fromarray(magnitude, mode="L").save(str(out_path))

        return {"file": str(out_path)}

    def apply_random_colormap(self) -> Dict[str, Any]:
        """Apply a random colour mapping to reveal patterns in palette images.

        Each unique grayscale value (or packed RGB) is mapped to a randomly
        chosen colour, making subtle palette-based steganography visible.

        Returns
        -------
        dict
            ``file`` – path to the saved colour-mapped image.
        """
        rng = np.random.default_rng(seed=42)  # deterministic for reproducibility

        if self._pixels.ndim == 3:
            gray = (
                0.2989 * self._pixels[..., 0].astype(np.float64)
                + 0.5870 * self._pixels[..., 1].astype(np.float64)
                + 0.1140 * self._pixels[..., 2].astype(np.float64)
            ).astype(np.uint8)
        else:
            gray = self._pixels.copy()

        # Generate a random LUT (256 entries → RGB)
        lut = rng.integers(0, 256, size=(256, 3), dtype=np.uint8)

        # Ensure visually distinct by shuffling a well-spaced palette
        hues = np.linspace(0, 255, 256, endpoint=False).astype(np.uint8)
        rng.shuffle(hues)
        for i in range(256):
            # Simple HSV→RGB approximation using hue rotation
            h = float(hues[i]) / 255.0 * 360.0
            lut[i] = self._hsv_to_rgb(h, 0.9, 0.95)

        h, w = gray.shape
        mapped = lut[gray.ravel()].reshape(h, w, 3)

        fname = "random_colormap.png"
        out_path = self.output_dir / fname
        Image.fromarray(mapped, mode="RGB").save(str(out_path))

        return {"file": str(out_path)}

    def generate_difference_image(
        self, other_image_path: Optional[Union[str, Path]] = None
    ) -> Dict[str, Any]:
        """Generate a pixel-difference image.

        If *other_image_path* is given, compute the absolute difference between
        the source and the other image.  Otherwise compute the difference
        between the original and a re-compressed / re-saved version (i.e. the
        image's self-difference after JPEG re-compression artifacts are removed
        is always zero for PNG, so we just return a blank if no reference).

        The difference is amplified (×10) for visibility.

        Returns
        -------
        dict
            ``file`` – path to the saved difference image.
            ``max_diff`` – maximum absolute difference found.
            ``mean_diff`` – mean absolute difference.
        """
        if other_image_path is not None:
            other_path = Path(other_image_path).resolve()
            if not other_path.is_file():
                return {
                    "file": None,
                    "error": f"Reference image not found: {other_path}",
                }
            try:
                other_img = Image.open(other_path)
                other_img.load()
            except Exception as exc:
                return {"file": None, "error": f"Cannot open reference image: {exc}"}

            # Match mode and size
            if other_img.mode != self._img.mode:
                other_img = other_img.convert(self._img.mode)
            if other_img.size != self._img.size:
                other_img = other_img.resize(self._img.size, Image.LANCZOS)

            other_pixels = np.array(other_img, dtype=np.int16)
            source_pixels = self._pixels.astype(np.int16)

            diff = np.abs(source_pixels - other_pixels)
        else:
            # Self-difference: just produce a zero image (useful as placeholder)
            diff = np.zeros_like(self._pixels, dtype=np.int16)

        max_diff = int(diff.max())
        mean_diff = float(np.mean(diff))

        # Amplify for visibility (clamp to 255)
        amplified = np.clip(diff * 10, 0, 255).astype(np.uint8)

        fname = "difference.png"
        out_path = self.output_dir / fname
        Image.fromarray(amplified, mode=self._img.mode).save(str(out_path))

        return {
            "file": str(out_path),
            "max_diff": max_diff,
            "mean_diff": round(mean_diff, 4),
        }

    def combine_channel_visualization(self) -> Dict[str, Any]:
        """Create a single composite image showing all channels + key bit planes.

        Layout (grid):
        ┌──────────┬──────────┬──────────┐
        │ Original │ Red ch.  │ Green ch. │
        ├──────────┼──────────┼──────────┤
        │ Blue ch. │ R LSB    │ G LSB     │
        ├──────────┼──────────┼──────────┤
        │ B LSB    │ Edges    │ Enhanced  │
        └──────────┴──────────┴──────────┘

        Returns
        -------
        dict
            ``file`` – path to the saved composite image.
        """
        # Thumbnail size for each cell
        thumb_w = min(self._width, 400)
        thumb_h = min(self._height, 400)
        # Maintain aspect ratio
        aspect = self._width / self._height
        if aspect > 1:
            thumb_h = int(thumb_w / aspect)
        else:
            thumb_w = int(thumb_h * aspect)
        thumb_size = (max(thumb_w, 1), max(thumb_h, 1))

        cols, rows = 3, 3
        label_height = 20
        cell_w = thumb_size[0]
        cell_h = thumb_size[1] + label_height
        canvas_w = cols * cell_w
        canvas_h = rows * cell_h

        canvas = Image.new("RGB", (canvas_w, canvas_h), color=(30, 30, 30))
        draw = ImageDraw.Draw(canvas)

        # Prepare sub-images
        panels: List[Tuple[Image.Image, str]] = []

        # 1. Original (as RGB thumbnail)
        orig_rgb = self._img.convert("RGB").resize(thumb_size, Image.LANCZOS)
        panels.append((orig_rgb, "Original"))

        # 2-4. R, G, B channels
        for idx, ch_name in enumerate(self._RGB):
            ch_data = self._pixels[..., idx]
            ch_img = Image.fromarray(ch_data, mode="L").convert("RGB").resize(
                thumb_size, Image.LANCZOS
            )
            panels.append((ch_img, f"{ch_name} Channel"))

        # 5-7. R, G, B LSB planes
        for idx, ch_name in enumerate(self._RGB):
            lsb = ((self._pixels[..., idx] & 1) * 255).astype(np.uint8)
            lsb_img = Image.fromarray(lsb, mode="L").convert("RGB").resize(
                thumb_size, Image.LANCZOS
            )
            panels.append((lsb_img, f"{ch_name} LSB"))

        # 8. Edge detection
        if self._pixels.ndim == 3:
            gray = (
                0.2989 * self._pixels[..., 0].astype(np.float64)
                + 0.5870 * self._pixels[..., 1].astype(np.float64)
                + 0.1140 * self._pixels[..., 2].astype(np.float64)
            )
        else:
            gray = self._pixels.astype(np.float64)
        kx = np.array([[-1, 0, 1], [-2, 0, 2], [-1, 0, 1]], dtype=np.float64)
        ky = np.array([[-1, -2, -1], [0, 0, 0], [1, 2, 1]], dtype=np.float64)
        gx = self._convolve2d(gray, kx)
        gy = self._convolve2d(gray, ky)
        mag = np.sqrt(gx ** 2 + gy ** 2)
        mag_max = mag.max()
        if mag_max > 0:
            mag = (mag / mag_max * 255).astype(np.uint8)
        else:
            mag = mag.astype(np.uint8)
        edge_img = Image.fromarray(mag, mode="L").convert("RGB").resize(
            thumb_size, Image.LANCZOS
        )
        panels.append((edge_img, "Edges"))

        # 9. Enhanced contrast
        enhanced = self._pixels.copy()
        for c in range(min(3, enhanced.shape[2]) if enhanced.ndim == 3 else 1):
            if enhanced.ndim == 3:
                enhanced[..., c] = self._histogram_equalize_channel(enhanced[..., c])
            else:
                enhanced = self._histogram_equalize_channel(enhanced)
                break
        enh_img = Image.fromarray(
            enhanced[..., :3] if enhanced.ndim == 3 else enhanced,
            mode="RGB" if enhanced.ndim == 3 else "L",
        ).convert("RGB").resize(thumb_size, Image.LANCZOS)
        panels.append((enh_img, "Enhanced"))

        # Place panels on canvas
        for i, (panel_img, label) in enumerate(panels[: cols * rows]):
            row_i = i // cols
            col_i = i % cols
            x = col_i * cell_w
            y = row_i * cell_h
            canvas.paste(panel_img, (x, y))
            # Draw label background
            draw.rectangle(
                [x, y + thumb_size[1], x + cell_w, y + cell_h],
                fill=(50, 50, 50),
            )
            draw.text(
                (x + 4, y + thumb_size[1] + 2),
                label,
                fill=(220, 220, 220),
            )

        fname = "composite_visualization.png"
        out_path = self.output_dir / fname
        canvas.save(str(out_path))

        return {"file": str(out_path)}

    def analyze(self) -> Dict[str, Any]:
        """Run all visual analysis methods and return a summary.

        Returns
        -------
        dict
            Keys for each method's output plus ``all_files`` listing every
            generated image.
        """
        logger.info("Running full visual analysis on %s", self.image_path.name)

        results: Dict[str, Any] = {
            "image_info": {
                "path": str(self.image_path),
                "width": self._width,
                "height": self._height,
                "mode": self._img.mode,
                "original_mode": self._original_mode,
            },
            "observations": [],
        }

        all_files: List[str] = []

        # 1. Bit planes
        bp = self.generate_bit_planes()
        results["bit_planes"] = bp
        all_files.extend(bp.get("files", []))
        results["observations"].extend(bp.get("observations", []))

        # 2. Channel separation
        cs = self.separate_channels()
        results["channels"] = cs
        all_files.extend(cs.get("files", []))

        # 3. Inverted image
        inv = self.generate_inverted()
        results["inverted"] = inv
        if inv.get("file"):
            all_files.append(inv["file"])

        # 4. Contrast enhancement
        enh = self.enhance_contrast()
        results["enhanced_contrast"] = enh
        if enh.get("file"):
            all_files.append(enh["file"])

        # 5. Edge detection
        ed = self.edge_detection()
        results["edge_detection"] = ed
        if ed.get("file"):
            all_files.append(ed["file"])

        # 6. Random colourmap
        rcm = self.apply_random_colormap()
        results["random_colormap"] = rcm
        if rcm.get("file"):
            all_files.append(rcm["file"])

        # 7. Difference (self-difference placeholder)
        diff = self.generate_difference_image()
        results["difference"] = diff
        if diff.get("file"):
            all_files.append(diff["file"])

        # 8. Composite
        comp = self.combine_channel_visualization()
        results["composite"] = comp
        if comp.get("file"):
            all_files.append(comp["file"])

        results["all_files"] = all_files
        results["total_generated"] = len(all_files)

        return results

    # ------------------------------------------------------------------ #
    #  Private helpers                                                    #
    # ------------------------------------------------------------------ #

    def _channel_index(self, ch_char: str) -> Optional[int]:
        """Map a channel character (R/G/B/A) to its array index, or None."""
        mapping = {name: i for i, name in enumerate(self._channel_names)}
        return mapping.get(ch_char.upper())

    @staticmethod
    def _histogram_equalize_channel(channel: np.ndarray) -> np.ndarray:
        """Apply histogram equalisation to a single uint8 2-D channel.

        Uses the cumulative-distribution-function (CDF) method.
        """
        hist, bins = np.histogram(channel.ravel(), bins=256, range=(0, 256))
        cdf = hist.cumsum()
        # Mask zeros in cdf
        cdf_min = cdf[cdf > 0].min() if np.any(cdf > 0) else 0
        total = channel.size
        denom = total - cdf_min
        if denom <= 0:
            return channel
        # Build look-up table
        lut = ((cdf - cdf_min) / denom * 255.0).clip(0, 255).astype(np.uint8)
        return lut[channel]

    @staticmethod
    def _convolve2d(image: np.ndarray, kernel: np.ndarray) -> np.ndarray:
        """Simple 2-D convolution using numpy (no scipy/OpenCV dependency).

        Zero-pads the borders.  Works only with small kernels (e.g. 3×3).
        """
        kh, kw = kernel.shape
        pad_h, pad_w = kh // 2, kw // 2
        padded = np.pad(image, ((pad_h, pad_h), (pad_w, pad_w)), mode="edge")

        h, w = image.shape
        output = np.zeros_like(image, dtype=np.float64)

        # Vectorised sliding-window multiplication
        for i in range(kh):
            for j in range(kw):
                output += padded[i: i + h, j: j + w] * kernel[i, j]

        return output

    @staticmethod
    def _hsv_to_rgb(h: float, s: float, v: float) -> np.ndarray:
        """Convert HSV (h in [0,360], s,v in [0,1]) to RGB uint8 array."""
        h = h % 360.0
        c = v * s
        x = c * (1 - abs((h / 60.0) % 2 - 1))
        m = v - c

        if h < 60:
            r1, g1, b1 = c, x, 0.0
        elif h < 120:
            r1, g1, b1 = x, c, 0.0
        elif h < 180:
            r1, g1, b1 = 0.0, c, x
        elif h < 240:
            r1, g1, b1 = 0.0, x, c
        elif h < 300:
            r1, g1, b1 = x, 0.0, c
        else:
            r1, g1, b1 = c, 0.0, x

        return np.array(
            [
                int((r1 + m) * 255),
                int((g1 + m) * 255),
                int((b1 + m) * 255),
            ],
            dtype=np.uint8,
        )
