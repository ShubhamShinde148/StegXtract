"""
StegXtract v2.1 — Master Scanner Orchestrator
===============================================

Runs all analyzer modules in sequence, counts findings, aggregates results,
and respects scan mode (quick/normal/deep/nuclear).

Scan Steps:
  1. File Analysis           7. Statistical Pixel Analysis
  2. Metadata Analysis       8. Visual Analysis (skippable)
  3. Strings Analysis        9. Embedded Files Extraction
  4. Hex Analysis           10. Encoding Detection
  5. Format-Specific        11. External Tools (skippable)
  6. LSB Analysis           12. Audio Analysis (if audio)
                            13. Video Analysis (if video)
                            14. DCT Analysis (if JPEG)
                            15. Nuclear Scan (if nuclear mode)
"""

import os
import time
import logging
from typing import Any, Dict

from .file_analyzer import FileAnalyzer
from .metadata_analyzer import MetadataAnalyzer
from .string_analyzer import StringAnalyzer
from .hex_analyzer import HexAnalyzer
from .lsb_analyzer import LSBAnalyzer
from .pixel_analyzer import PixelAnalyzer
from .visual_analyzer import VisualAnalyzer
from .png_analyzer import PNGAnalyzer
from .jpeg_analyzer import JPEGAnalyzer
from .gif_analyzer import GIFAnalyzer
from .embedded_analyzer import EmbeddedAnalyzer
from .encoding_detector import EncodingDetector
from .external_tools import ExternalToolsRunner

# Audio analyzer — optional import (may not exist yet)
try:
    from .audio_analyzer import AudioAnalyzer
    _HAS_AUDIO = True
except ImportError:
    _HAS_AUDIO = False

# Video analyzer — optional import
try:
    from .video_analyzer import VideoAnalyzer
    _HAS_VIDEO = True
except ImportError:
    _HAS_VIDEO = False

# DCT analyzer — optional import
try:
    from .dct_analyzer import DCTAnalyzer
    _HAS_DCT = True
except ImportError:
    _HAS_DCT = False

from utils.colors import (
    banner, success, error, info, warning,
    section_header, finding, progress,
)

logger = logging.getLogger("stegxtract.scanner")


class StegXtractScanner:
    """Master scanner orchestrator running all stego forensic checks.

    Parameters
    ----------
    filepath : str
        Path to the image to scan.
    output_dir : str, optional
        Where to write reports and extracted files.
    mode : str
        ``'quick'`` — skip slow operations (pixel stats, visual, deep LSB).
        ``'normal'`` — standard analysis.
        ``'deep'`` — exhaustive brute-force, all traversals, max analysis.
    wordlist : str, optional
        Custom wordlist path for brute-force attacks.
    no_visual : bool
        Skip visual analysis (bit planes, channels).
    no_external : bool
        Skip running external CLI tools.
    """

    def __init__(
        self,
        filepath: str,
        output_dir: str = None,
        mode: str = "normal",
        wordlist: str = None,
        no_visual: bool = False,
        no_external: bool = False,
    ):
        self.filepath = os.path.abspath(filepath)
        self.filename = os.path.basename(filepath)
        self.output_dir = os.path.abspath(
            output_dir or os.path.join("output", os.path.splitext(self.filename)[0])
        )
        self.mode = mode
        self.wordlist = wordlist
        self.no_visual = no_visual
        self.no_external = no_external
        self.results: Dict[str, Any] = {}
        self.findings_count = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        self.scan_duration = 0.0
        os.makedirs(self.output_dir, exist_ok=True)

    # ------------------------------------------------------------------ #
    #  Helpers                                                            #
    # ------------------------------------------------------------------ #

    def _detect_image_type(self) -> str:
        """Determine image format from magic bytes in the file_analysis results."""
        # Reuse Step 1 results if available, avoid redundant FileAnalyzer
        fa_res = self.results.get("file_analysis", {})
        magic_info = fa_res.get("magic_bytes", {})
        desc = magic_info.get("detected_type", "").lower()

        if not desc:
            # Fallback: quick magic byte check
            try:
                analyzer = FileAnalyzer(self.filepath)
                res = analyzer.detect_magic_bytes()
                desc = res.get("detected_type", "").lower()
            except Exception:
                return "unknown"

        for fmt in ("png", "jpeg", "jpg", "gif", "bmp", "tiff", "webp"):
            if fmt in desc:
                return "jpeg" if fmt == "jpg" else fmt
        # Audio formats
        for fmt in ("wav", "mp3", "flac", "ogg", "aiff"):
            if fmt in desc:
                return fmt
        return "unknown"

    def _is_audio_file(self) -> bool:
        """Check if the target file is an audio file."""
        ext = os.path.splitext(self.filepath)[1].lower()
        audio_exts = {'.wav', '.mp3', '.flac', '.ogg', '.aiff', '.aac', '.wma', '.m4a'}
        if ext in audio_exts:
            return True
        fa_res = self.results.get("file_analysis", {})
        desc = fa_res.get("magic_bytes", {}).get("detected_type", "").lower()
        return any(fmt in desc for fmt in ("wav", "audio", "mp3", "flac", "ogg", "aiff"))

    def _is_video_file(self) -> bool:
        """Check if the target file is a video file."""
        ext = os.path.splitext(self.filepath)[1].lower()
        video_exts = {'.gif', '.mp4', '.avi', '.mkv', '.webm', '.mov', '.flv'}
        if ext in video_exts:
            return True
        fa_res = self.results.get("file_analysis", {})
        desc = fa_res.get("magic_bytes", {}).get("detected_type", "").lower()
        return any(fmt in desc for fmt in ("mp4", "avi", "mkv", "webm", "mov", "video"))

    def increment_findings(self, severity: str) -> None:
        """Increment the finding counter for a severity level."""
        sev = severity.lower()
        if sev in self.findings_count:
            self.findings_count[sev] += 1

    def _is_quick(self) -> bool:
        return self.mode == "quick"

    def _is_deep(self) -> bool:
        return self.mode in ("deep", "nuclear")

    def _is_nuclear(self) -> bool:
        return self.mode == "nuclear"

    # ------------------------------------------------------------------ #
    #  Master Scan                                                        #
    # ------------------------------------------------------------------ #

    def scan(self) -> Dict[str, Any]:
        """Orchestrate all scans sequentially and return aggregated results."""
        banner()
        info(f"Starting A-to-Z comprehensive scan of: {self.filepath}")
        info(f"Output reports and extracted files will be saved in: {self.output_dir}")
        info(f"Scan mode: {self.mode.upper()}")
        print("-" * 75)

        self.start_time = time.time()

        # Calculate total steps dynamically
        steps_total = 11  # base: 11 steps
        skip_visual = self.no_visual or self._is_quick()
        skip_external = self.no_external
        is_audio = self._is_audio_file()

        is_video = self._is_video_file()

        if skip_visual:
            steps_total -= 1
        if skip_external:
            steps_total -= 1
        if is_audio and _HAS_AUDIO:
            steps_total += 1  # Add audio step
        if is_video and _HAS_VIDEO:
            steps_total += 1  # Add video step

        # JPEG DCT analysis step
        is_jpeg = os.path.splitext(self.filepath)[1].lower() in ('.jpg', '.jpeg')
        if is_jpeg and _HAS_DCT:
            steps_total += 1

        # Nuclear mode adds extra step
        if self._is_nuclear():
            steps_total += 1

        curr_step = 1

        # ============================================================== #
        #  Step 1: File Analysis                                          #
        # ============================================================== #
        progress(curr_step, steps_total, "Running File Analysis...")
        try:
            fa = FileAnalyzer(self.filepath)
            self.results["file_analysis"] = fa.analyze()

            fa_res = self.results["file_analysis"]
            # Extension mismatch
            ext_mis = fa_res.get("extension_mismatch", {})
            if ext_mis.get("mismatch"):
                self.increment_findings("high")
                finding("high", "Extension Mismatch",
                    f"Magic bytes claim {ext_mis.get('detected_type')} but extension is {ext_mis.get('extension')}")
            # Appended data after EOF
            trailer = fa_res.get("trailer_analysis", fa_res.get("trailer", {}))
            if trailer.get("has_appended_data"):
                self.increment_findings("high")
                finding("high", "Appended Data Detected",
                    f"{trailer.get('appended_bytes_count', '?')} bytes found after logical EOF")
            # High entropy
            ent = fa_res.get("entropy", {})
            if isinstance(ent, dict) and ent.get("entropy", 0) > 7.9:
                self.increment_findings("medium")
                finding("medium", "High Shannon Entropy",
                    f"File entropy is {ent['entropy']:.4f} — possible encryption/compression")
            # Dual headers
            dual = fa_res.get("dual_headers", {})
            if isinstance(dual, dict) and dual.get("found"):
                self.increment_findings("high")
                finding("high", "Dual Headers Detected",
                    f"Multiple file signatures found: {dual.get('details', '')}")
            # Polyglot
            poly = fa_res.get("polyglot", {})
            if isinstance(poly, dict) and poly.get("is_polyglot"):
                self.increment_findings("critical")
                finding("critical", "Polyglot File Detected",
                    f"File is valid as multiple formats: {poly.get('formats', '')}")
            # Entropy anomalies
            anom = fa_res.get("entropy_anomalies", {})
            if isinstance(anom, dict) and anom.get("anomalous_blocks"):
                self.increment_findings("medium")
                finding("medium", "Entropy Anomaly Zones",
                    f"{len(anom['anomalous_blocks'])} suspicious high-entropy blocks detected")
        except Exception as e:
            self.results["file_analysis"] = {"error": str(e)}
            error(f"File analysis failed: {str(e)}")
        curr_step += 1

        # ============================================================== #
        #  Step 2: Metadata Analysis                                      #
        # ============================================================== #
        progress(curr_step, steps_total, "Running Metadata Analysis...")
        try:
            ma = MetadataAnalyzer(self.filepath, self.output_dir)
            self.results["metadata_analysis"] = ma.analyze()

            ma_res = self.results["metadata_analysis"]
            # GPS
            gps_info = ma_res.get("gps", ma_res.get("exif_analysis", {}).get("gps", {}))
            if gps_info and isinstance(gps_info, dict) and "latitude" in gps_info:
                self.increment_findings("medium")
                finding("medium", "GPS Location Found",
                    f"Coordinates: {gps_info['latitude']}, {gps_info['longitude']}")
            # Suspicious metadata
            anomalies = ma_res.get("anomalies", ma_res.get("suspicious_metadata", {}))
            if isinstance(anomalies, dict):
                warnings_list = anomalies.get("warnings", anomalies.get("suspicious", []))
                if isinstance(warnings_list, list):
                    for w in warnings_list[:5]:
                        self.increment_findings("medium")
                        finding("medium", "Suspicious Metadata", str(w))
                elif warnings_list:
                    self.increment_findings("medium")
                    finding("medium", "Suspicious Metadata Tags Detected", "")
            # Thumbnail mismatch
            thumb = ma_res.get("thumbnail", {})
            if isinstance(thumb, dict) and thumb.get("mismatch"):
                self.increment_findings("high")
                finding("high", "Thumbnail/Image Mismatch",
                    "Embedded thumbnail differs from main image — possible tampering")
        except Exception as e:
            self.results["metadata_analysis"] = {"error": str(e)}
            error(f"Metadata analysis failed: {str(e)}")
        curr_step += 1

        # ============================================================== #
        #  Step 3: Strings Analysis                                       #
        # ============================================================== #
        progress(curr_step, steps_total, "Running Strings Analysis...")
        try:
            sa = StringAnalyzer(self.filepath)
            self.results["strings_analysis"] = sa.analyze()

            sa_res = self.results["strings_analysis"]
            if sa_res.get("flags_found"):
                for f in sa_res["flags_found"]:
                    self.increment_findings("critical")
                    finding("critical", "CTF FLAG DETECTED IN STRINGS", f)
            if sa_res.get("base64_strings"):
                for b in sa_res["base64_strings"][:5]:
                    self.increment_findings("medium")
                    finding("medium", "Base64 Decoded",
                        f"'{b.get('encoded', '')[:60]}' → '{b.get('decoded', '')[:60]}'")
            if sa_res.get("urls"):
                for u in sa_res["urls"][:3]:
                    self.increment_findings("low")
                    finding("low", "URL Found", str(u))
        except Exception as e:
            self.results["strings_analysis"] = {"error": str(e)}
            error(f"Strings analysis failed: {str(e)}")
        curr_step += 1

        # ============================================================== #
        #  Step 4: Hex Analysis                                           #
        # ============================================================== #
        progress(curr_step, steps_total, "Running Hex Analysis...")
        try:
            ha = HexAnalyzer(self.filepath)
            self.results["hex_analysis"] = ha.analyze()

            ha_res = self.results["hex_analysis"]
            if ha_res.get("embedded_signatures"):
                for sig in ha_res["embedded_signatures"][:5]:
                    self.increment_findings("medium")
                    finding("medium", "Embedded Signature",
                        f"Found {sig.get('name', '?')} at offset {sig.get('offset', '?')}")
        except Exception as e:
            self.results["hex_analysis"] = {"error": str(e)}
            error(f"Hex analysis failed: {str(e)}")
        curr_step += 1

        # ============================================================== #
        #  Step 5: Format-Specific Analysis                               #
        # ============================================================== #
        img_type = self._detect_image_type()
        progress(curr_step, steps_total, f"Running Format-Specific Analysis ({img_type.upper()})...")
        try:
            if img_type == "png":
                pa = PNGAnalyzer(self.filepath)
                self.results["format_specific"] = pa.analyze()
                pa_res = self.results["format_specific"]
                # CRC errors
                if pa_res.get("crc_errors"):
                    for err in pa_res["crc_errors"]:
                        self.increment_findings("high")
                        finding("high", "PNG Chunk CRC Mismatch",
                            f"Chunk {err.get('type', '?')} at offset {err.get('offset', '?')} has corrupted CRC")
                # Dimension brute-force
                dim_bf = pa_res.get("dimension_brute_force", {})
                if dim_bf.get("status") == "DIMENSIONS RECOVERED":
                    self.increment_findings("critical")
                    finding("critical", "PNG Dimensions Recovered",
                        f"Original: {dim_bf.get('original_dimensions')} → Corrected: {dim_bf.get('correct_dimensions')}")
                # Hidden/custom chunks
                if pa_res.get("non_standard_chunks"):
                    for chunk in pa_res["non_standard_chunks"][:3]:
                        self.increment_findings("medium")
                        finding("medium", "Non-Standard PNG Chunk",
                            f"Chunk type: {chunk.get('type', '?')} ({chunk.get('size', '?')} bytes)")
                # tEXt data
                if pa_res.get("text_chunks"):
                    for tc in pa_res["text_chunks"][:3]:
                        self.increment_findings("info")
                        finding("info", "PNG Text Chunk",
                            f"{tc.get('keyword', '?')}: {str(tc.get('text', ''))[:80]}")

            elif img_type == "jpeg":
                ja = JPEGAnalyzer(self.filepath, self.output_dir)
                self.results["format_specific"] = ja.analyze()
                ja_res = self.results["format_specific"]
                # COM comments
                if ja_res.get("comments"):
                    for c in ja_res["comments"]:
                        self.increment_findings("medium")
                        finding("medium", "JPEG Comment Found", str(c)[:100])
                # Suspicious quantization tables
                if ja_res.get("suspicious_quantization"):
                    self.increment_findings("medium")
                    finding("medium", "Suspicious JPEG Quantization",
                        "Quantization tables suggest possible steganographic modification")
                # Embedded thumbnails
                if ja_res.get("thumbnails_extracted"):
                    self.increment_findings("info")
                    finding("info", "JPEG Thumbnail Extracted",
                        f"{len(ja_res['thumbnails_extracted'])} thumbnail(s) saved")

                # Run DCT analysis inline for JPEG
                if _HAS_DCT:
                    try:
                        dct = DCTAnalyzer(self.filepath, self.output_dir)
                        self.results["dct_analysis"] = dct.analyze()
                        dct_res = self.results["dct_analysis"]
                        # JSteg
                        jsteg = dct_res.get("jsteg_detection", {})
                        if jsteg.get("detected"):
                            self.increment_findings("critical")
                            finding("critical", "JSteg Embedding Detected",
                                f"Chi² p-value={jsteg.get('p_value', '?')} — confidence {jsteg.get('confidence', 0)}%")
                        # F5
                        f5 = dct_res.get("f5_detection", {})
                        if f5.get("detected"):
                            self.increment_findings("critical")
                            finding("critical", "F5 Embedding Detected",
                                f"Zero-coefficient anomaly — confidence {f5.get('confidence', 0)}%")
                        # OutGuess
                        og = dct_res.get("outguess_detection", {})
                        if og.get("detected"):
                            self.increment_findings("high")
                            finding("high", "OutGuess Embedding Detected",
                                f"Histogram discontinuity — confidence {og.get('confidence', 0)}%")
                    except Exception as e:
                        self.results["dct_analysis"] = {"error": str(e)}
                        logger.debug("DCT analysis failed: %s", e)

            elif img_type == "gif":
                ga = GIFAnalyzer(self.filepath, self.output_dir)
                self.results["format_specific"] = ga.analyze()
                ga_res = self.results["format_specific"]
                # Frame timing data (binary encoding)
                if ga_res.get("timing_data"):
                    td = ga_res["timing_data"]
                    if td.get("suspicious"):
                        self.increment_findings("high")
                        finding("high", "GIF Frame Timing Anomaly",
                            "Frame delays may encode hidden data")
                # Comments
                if ga_res.get("comments"):
                    for c in ga_res["comments"][:3]:
                        self.increment_findings("medium")
                        finding("medium", "GIF Comment Found", str(c)[:100])
                # Multiple frames
                if ga_res.get("frame_count", 0) > 1:
                    self.increment_findings("info")
                    finding("info", "Animated GIF",
                        f"{ga_res['frame_count']} frames detected")
                # Palette analysis
                pal = ga_res.get("palette_analysis", {})
                if isinstance(pal, dict) and pal.get("suspicious"):
                    n_dupes = len(pal.get("exact_duplicates", []))
                    n_near = len(pal.get("near_duplicates", []))
                    self.increment_findings("high")
                    finding("high", "GIF Palette Anomaly",
                        f"{n_dupes} exact + {n_near} near-duplicate colors \u2014 possible palette stego")
                pal_ord = ga_res.get("palette_ordering", {})
                if isinstance(pal_ord, dict) and pal_ord.get("shuffled_indicator"):
                    self.increment_findings("medium")
                    finding("medium", "GIF Palette Shuffled",
                        f"Palette ordering is unnatural (avg distance={pal_ord.get('avg_consecutive_distance', '?')})")

            else:
                self.results["format_specific"] = {"status": f"No specific analyzer for format: {img_type}"}
        except Exception as e:
            self.results["format_specific"] = {"error": str(e)}
            error(f"Format-specific analysis failed: {str(e)}")
        curr_step += 1

        # ============================================================== #
        #  Step 6: LSB Analysis                                           #
        # ============================================================== #
        progress(curr_step, steps_total, "Running LSB (Least Significant Bit) Analysis...")
        try:
            lsba = LSBAnalyzer(self.filepath, self.output_dir)
            self.results["lsb_analysis"] = lsba.analyze()

            lsb_res = self.results["lsb_analysis"]
            if lsb_res.get("flags_found"):
                for fl in lsb_res["flags_found"]:
                    self.increment_findings("critical")
                    finding("critical", "CTF FLAG DETECTED IN LSB", fl)
            if lsb_res.get("payload_detected"):
                self.increment_findings("high")
                finding("high", "LSB Payload Detected",
                    "Length header found — structured data embedded in LSB")
            if lsb_res.get("successful_extractions"):
                for ext_txt in lsb_res["successful_extractions"][:5]:
                    self.increment_findings("high")
                    ch_key = ext_txt.get("channel_key", "?")
                    preview = ext_txt.get("text_preview", "")[:100]
                    finding("high", "Readable LSB Payload Found",
                        f"{ch_key} plane: {preview}")
        except Exception as e:
            self.results["lsb_analysis"] = {"error": str(e)}
            error(f"LSB analysis failed: {str(e)}")
        curr_step += 1

        # ============================================================== #
        #  Step 7: Statistical Pixel Analysis                             #
        # ============================================================== #
        progress(curr_step, steps_total, "Running Statistical Pixel Analysis (Chi-Square / RS / SPA)...")
        try:
            pixa = PixelAnalyzer(self.filepath)
            self.results["pixel_analysis"] = pixa.analyze()

            pix_res = self.results["pixel_analysis"]
            # Chi-square checks
            chi_sq = pix_res.get("chi_square", {})
            chi_channels = chi_sq.get("channels", chi_sq) if isinstance(chi_sq, dict) else {}
            if isinstance(chi_channels, dict):
                for name, v in chi_channels.items():
                    if isinstance(v, dict) and "likely_stego" in v.get("verdict", ""):
                        self.increment_findings("high")
                        finding("high", f"Chi-Square Stego Detection: {name}",
                            f"P-Value: {v.get('p_value', '?')} — LSB Stego highly probable")

            # RS analysis checks
            rs = pix_res.get("rs_analysis", {})
            rs_channels = rs.get("channels", rs) if isinstance(rs, dict) else {}
            if isinstance(rs_channels, dict):
                for name, v in rs_channels.items():
                    if isinstance(v, dict) and "likely_stego" in v.get("verdict", ""):
                        est = v.get("estimated_message_length", 0) or 0
                        self.increment_findings("high")
                        finding("high", f"RS-Analysis Stego Detection: {name}",
                            f"Estimated Payload: {est * 100:.2f}%")

            # Sample Pairs Analysis
            spa = pix_res.get("sample_pairs", {})
            if isinstance(spa, dict) and spa.get("overall_verdict") == "likely_stego":
                self.increment_findings("high")
                finding("high", "Sample Pairs Analysis: Stego Detected",
                    "SPA indicates LSB embedding with high confidence")

            # Sliding chi-square
            sliding = pix_res.get("sliding_chi_square", {})
            if isinstance(sliding, dict) and sliding.get("embedding_cutoff_detected"):
                self.increment_findings("medium")
                finding("medium", "Embedding Cutoff Detected",
                    f"Payload likely ends around pixel {sliding.get('estimated_cutoff_pixel', '?')}")

        except Exception as e:
            self.results["pixel_analysis"] = {"error": str(e)}
            error(f"Statistical pixel analysis failed: {str(e)}")
        curr_step += 1

        # ============================================================== #
        #  Step 8: Visual Analysis (skippable)                            #
        # ============================================================== #
        if not skip_visual:
            progress(curr_step, steps_total, "Generating Visual Analysis (Bit planes, Channels)...")
            try:
                va = VisualAnalyzer(self.filepath, self.output_dir)
                self.results["visual_analysis"] = va.analyze()
            except Exception as e:
                self.results["visual_analysis"] = {"error": str(e)}
                error(f"Visual analysis failed: {str(e)}")
            curr_step += 1

        # ============================================================== #
        #  Step 9: Embedded Files Extraction                              #
        # ============================================================== #
        progress(curr_step, steps_total, "Scanning for Embedded Files (Data Carving)...")
        try:
            ea = EmbeddedAnalyzer(self.filepath, self.output_dir)
            self.results["embedded_analysis"] = ea.analyze()

            ea_res = self.results["embedded_analysis"]
            if ea_res.get("extracted_files"):
                for ex in ea_res["extracted_files"]:
                    self.increment_findings("critical")
                    finding("critical", "Embedded File Carved & Extracted",
                        f"Type: {ex.get('name', '?')} ({ex.get('size_bytes', '?')} bytes) → {ex.get('saved_path', '')}")
            if ea_res.get("findings"):
                for sig in ea_res["findings"]:
                    if not ea_res.get("extracted_files"):
                        self.increment_findings("medium")
                        finding("medium", "Embedded Signature Found",
                            f"{sig.get('name', '?')} at offset {sig.get('offset', '?')}")
        except Exception as e:
            self.results["embedded_analysis"] = {"error": str(e)}
            error(f"Embedded analysis failed: {str(e)}")
        curr_step += 1

        # ============================================================== #
        #  Step 10: Encoding Detection (NEW — was orphaned!)              #
        # ============================================================== #
        progress(curr_step, steps_total, "Running Encoding Detection (Base64/Morse/ROT/Braille)...")
        try:
            # Gather all strings found so far for encoding analysis
            all_strings = []
            sa_res = self.results.get("strings_analysis", {})
            if isinstance(sa_res, dict):
                all_strings.extend(sa_res.get("ascii_strings", [])[:200])
                all_strings.extend(sa_res.get("unicode_strings", [])[:100])
            # Also check hex analysis for appended data
            ha_res = self.results.get("hex_analysis", {})
            if isinstance(ha_res, dict):
                appended = ha_res.get("appended_data_preview", "")
                if appended:
                    all_strings.append(appended)

            combined_text = "\n".join(str(s) for s in all_strings)
            if combined_text.strip():
                enc = EncodingDetector(text=combined_text)
                self.results["encoding_detection"] = enc.analyze()

                enc_res = self.results["encoding_detection"]
                if enc_res.get("flags_found"):
                    for f in enc_res["flags_found"]:
                        self.increment_findings("critical")
                        finding("critical", "FLAG FOUND VIA ENCODING DECODE", f)
                if enc_res.get("decoded_results"):
                    for dr in enc_res["decoded_results"][:5]:
                        conf = dr.get("confidence", 0)
                        if conf > 0.5:
                            self.increment_findings("medium")
                            finding("medium", f"Encoding Decoded: {dr.get('encoding_type', '?')}",
                                f"Confidence: {conf:.0%} — {str(dr.get('decoded_data', ''))[:80]}")
            else:
                self.results["encoding_detection"] = {"status": "No text data to analyze"}
        except Exception as e:
            self.results["encoding_detection"] = {"error": str(e)}
            error(f"Encoding detection failed: {str(e)}")
        curr_step += 1

        # ============================================================== #
        #  Step 11: External Tools (skippable)                            #
        # ============================================================== #
        if not skip_external:
            progress(curr_step, steps_total, "Running External CLI Tools...")
            try:
                runner = ExternalToolsRunner(self.filepath, self.output_dir, self.wordlist)
                self.results["external_tools"] = runner.analyze()

                ext_res = self.results["external_tools"]
                if isinstance(ext_res, dict):
                    for t_name, t_val in ext_res.items():
                        if isinstance(t_val, dict) and t_val.get("status") == "success":
                            findings_list = t_val.get("findings", [])
                            if findings_list:
                                self.increment_findings("critical")
                                finding("critical", f"External Tool Success: {t_name}",
                                    f"{len(findings_list)} finding(s) — check report for details")
            except Exception as e:
                self.results["external_tools"] = {"error": str(e)}
                error(f"External tools failed: {str(e)}")
            curr_step += 1

        # ============================================================== #
        #  Step 12: Audio Analysis (if audio file)                        #
        # ============================================================== #
        if is_audio and _HAS_AUDIO:
            progress(curr_step, steps_total, "Running Audio Steganography Analysis...")
            try:
                audio = AudioAnalyzer(self.filepath, self.output_dir)
                self.results["audio_analysis"] = audio.analyze()

                audio_res = self.results["audio_analysis"]
                # Spectrogram
                spec_files = audio_res.get("spectrogram_files", [])
                if spec_files:
                    self.increment_findings("info")
                    finding("info", "Spectrogram Generated",
                        f"{len(spec_files)} spectrogram image(s) saved — check for hidden text")
                # Flags
                for f in audio_res.get("flags_found", []):
                    self.increment_findings("critical")
                    finding("critical", "CTF Flag Found in Audio", f)
                # DTMF
                dtmf = audio_res.get("dtmf_decoded", "")
                if dtmf:
                    self.increment_findings("high")
                    finding("high", "DTMF Tones Decoded", dtmf)
                # Morse
                morse = audio_res.get("morse_decoded", "")
                if morse:
                    self.increment_findings("high")
                    finding("high", "Morse Code Decoded", morse)
                # LSB
                lsb_audio = audio_res.get("lsb_extraction", {})
                if isinstance(lsb_audio, dict) and lsb_audio.get("readable_text"):
                    self.increment_findings("high")
                    finding("high", "Audio LSB Payload Found",
                        lsb_audio.get("readable_text", "")[:80])
            except Exception as e:
                self.results["audio_analysis"] = {"error": str(e)}
                error(f"Audio analysis failed: {str(e)}")
            curr_step += 1

        # ============================================================== #
        #  Step 13: Video Frame Analysis (if video file)                  #
        # ============================================================== #
        if is_video and _HAS_VIDEO:
            progress(curr_step, steps_total, "Running Video Frame Steganography Analysis...")
            try:
                video = VideoAnalyzer(self.filepath, self.output_dir)
                self.results["video_analysis"] = video.analyze()

                video_res = self.results["video_analysis"]
                n_frames = video_res.get("frames_extracted", 0)
                if n_frames > 0:
                    self.increment_findings("info")
                    finding("info", "Video Frames Extracted",
                        f"{n_frames} frame(s) extracted and analyzed")
                # Flags
                for f in video_res.get("flags_found", []):
                    self.increment_findings("critical")
                    finding("critical", "CTF Flag Found in Video", f)
                # Inter-frame stego
                inter = video_res.get("inter_frame_stego", {})
                if isinstance(inter, dict) and inter.get("suspicious"):
                    self.increment_findings("high")
                    finding("high", "Inter-Frame Stego Detected",
                        inter.get("technique", "Unknown technique"))
                # Frame LSB
                for lsb_f in video_res.get("lsb_frame_analysis", []):
                    if isinstance(lsb_f, dict) and lsb_f.get("readable_text"):
                        self.increment_findings("high")
                        finding("high", f"Frame {lsb_f.get('frame_index', '?')} LSB Payload",
                            lsb_f["readable_text"][:80])
            except Exception as e:
                self.results["video_analysis"] = {"error": str(e)}
                error(f"Video analysis failed: {str(e)}")
            curr_step += 1

        # ============================================================== #
        #  Step 14: Nuclear Scan (if nuclear mode)                        #
        # ============================================================== #
        if self._is_nuclear():
            progress(curr_step, steps_total, "Running Nuclear Analysis (XOR brute-force, deep extraction)...")
            try:
                nuclear_results: Dict[str, Any] = {}

                # XOR brute-force on trailer/appended data
                hex_res = self.results.get("hex_analysis", {})
                trailer_data = b""
                if isinstance(hex_res, dict):
                    trailer_hex = hex_res.get("trailer_data", {})
                    if isinstance(trailer_hex, dict) and trailer_hex.get("data_hex"):
                        try:
                            trailer_data = bytes.fromhex(trailer_hex["data_hex"])
                        except Exception:
                            pass

                if trailer_data and len(trailer_data) >= 4:
                    runner = ExternalToolsRunner(self.filepath, self.output_dir)
                    xor_results = runner.xor_bruteforce(trailer_data)
                    nuclear_results["xor_bruteforce"] = xor_results
                    for xr in xor_results:
                        if xr.get("is_flag"):
                            self.increment_findings("critical")
                            finding("critical", f"XOR Key {xr['key_hex']} Reveals Flag",
                                xr["decoded_text"][:80])
                        elif xr.get("confidence", 0) > 80:
                            self.increment_findings("high")
                            finding("high", f"XOR Key {xr['key_hex']} Reveals Text",
                                xr["decoded_text"][:80])
                else:
                    nuclear_results["xor_bruteforce"] = []

                # Smart passwords generated
                runner2 = ExternalToolsRunner(self.filepath, self.output_dir)
                smart_pws = runner2.generate_smart_passwords(self.results)
                nuclear_results["smart_passwords_generated"] = len(smart_pws)
                nuclear_results["smart_passwords_sample"] = smart_pws[:10]
                if smart_pws:
                    self.increment_findings("info")
                    finding("info", "Smart Passwords Generated",
                        f"{len(smart_pws)} context-aware passwords from filename/metadata")

                self.results["nuclear_analysis"] = nuclear_results
            except Exception as e:
                self.results["nuclear_analysis"] = {"error": str(e)}
                error(f"Nuclear analysis failed: {str(e)}")
            curr_step += 1

        # ============================================================== #
        #  End: Print metrics                                             #
        # ============================================================== #
        self.scan_duration = time.time() - self.start_time
        print("-" * 75)
        success(f"A-to-Z Scan Complete in {self.scan_duration:.2f} seconds!")
        self._print_summary()

        return self.results

    def _print_summary(self) -> None:
        """Print a colored summary of all findings."""
        total = sum(self.findings_count.values())
        section_header("SCAN FINDINGS SUMMARY")
        print(f"🔴 CRITICAL : {self.findings_count['critical']}")
        print(f"🟠 HIGH     : {self.findings_count['high']}")
        print(f"🟡 MEDIUM   : {self.findings_count['medium']}")
        print(f"🔵 LOW      : {self.findings_count['low']}")
        print(f"⚪ INFO     : {self.findings_count['info']}")
        print(f"{'─' * 40}")
        print(f"   TOTAL    : {total}")
        print(f"   MODE     : {self.mode.upper()}")
        print(f"   DURATION : {self.scan_duration:.2f}s")
        print("-" * 75)
