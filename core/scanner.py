"""
StegXtract — Master Scanner Orchestrator
=========================================

Runs the analyzer modules in sequence, turns their results into severity-
tagged findings, de-duplicates flags across modules, and respects the scan
mode (quick / normal / deep / nuclear).

Steps (only the ones that apply to the file are run and counted):
  File analysis, Metadata, Strings, Hex, Format-specific (PNG/JPEG+DCT/GIF),
  LSB*, Statistical pixel analysis*, Visual*, Embedded files, Encoding
  detection, External tools, Audio (audio files), Video (video/GIF files),
  Nuclear (nuclear mode).            * image files only
"""

import os
import time
import logging
from typing import Any, Callable, Dict, List, Optional, Tuple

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

try:
    from .audio_analyzer import AudioAnalyzer
    _HAS_AUDIO = True
except ImportError:
    _HAS_AUDIO = False

try:
    from .video_analyzer import VideoAnalyzer
    _HAS_VIDEO = True
except ImportError:
    _HAS_VIDEO = False

try:
    from .dct_analyzer import DCTAnalyzer
    _HAS_DCT = True
except ImportError:
    _HAS_DCT = False

from utils.colors import banner, success, error, info, warning, section_header, finding, progress
from utils.config import cfg
from utils.flags import find_flags
from utils.version import __version__

logger = logging.getLogger("stegxtract.scanner")

AUDIO_EXTS = {".wav", ".mp3", ".flac", ".ogg", ".aiff", ".aac", ".wma", ".m4a"}
VIDEO_EXTS = {".gif", ".mp4", ".avi", ".mkv", ".webm", ".mov", ".flv"}
# Formats whose payload is compressed, so high entropy is expected.
_COMPRESSED_TYPES = ("png", "jpeg", "jpg", "gif", "webp", "heic", "avif", "zip", "rar",
                     "7z", "pdf", "mp3", "ogg", "flac", "mp4")
# External tools whose success means data was actually recovered.
_EXTRACTION_TOOLS = {"steghide", "stegseek", "outguess", "jsteg", "openstego",
                     "stegcracker", "foremost", "strings"}


class FileTooLargeError(ValueError):
    """Raised when the target exceeds ``scan.max_file_size_mb``."""


class StegXtractScanner:
    """Master scanner orchestrator running all stego forensic checks.

    Parameters
    ----------
    filepath : str
        Path to the file to scan.
    output_dir : str, optional
        Where to write reports and extracted files. Defaults to
        ``<output.default_dir>/<file stem>``.
    mode : str
        ``quick`` | ``normal`` | ``deep`` | ``nuclear``.
    wordlist : str, optional
        Custom wordlist path for password brute-force.
    no_visual / no_external : bool
        Skip visual analysis / external CLI tools.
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
        base_out = cfg("output.default_dir", "output") or "output"
        self.output_dir = os.path.abspath(
            output_dir or os.path.join(base_out, os.path.splitext(self.filename)[0])
        )
        self.mode = mode
        self.wordlist = wordlist
        self.no_visual = no_visual
        self.no_external = no_external
        self.results: Dict[str, Any] = {}
        self.findings_count = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        self.findings: List[Dict[str, str]] = []
        self.flags: Dict[str, List[str]] = {}
        self.scan_duration = 0.0

    # ------------------------------------------------------------------ #
    #  Helpers                                                            #
    # ------------------------------------------------------------------ #

    def increment_findings(self, severity: str) -> None:
        """Increment the finding counter for a severity level."""
        sev = severity.lower()
        if sev in self.findings_count:
            self.findings_count[sev] += 1

    def add_finding(self, severity: str, title: str, detail: str = "", source: str = "") -> None:
        """Record, count and print one finding."""
        sev = severity.lower()
        self.increment_findings(sev)
        self.findings.append({"severity": sev, "title": title, "detail": detail, "source": source})
        finding(sev, title, detail)

    def add_flag(self, flag: str, source: str) -> None:
        """Report a flag once; later sightings only add their source."""
        flag = str(flag).strip()
        if not flag:
            return
        if flag in self.flags:
            if source not in self.flags[flag]:
                self.flags[flag].append(source)
            return
        self.flags[flag] = [source]
        self.add_finding("critical", "CTF FLAG FOUND", f"{flag}   (in {source})", source)

    def add_flags(self, flags, source: str) -> None:
        for f in flags or []:
            self.add_flag(f, source)

    def _detected_type(self) -> str:
        fa_res = self.results.get("file_analysis", {})
        return str(fa_res.get("magic_bytes", {}).get("detected_type", "")).lower()

    def _detect_image_type(self) -> str:
        """Image format from magic bytes (falls back to a fresh header read)."""
        desc = self._detected_type()
        if not desc:
            try:
                desc = FileAnalyzer(self.filepath).detect_magic_bytes().get("detected_type", "").lower()
            except Exception:
                return "unknown"
        for fmt in ("png", "jpeg", "jpg", "gif", "bmp", "tiff", "webp"):
            if fmt in desc:
                return "jpeg" if fmt == "jpg" else fmt
        for fmt in ("wav", "mp3", "flac", "ogg", "aiff"):
            if fmt in desc:
                return fmt
        return "unknown"

    def _ext(self) -> str:
        return os.path.splitext(self.filepath)[1].lower()

    def _is_audio_file(self) -> bool:
        if self._ext() in AUDIO_EXTS:
            return True
        desc = self._detected_type()
        return any(fmt in desc for fmt in ("wav audio", "audio", "mp3", "flac", "ogg", "aiff"))

    def _is_video_file(self) -> bool:
        if self._ext() in VIDEO_EXTS:
            return True
        desc = self._detected_type()
        return any(fmt in desc for fmt in ("mp4", "avi", "mkv", "webm", "mov", "video"))

    def _is_image_file(self) -> bool:
        """True when Pillow can decode the file as a still image."""
        if self._is_audio_file():
            return False
        try:
            from PIL import Image
            with Image.open(self.filepath) as im:
                im.verify()
            return True
        except Exception:
            return False

    def _is_quick(self) -> bool:
        return self.mode == "quick"

    def _is_deep(self) -> bool:
        return self.mode in ("deep", "nuclear")

    def _is_nuclear(self) -> bool:
        return self.mode == "nuclear"

    def _check_size(self) -> None:
        limit_mb = cfg("scan.max_file_size_mb", 100) or 0
        size = os.path.getsize(self.filepath)
        if limit_mb and size > float(limit_mb) * 1024 * 1024:
            raise FileTooLargeError(
                f"{self.filename} is {size / 1048576:.1f} MB, above the "
                f"scan.max_file_size_mb limit of {limit_mb} MB (raise it in config/settings.yaml)"
            )

    # ------------------------------------------------------------------ #
    #  Master Scan                                                        #
    # ------------------------------------------------------------------ #

    def scan(self) -> Dict[str, Any]:
        """Run every applicable step and return the aggregated results."""
        self._check_size()
        os.makedirs(self.output_dir, exist_ok=True)  # only for files we actually scan
        banner()
        info(f"StegXtract v{__version__} — scanning: {self.filepath}")
        info(f"Output folder: {self.output_dir}")
        info(f"Scan mode: {self.mode.upper()}")
        print("-" * 75)
        self.start_time = time.time()

        is_audio = self._is_audio_file()
        is_video = self._is_video_file()
        is_image = self._is_image_file()
        skip_visual = self.no_visual or self._is_quick() or not cfg("output.save_visual", True)

        # (progress label, results key, step function)
        steps: List[Tuple[str, str, Callable[[], None]]] = [
            ("File Analysis", "file_analysis", self._step_file),
            ("Metadata Analysis", "metadata_analysis", self._step_metadata),
            ("Strings Analysis", "strings_analysis", self._step_strings),
            ("Hex Analysis", "hex_analysis", self._step_hex),
            ("Format-Specific Analysis", "format_specific", self._step_format),
        ]
        if is_image:
            steps.append(("LSB Analysis", "lsb_analysis", self._step_lsb))
            steps.append(("Statistical Pixel Analysis", "pixel_analysis", self._step_pixel))
            if not skip_visual:
                steps.append(("Visual Analysis", "visual_analysis", self._step_visual))
        steps.append(("Embedded File Carving", "embedded_analysis", self._step_embedded))
        steps.append(("Encoding Detection", "encoding_detection", self._step_encoding))
        if not self.no_external:
            steps.append(("External Tools", "external_tools", self._step_external))
        if is_audio and _HAS_AUDIO:
            steps.append(("Audio Analysis", "audio_analysis", self._step_audio))
        if is_video and _HAS_VIDEO:
            steps.append(("Video Frame Analysis", "video_analysis", self._step_video))
        if self._is_nuclear():
            steps.append(("Nuclear Analysis", "nuclear_analysis", self._step_nuclear))

        total = len(steps)
        for i, (name, key, fn) in enumerate(steps, 1):
            progress(i, total, f"{name}...")
            try:
                fn()
            except Exception as exc:  # one failing module never stops the scan
                self.results.setdefault(key, {"error": str(exc)})
                error(f"{name} failed: {exc}")
                logger.debug("%s failed", name, exc_info=True)

        self.scan_duration = time.time() - self.start_time
        self.results["findings"] = self.findings
        self.results["flags_summary"] = [{"flag": f, "sources": s} for f, s in self.flags.items()]
        self.results["scan_info"] = {
            "version": __version__,
            "mode": self.mode,
            "duration_seconds": round(self.scan_duration, 2),
            "findings_count": dict(self.findings_count),
            "file_kind": "image" if is_image else ("audio" if is_audio else ("video" if is_video else "other")),
        }
        print("-" * 75)
        success(f"Scan complete in {self.scan_duration:.2f} seconds")
        self._print_summary()
        return self.results

    # ------------------------------------------------------------------ #
    #  Steps                                                              #
    # ------------------------------------------------------------------ #

    def _step_file(self) -> None:
        fa_res = FileAnalyzer(self.filepath).analyze()
        self.results["file_analysis"] = fa_res

        ext_mis = fa_res.get("extension_mismatch", {})
        if ext_mis.get("mismatch"):
            self.add_finding("high", "Extension Mismatch",
                             f"Magic bytes say {ext_mis.get('detected_type')} but extension is {ext_mis.get('extension')}")
        trailer = fa_res.get("trailer_analysis", fa_res.get("trailer", {}))
        if trailer.get("has_appended_data"):
            self.add_finding("high", "Appended Data After End of File",
                             f"{trailer.get('appended_bytes_count', '?')} bytes after the image's logical end")
        ent = fa_res.get("entropy", {})
        desc = self._detected_type()
        if isinstance(ent, dict) and ent.get("entropy", 0) > 7.9 and not any(t in desc for t in _COMPRESSED_TYPES):
            self.add_finding("medium", "High Shannon Entropy",
                             f"Entropy {ent['entropy']:.4f} in an uncompressed format — possible encrypted payload")
        dual = fa_res.get("dual_headers", {})
        if isinstance(dual, dict) and dual.get("found"):
            parts = [f"{d['signature']} at {d['offsets'][:3]}" for d in dual.get("details", [])]
            self.add_finding("high", "Second File Header Inside File", "; ".join(parts))
        poly = fa_res.get("polyglot", {})
        if isinstance(poly, dict) and poly.get("is_polyglot"):
            self.add_finding("critical", "Polyglot File",
                             f"Valid as: {', '.join(poly.get('matched_formats', []))}")
        anom = fa_res.get("entropy_anomalies", {})
        if isinstance(anom, dict) and anom.get("anomalies_found") and len(anom.get("zones", [])) <= 20:
            zones = anom.get("zones", [])
            self.add_finding("low", "Entropy Anomaly Zones",
                             f"{len(zones)} block(s) with unusually high entropy, first at offset "
                             f"{zones[0]['offset_start'] if zones else '?'}")

    def _step_metadata(self) -> None:
        ma_res = MetadataAnalyzer(self.filepath, self.output_dir).analyze()
        self.results["metadata_analysis"] = ma_res

        gps_info = ma_res.get("gps") or ma_res.get("exif_analysis", {}).get("gps", {})
        if isinstance(gps_info, dict) and "latitude" in gps_info:
            self.add_finding("medium", "GPS Location Found",
                             f"Coordinates: {gps_info['latitude']}, {gps_info.get('longitude')}")
        anomalies = ma_res.get("anomalies", ma_res.get("suspicious_metadata", {}))
        if isinstance(anomalies, dict):
            for w in (anomalies.get("warnings") or [])[:5]:
                self.add_finding("medium", "Suspicious Metadata", str(w))
        thumb = ma_res.get("thumbnail", {})
        if isinstance(thumb, dict) and thumb.get("mismatch"):
            self.add_finding("high", "Thumbnail Differs From Image",
                             "Embedded thumbnail does not match the main image — possible tampering")
        meta_text = " ".join(str(ma_res.get(k, "")) for k in ("exif", "comments", "xmp", "iptc"))
        self.add_flags(find_flags(meta_text), "metadata")

    def _step_strings(self) -> None:
        sa_res = StringAnalyzer(self.filepath).analyze()
        self.results["strings_analysis"] = sa_res
        self.add_flags(sa_res.get("flags_found"), "strings")
        for b in (sa_res.get("base64_strings") or [])[:5]:
            self.add_finding("medium", "Base64 String Decoded",
                             f"'{b.get('encoded', '')[:60]}' → '{b.get('decoded', '')[:60]}'")
        for u in (sa_res.get("urls_found") or [])[:3]:
            self.add_finding("low", "URL Found", str(u))

    def _step_hex(self) -> None:
        # Embedded signatures are reported (and carved) by the embedded step.
        self.results["hex_analysis"] = HexAnalyzer(self.filepath).analyze()

    def _step_format(self) -> None:
        img_type = self._detect_image_type()
        if img_type == "png":
            self._format_png()
        elif img_type == "jpeg":
            self._format_jpeg()
        elif img_type == "gif":
            self._format_gif()
        else:
            self.results["format_specific"] = {"status": f"No specific analyzer for format: {img_type}"}

    def _format_png(self) -> None:
        pa_res = PNGAnalyzer(self.filepath, self.output_dir).analyze()
        self.results["format_specific"] = pa_res
        for err in (pa_res.get("crc_errors") or [])[:5]:
            self.add_finding("high", "PNG Chunk CRC Mismatch",
                             f"Chunk {err.get('type', '?')} at offset {err.get('offset', '?')} has a corrupted CRC")
        dim_bf = pa_res.get("dimension_brute_force", {})
        if str(dim_bf.get("status", "")).startswith("DIMENSIONS RECOVERED"):
            detail = f"Header says {dim_bf.get('original_dimensions')}, CRC matches {dim_bf.get('correct_dimensions')}"
            if dim_bf.get("fixed_file"):
                detail += f" → fixed copy: {dim_bf['fixed_file']}"
            self.add_finding("critical", "PNG Dimensions Tampered", detail)
        for chunk in (pa_res.get("non_standard_chunks") or [])[:3]:
            self.add_finding("medium", "Non-Standard PNG Chunk",
                             f"Chunk type {chunk.get('type', '?')} ({chunk.get('size', '?')} bytes)")
        for tc in (pa_res.get("metadata_texts") or [])[:5]:
            if tc.get("error"):
                continue
            self.add_finding("info", "PNG Text Chunk", f"{tc.get('keyword', '?')}: {str(tc.get('value', ''))[:80]}")
            self.add_flags(find_flags(str(tc.get("value", ""))), f"PNG {tc.get('chunk', 'text')} chunk")

    def _format_jpeg(self) -> None:
        ja_res = JPEGAnalyzer(self.filepath, self.output_dir).analyze()
        self.results["format_specific"] = ja_res
        for c in (ja_res.get("comments") or [])[:5]:
            self.add_finding("medium", "JPEG Comment Found", str(c)[:100])
            self.add_flags(find_flags(str(c)), "JPEG comment")
        if not _HAS_DCT:
            return
        try:
            dct_res = DCTAnalyzer(self.filepath, self.output_dir).analyze()
        except Exception as exc:
            self.results["dct_analysis"] = {"error": str(exc)}
            return
        self.results["dct_analysis"] = dct_res
        jsteg = dct_res.get("jsteg_detection", {})
        if jsteg.get("detected"):
            self.add_finding("high", "JSteg-style DCT Embedding Likely",
                             f"Chi-square p-value={jsteg.get('p_value', '?')} on AC coefficient pairs")
        f5 = dct_res.get("f5_detection", {})
        if f5.get("detected"):
            self.add_finding("high", "F5-style DCT Embedding Likely",
                             f"Calibrated shrinkage estimate β={f5.get('beta_estimate', '?')}")
        og = dct_res.get("outguess_detection", {})
        if og.get("detected"):
            self.add_finding("medium", "OutGuess-style Histogram Pattern",
                             f"Histogram discontinuity {og.get('histogram_discontinuity', '?')}")

    def _format_gif(self) -> None:
        ga_res = GIFAnalyzer(self.filepath, self.output_dir).analyze()
        self.results["format_specific"] = ga_res
        td = ga_res.get("timing_data") or {}
        if isinstance(td, dict) and td.get("suspicious"):
            self.add_finding("high", "GIF Frame Timing Anomaly", "Frame delays may encode hidden data")
        for c in (ga_res.get("comments") or [])[:3]:
            self.add_finding("medium", "GIF Comment Found", str(c)[:100])
            self.add_flags(find_flags(str(c)), "GIF comment")
        if ga_res.get("frame_count", 0) > 1:
            self.add_finding("info", "Animated GIF", f"{ga_res['frame_count']} frames")
        pal = ga_res.get("palette_analysis", {})
        if isinstance(pal, dict) and pal.get("suspicious"):
            self.add_finding("high", "GIF Palette Anomaly",
                             f"{len(pal.get('exact_duplicates', []))} exact + {len(pal.get('near_duplicates', []))} "
                             "near-duplicate colours — possible palette stego")
        pal_ord = ga_res.get("palette_ordering", {})
        if isinstance(pal_ord, dict) and pal_ord.get("shuffled_indicator"):
            self.add_finding("medium", "GIF Palette Shuffled",
                             f"Unnatural palette order (avg distance={pal_ord.get('avg_consecutive_distance', '?')})")

    def _step_lsb(self) -> None:
        lsb_res = LSBAnalyzer(self.filepath, self.output_dir).analyze()
        self.results["lsb_analysis"] = lsb_res
        extractions = [e for e in lsb_res.get("successful_extractions", []) if isinstance(e, dict) and not e.get("error")]
        for e in extractions:
            self.add_flags(e.get("flags"), f"LSB {e.get('channel_key', '?')}")
        for ef in lsb_res.get("embedded_files", []):
            detail = f"{ef.get('type')} ({ef.get('size')} bytes) in {ef.get('channel_key')}"
            if ef.get("saved_path"):
                detail += f" → {ef['saved_path']}"
            self.add_finding("critical", "File Hidden in LSB", detail)
            archive = ef.get("archive") or {}
            self.add_flags(archive.get("flags_found"), f"archive in LSB {ef.get('channel_key')}")
        readable = [e for e in extractions if e.get("readable") and not e.get("flags") and not e.get("embedded_file")]
        for e in readable[:5]:
            self.add_finding("high", "Readable Text in LSB",
                             f"{e.get('channel_key', '?')} ({e.get('payload_source')}): {e.get('text_preview', '')[:100]}")

    def _step_pixel(self) -> None:
        pix_res = PixelAnalyzer(self.filepath).analyze()
        self.results["pixel_analysis"] = pix_res

        def best(test: str) -> Optional[float]:
            chans = pix_res.get(test, {}).get("channels", {})
            vals = [v.get("estimated_message_length") for v in chans.values()
                    if isinstance(v, dict) and v.get("estimated_message_length") is not None]
            return max(vals) if vals else None

        chi_ch = [name for name, v in pix_res.get("chi_square", {}).get("channels", {}).items()
                  if isinstance(v, dict) and v.get("verdict") == "likely_stego"]
        parts = []
        for label, key in (("RS", "rs_analysis"), ("SPA", "sample_pairs"), ("WS", "weighted_stego")):
            val = best(key)
            if val is not None:
                parts.append(f"{label} ≈ {val * 100:.0f}%")
        if chi_ch:
            parts.append(f"chi-square positive in {', '.join(chi_ch)}")
        summary = "Estimated LSB payload: " + ", ".join(parts) if parts else ""

        overall = pix_res.get("overall_verdict")
        if overall == "not_applicable":
            return  # reason is kept in results["pixel_analysis"]["applicability_note"]
        if overall == "likely_stego":
            self.add_finding("high", "Statistical LSB Embedding Detected",
                             f"{pix_res.get('stego_signals')}/{pix_res.get('total_tests')} detectors agree. {summary}")
        elif overall == "inconclusive":
            self.add_finding("low", "Weak Statistical LSB Signal",
                             f"{pix_res.get('stego_signals')} detector(s) above threshold, not confirmed by "
                             f"the payload estimators. {summary}")
        sliding = pix_res.get("sliding_chi_square", {})
        if isinstance(sliding, dict) and sliding.get("embedding_cutoff_detected"):
            self.add_finding("medium", "Embedding Cutoff Detected",
                             f"Sequential payload likely ends near pixel {sliding.get('estimated_cutoff_pixel', '?')}")

    def _step_visual(self) -> None:
        self.results["visual_analysis"] = VisualAnalyzer(self.filepath, self.output_dir).analyze()

    def _step_embedded(self) -> None:
        ea = EmbeddedAnalyzer(self.filepath, self.output_dir,
                              extract_archives=bool(cfg("output.extract_archives", True)),
                              max_extract_mb=int(cfg("output.max_archive_extract_mb", 50) or 50))
        ea_res = ea.analyze()
        self.results["embedded_analysis"] = ea_res
        for ex in (ea_res.get("extracted_files") or [])[:10]:
            detail = f"{ex.get('name', '?')} at offset {ex.get('offset')} ({ex.get('size_bytes', '?')} bytes)"
            if ex.get("saved_path"):
                detail += f" → {ex['saved_path']}"
            archive = ex.get("archive") or {}
            if archive.get("members"):
                names = ", ".join(m.get("name", "?") for m in archive["members"][:5])
                detail += f"\nContents: {names}"
                if archive.get("encrypted"):
                    pw = archive.get("password")
                    detail += f"\nEncrypted — password {'found: ' + repr(pw) if pw is not None else 'not found (try john/fcrackzip)'}"
            self.add_finding("critical", "Embedded File Carved", detail)
            self.add_flags(ex.get("flags_found"), f"carved {ex.get('name', 'file')} @ {ex.get('offset')}")

    def _step_encoding(self) -> None:
        texts: List[str] = []
        sa_res = self.results.get("strings_analysis", {})
        if isinstance(sa_res, dict):
            texts.extend(sa_res.get("strings_sample", [])[:300])
        ha_res = self.results.get("hex_analysis", {})
        if isinstance(ha_res, dict):
            appended = (ha_res.get("appended_data") or {}).get("preview_text", "")
            if appended:
                texts.append(appended)
        ma_res = self.results.get("metadata_analysis", {})
        if isinstance(ma_res, dict) and isinstance(ma_res.get("comments"), dict):
            texts.extend(str(v) for v in ma_res["comments"].values())
        fs = self.results.get("format_specific", {})
        if isinstance(fs, dict):
            texts.extend(str(c) for c in fs.get("comments", []) or [])
            texts.extend(str(t.get("value", "")) for t in fs.get("metadata_texts", []) or [] if isinstance(t, dict))

        texts = [t for t in dict.fromkeys(texts) if t and len(t.strip()) >= 4]
        if not texts:
            self.results["encoding_detection"] = {"status": "No text data to analyze"}
            return
        # Each string is decoded on its own; decoding one big blob mixes unrelated data.
        enc_res = EncodingDetector(text="\n".join(texts)).analyze(extracted_strings=texts)
        self.results["encoding_detection"] = enc_res
        self.add_flags(enc_res.get("flags_found"), "encoding decode")

        # Only surface decodings that read like language; short Base85/Base64
        # "decodes" of random strings are noise.
        from .encoding_detector import _english_word_score
        known_flags = set(self.flags)
        shown = 0
        for dr in enc_res.get("decoded_results") or []:
            if shown >= 5:
                break
            decoded = str(dr.get("decoded_data", ""))
            kind = str(dr.get("encoding_type", "")).lower()
            if kind.startswith(("caesar", "rot", "atbash", "reversed")):
                continue  # these always "decode"; flags from them are handled above
            if len(decoded.strip()) < 8 or any(f in decoded for f in known_flags):
                continue
            printable = sum(1 for c in decoded if c.isprintable() or c in "\n\t") / max(len(decoded), 1)
            if printable < 0.95 or _english_word_score(decoded) < 0.4:
                continue
            shown += 1
            self.add_finding("medium", f"Encoded Text Decoded: {dr.get('encoding_type', '?')}",
                             f"'{str(dr.get('original_data', ''))[:40]}' → '{decoded[:80]}'")

    def _step_external(self) -> None:
        runner = ExternalToolsRunner(self.filepath, self.output_dir, self.wordlist,
                                     scan_results=self.results, mode=self.mode)
        ext_res = runner.analyze()
        self.results["external_tools"] = ext_res
        ran = ext_res.get("tools_ran", [])
        if not ran:
            info("No external tools available (see --tools); continuing with built-in analysis")
        for t_name, t_val in (ext_res.get("tool_results") or {}).items():
            if not isinstance(t_val, dict) or t_val.get("status") != "success":
                continue
            hits = t_val.get("hits", [])
            self.add_flags(t_val.get("flags_found"), t_name)
            if t_name == "strings":
                continue  # its only "hits" are flags, already reported above
            sev = "critical" if t_name in _EXTRACTION_TOOLS else ("high" if t_name in ("binwalk", "zsteg") else "medium")
            self.add_finding(sev, f"{t_name} found something", "\n".join(str(h) for h in hits[:3]))
            # Search recovered files for flags
            paths = list(t_val.get("extracted_files") or [])
            for key in ("extracted_file", "output_file"):
                if t_val.get(key):
                    paths.append(t_val[key])
            for p in paths[:10]:
                try:
                    with open(p, "rb") as fh:
                        self.add_flags(find_flags(fh.read(1024 * 1024)), f"{t_name} output")
                except OSError:
                    pass

    def _step_audio(self) -> None:
        audio_res = AudioAnalyzer(self.filepath, self.output_dir).analyze()
        self.results["audio_analysis"] = audio_res
        spec_files = audio_res.get("spectrogram_files", [])
        if spec_files:
            self.add_finding("info", "Spectrogram Generated",
                             f"{len(spec_files)} image(s) saved — look for text drawn in the spectrum")
        self.add_flags(audio_res.get("flags_found"), "audio bytes")
        if audio_res.get("dtmf_decoded"):
            self.add_finding("high", "DTMF Tones Decoded", audio_res["dtmf_decoded"])
        if audio_res.get("morse_decoded"):
            self.add_finding("high", "Morse Code Decoded", audio_res["morse_decoded"])
            self.add_flags(find_flags(audio_res["morse_decoded"]), "audio Morse")
        lsb_audio = audio_res.get("lsb_extraction", {})
        if isinstance(lsb_audio, dict):
            self.add_flags(lsb_audio.get("flags"), "audio LSB")
            if lsb_audio.get("readable_text") and not lsb_audio.get("flags"):
                self.add_finding("high", "Readable Text in Audio LSB", lsb_audio["readable_text"][:80])

    def _step_video(self) -> None:
        video_res = VideoAnalyzer(self.filepath, self.output_dir).analyze()
        self.results["video_analysis"] = video_res
        n_frames = video_res.get("frames_extracted", 0)
        if n_frames > 0:
            self.add_finding("info", "Video Frames Extracted", f"{n_frames} frame(s) extracted and analyzed")
        self.add_flags(video_res.get("flags_found"), "video bytes")
        inter = video_res.get("inter_frame_stego", {})
        if isinstance(inter, dict) and inter.get("suspicious"):
            self.add_finding("high", "Inter-Frame Stego Detected", inter.get("technique", "Unknown technique"))
        for lsb_f in video_res.get("lsb_frame_analysis", []):
            if not isinstance(lsb_f, dict):
                continue
            self.add_flags(lsb_f.get("flags"), f"frame {lsb_f.get('frame_index', '?')} LSB")
            if lsb_f.get("readable_text") and not lsb_f.get("flags"):
                self.add_finding("high", f"Readable Text in Frame {lsb_f.get('frame_index', '?')} LSB",
                                 lsb_f["readable_text"][:80])

    def _step_nuclear(self) -> None:
        nuclear: Dict[str, Any] = {"xor_bruteforce": []}
        appended = (self.results.get("hex_analysis", {}) or {}).get("appended_data", {}) or {}
        data = b""
        if appended.get("offset") is not None:
            try:
                with open(self.filepath, "rb") as fh:
                    fh.seek(int(appended["offset"]))
                    data = fh.read(64 * 1024)
            except OSError:
                data = b""
        runner = ExternalToolsRunner(self.filepath, self.output_dir, self.wordlist,
                                     scan_results=self.results, mode=self.mode)
        if data and cfg("nuclear.xor_bruteforce", True):
            xor_results = runner.xor_bruteforce(data)
            nuclear["xor_bruteforce"] = xor_results
            nuclear["xor_input"] = f"{len(data)} bytes appended after end of file"
            shown = 0
            for xr in xor_results:
                if xr.get("flags"):
                    self.add_flags(xr["flags"], f"XOR key {xr['key_hex']} on appended data")
                elif xr.get("english_score", 0) >= 0.5 and shown < 3:
                    shown += 1
                    self.add_finding("high", f"XOR Key {xr['key_hex']} Reveals Text", xr["decoded_text"][:80])
        smart = runner.generate_smart_passwords(self.results)
        nuclear["smart_passwords_generated"] = len(smart)
        nuclear["smart_passwords_sample"] = smart[:10]
        nuclear["password_candidates"] = len(runner.password_candidates())
        self.results["nuclear_analysis"] = nuclear
        if smart:
            self.add_finding("info", "Smart Passwords Generated",
                             f"{len(smart)} passwords derived from filename/metadata (used by steghide/outguess/openstego)")

    # ------------------------------------------------------------------ #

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
        if self.flags:
            print(f"{'─' * 40}")
            print(f"   🚩 FLAGS ({len(self.flags)}):")
            for f, sources in self.flags.items():
                print(f"      {f}   [{', '.join(sources[:3])}]")
        print("-" * 75)
