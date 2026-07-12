"""
StegXtract master scanner orchestrator.
Runs all analyzer modules in sequence, counts findings, and aggregates results.
"""

import os
import time
import logging
from typing import Dict, Any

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

from utils.colors import banner, success, error, info, warning, section_header, finding, progress

logger = logging.getLogger("stegxtract.scanner")

class StegXtractScanner:
    """Master scanner orchestrator running all stego forensic checks."""

    def __init__(self, filepath: str, output_dir: str = None, mode: str = "normal", wordlist: str = None, no_visual: bool = False, no_external: bool = False):
        self.filepath = os.path.abspath(filepath)
        self.filename = os.path.basename(filepath)
        self.output_dir = os.path.abspath(output_dir or os.path.join("output", os.path.splitext(self.filename)[0]))
        self.mode = mode
        self.wordlist = wordlist
        self.no_visual = no_visual
        self.no_external = no_external
        self.results = {}
        self.findings_count = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        os.makedirs(self.output_dir, exist_ok=True)

    def _detect_image_type(self) -> str:
        """Verify image format based on magic bytes."""
        analyzer = FileAnalyzer(self.filepath)
        res = analyzer.detect_magic_bytes()
        desc = res.get("detected_type", "").lower()
        if "png" in desc:
            return "png"
        elif "jpeg" in desc or "jpg" in desc:
            return "jpeg"
        elif "gif" in desc:
            return "gif"
        elif "bmp" in desc:
            return "bmp"
        elif "tiff" in desc:
            return "tiff"
        elif "webp" in desc:
            return "webp"
        return "unknown"

    def increment_findings(self, severity: str):
        """Helper to increment findings counts."""
        sev = severity.lower()
        if sev in self.findings_count:
            self.findings_count[sev] += 1

    def scan(self) -> Dict[str, Any]:
        """Orchestrate all scans sequentially."""
        banner()
        print(info(f"Starting A-to-Z comprehensive scan of: {self.filepath}"))
        print(info(f"Output reports and extracted files will be saved in: {self.output_dir}"))
        print("-" * 75)
        
        self.start_time = time.time()
        steps_total = 10
        if self.no_visual:
            steps_total -= 1
        if self.no_external:
            steps_total -= 1
        
        curr_step = 1

        # ----------------------------------------------------
        # Step 1: File Analysis
        # ----------------------------------------------------
        progress(curr_step, steps_total, "Running File Analysis...")
        try:
            fa = FileAnalyzer(self.filepath)
            self.results["file_analysis"] = fa.analyze()
            
            # Count anomalies
            fa_res = self.results["file_analysis"]
            if fa_res.get("extension_mismatch", {}).get("mismatch"):
                self.increment_findings("high")
                print(finding("high", "Extension Mismatch", f"Magic bytes claim {fa_res['extension_mismatch']['detected_type']} but extension is {fa_res['extension_mismatch']['extension']}"))
            if fa_res.get("trailer_analysis", {}).get("has_appended_data"):
                self.increment_findings("high")
                print(finding("high", "Appended Data Detected", f"{fa_res['trailer_analysis']['appended_bytes_count']} bytes found after logical EOF"))
            if fa_res.get("entropy", {}).get("entropy", 0) > 7.9:
                self.increment_findings("medium")
                print(finding("medium", "High Shannon Entropy", f"File entropy is {fa_res['entropy']['entropy']} - possible encryption/compression"))
        except Exception as e:
            self.results["file_analysis"] = {"error": str(e)}
            print(error(f"File analysis failed: {str(e)}"))
        curr_step += 1

        # ----------------------------------------------------
        # Step 2: Metadata Analysis
        # ----------------------------------------------------
        progress(curr_step, steps_total, "Running Metadata Analysis...")
        try:
            ma = MetadataAnalyzer(self.filepath, self.output_dir)
            self.results["metadata_analysis"] = ma.analyze()
            
            ma_res = self.results["metadata_analysis"]
            gps_info = ma_res.get("exif_analysis", {}).get("gps", {})
            if gps_info and "latitude" in gps_info:
                self.increment_findings("medium")
                print(finding("medium", "GPS Location Found", f"Coordinates: {gps_info['latitude']}, {gps_info['longitude']}"))
            if ma_res.get("anomalies", {}).get("suspicious"):
                for w in ma_res["anomalies"]["warnings"]:
                    self.increment_findings("medium")
                    print(finding("medium", "Suspicious Metadata Tag", w))
        except Exception as e:
            self.results["metadata_analysis"] = {"error": str(e)}
            print(error(f"Metadata analysis failed: {str(e)}"))
        curr_step += 1

        # ----------------------------------------------------
        # Step 3: Strings Analysis
        # ----------------------------------------------------
        progress(curr_step, steps_total, "Running Strings Analysis...")
        try:
            sa = StringAnalyzer(self.filepath)
            self.results["strings_analysis"] = sa.analyze()
            
            sa_res = self.results["strings_analysis"]
            if sa_res.get("flags_found"):
                for f in sa_res["flags_found"]:
                    self.increment_findings("critical")
                    print(finding("critical", "CTF FLAG DETECTED IN STRINGS", f))
            if sa_res.get("base64_strings"):
                for b in sa_res["base64_strings"]:
                    self.increment_findings("medium")
                    print(finding("medium", "Base64 Decoded", f"Found: '{b['encoded']}' -> '{b['decoded']}'"))
            if sa_res.get("hex_strings"):
                for h in sa_res["hex_strings"]:
                    self.increment_findings("medium")
                    print(finding("medium", "Hex Decoded", f"Found: '{h['encoded']}' -> '{h['decoded']}'"))
        except Exception as e:
            self.results["strings_analysis"] = {"error": str(e)}
            print(error(f"Strings analysis failed: {str(e)}"))
        curr_step += 1

        # ----------------------------------------------------
        # Step 4: Hex Analysis
        # ----------------------------------------------------
        progress(curr_step, steps_total, "Running Hex Analysis...")
        try:
            ha = HexAnalyzer(self.filepath)
            self.results["hex_analysis"] = ha.analyze()
            
            ha_res = self.results["hex_analysis"]
            if ha_res.get("embedded_signatures"):
                for sig in ha_res["embedded_signatures"]:
                    self.increment_findings("medium")
                    print(finding("medium", "Embedded Signature", f"Found {sig['name']} signature at offset {sig['offset']}"))
        except Exception as e:
            self.results["hex_analysis"] = {"error": str(e)}
            print(error(f"Hex analysis failed: {str(e)}"))
        curr_step += 1

        # ----------------------------------------------------
        # Step 5: Format-Specific Analysis
        # ----------------------------------------------------
        img_type = self._detect_image_type()
        progress(curr_step, steps_total, f"Running Format-Specific Analysis ({img_type.upper()})...")
        try:
            if img_type == "png":
                pa = PNGAnalyzer(self.filepath)
                self.results["format_specific"] = pa.analyze()
                
                pa_res = self.results["format_specific"]
                if pa_res.get("crc_errors"):
                    for err in pa_res["crc_errors"]:
                        self.increment_findings("high")
                        print(finding("high", "PNG Chunk CRC Mismatch", f"Chunk {err['type']} at offset {err['offset']} has corrupted CRC"))
                if pa_res.get("dimension_brute_force", {}).get("status") == "DIMENSIONS RECOVERED":
                    self.increment_findings("critical")
                    print(finding("critical", "PNG Dimensions Recovered via Brute-Force", f"Original: {pa_res['dimension_brute_force']['original_dimensions']} -> Corrected: {pa_res['dimension_brute_force']['correct_dimensions']}"))
            elif img_type == "jpeg":
                ja = JPEGAnalyzer(self.filepath, self.output_dir)
                self.results["format_specific"] = ja.analyze()
            elif img_type == "gif":
                ga = GIFAnalyzer(self.filepath, self.output_dir)
                self.results["format_specific"] = ga.analyze()
            else:
                self.results["format_specific"] = {"status": "No specific analyzer for format"}
        except Exception as e:
            self.results["format_specific"] = {"error": str(e)}
            print(error(f"Format-specific analysis failed: {str(e)}"))
        curr_step += 1

        # ----------------------------------------------------
        # Step 6: LSB Analysis
        # ----------------------------------------------------
        progress(curr_step, steps_total, "Running LSB (Least Significant Bit) Analysis...")
        try:
            lsba = LSBAnalyzer(self.filepath, self.output_dir)
            self.results["lsb_analysis"] = lsba.analyze()
            
            lsb_res = self.results["lsb_analysis"]
            if lsb_res.get("flags_found"):
                for fl in lsb_res["flags_found"]:
                    self.increment_findings("critical")
                    print(finding("critical", "CTF FLAG DETECTED IN LSB", fl))
            if lsb_res.get("successful_extractions"):
                for ext_txt in lsb_res["successful_extractions"]:
                    self.increment_findings("high")
                    print(finding("high", "Readable LSB Payload Found", f"{ext_txt['channel_key']} plane, first 100 chars: {ext_txt['text_preview']}"))
        except Exception as e:
            self.results["lsb_analysis"] = {"error": str(e)}
            print(error(f"LSB analysis failed: {str(e)}"))
        curr_step += 1

        # ----------------------------------------------------
        # Step 7: Statistical Analysis
        # ----------------------------------------------------
        progress(curr_step, steps_total, "Running Statistical Pixel Analysis (Chi-Square / RS)...")
        try:
            pixa = PixelAnalyzer(self.filepath)
            self.results["pixel_analysis"] = pixa.analyze()
            
            pix_res = self.results["pixel_analysis"]
            # Chi-square checks
            for name, v in pix_res.get("chi_square", {}).get("channels", {}).items():
                if "likely_stego" in v.get("verdict", ""):
                    self.increment_findings("high")
                    print(finding("high", f"Chi-Square Stego Detection: {name}", f"P-Value: {v.get('p_value')} - LSB Stego highly probable"))
            # RS analysis checks
            for name, v in pix_res.get("rs_analysis", {}).get("channels", {}).items():
                if "likely_stego" in v.get("verdict", ""):
                    self.increment_findings("high")
                    print(finding("high", f"RS-Analysis Stego Detection: {name}", f"Estimated Payload: {v.get('estimated_message_length') * 100:.2f}%"))
        except Exception as e:
            self.results["pixel_analysis"] = {"error": str(e)}
            print(error(f"Statistical pixel analysis failed: {str(e)}"))
        curr_step += 1

        # ----------------------------------------------------
        # Step 8: Visual Analysis
        # ----------------------------------------------------
        if not self.no_visual:
            progress(curr_step, steps_total, "Generating Visual Analysis (Bit planes, Channels)...")
            try:
                va = VisualAnalyzer(self.filepath, self.output_dir)
                self.results["visual_analysis"] = va.analyze()
            except Exception as e:
                self.results["visual_analysis"] = {"error": str(e)}
                print(error(f"Visual analysis failed: {str(e)}"))
            curr_step += 1

        # ----------------------------------------------------
        # Step 9: Embedded Files Extraction
        # ----------------------------------------------------
        progress(curr_step, steps_total, "Scanning for Embedded Files (Data Carving)...")
        try:
            ea = EmbeddedAnalyzer(self.filepath, self.output_dir)
            self.results["embedded_analysis"] = ea.analyze()
            
            ea_res = self.results["embedded_analysis"]
            if ea_res.get("extracted_files"):
                for ex in ea_res["extracted_files"]:
                    self.increment_findings("critical")
                    print(finding("critical", "Embedded File Carved & Extracted", f"Type: {ex['name']} ({ex['size_bytes']} bytes) -> Saved: {ex['saved_path']}"))
        except Exception as e:
            self.results["embedded_analysis"] = {"error": str(e)}
            print(error(f"Embedded analysis failed: {str(e)}"))
        curr_step += 1

        # ----------------------------------------------------
        # Step 10: External Tools Analysis
        # ----------------------------------------------------
        if not self.no_external:
            progress(curr_step, steps_total, "Running External CLI Tools...")
            try:
                # Use built-in wordlist path from scanner if needed
                wordlist_to_use = self.wordlist
                runner = ExternalToolsRunner(self.filepath, self.output_dir, wordlist_to_use)
                self.results["external_tools"] = runner.analyze()
                
                # Check for stegseek/steghide findings
                ext_res = self.results["external_tools"]
                for t_name, t_val in ext_res.items():
                    if isinstance(t_val, dict) and t_val.get("status") == "success":
                        self.increment_findings("critical")
                        print(finding("critical", f"External Tool Success: {t_name}", f"Output saved in report directory"))
            except Exception as e:
                self.results["external_tools"] = {"error": str(e)}
                print(error(f"External tools failed: {str(e)}"))
            curr_step += 1

        # ----------------------------------------------------
        # End scan: print metrics
        # ----------------------------------------------------
        self.scan_duration = time.time() - self.start_time
        print("-" * 75)
        print(success(f"A-to-Z Scan Complete in {self.scan_duration:.2f} seconds!"))
        self._print_summary()
        
        return self.results

    def _print_summary(self):
        """Pretty summary of findings."""
        print(section_header("SCAN FINDINGS SUMMARY"))
        print(f"🔴 CRITICAL : {self.findings_count['critical']}")
        print(f"🟠 HIGH     : {self.findings_count['high']}")
        print(f"🟡 MEDIUM   : {self.findings_count['medium']}")
        print(f"🔵 LOW      : {self.findings_count['low']}")
        print(f"⚪ INFO     : {self.findings_count['info']}")
        print("-" * 75)
