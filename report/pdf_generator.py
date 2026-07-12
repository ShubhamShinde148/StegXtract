"""
PDF Report Generator for StegXtract.
Compiles analysis results into a clean, printable PDF report using fpdf2.
"""

import os
import datetime
from fpdf import FPDF
from typing import Dict, Any

class StegXtractPDF(FPDF):
    """Custom FPDF layout for StegXtract reports."""

    def header(self):
        # Top banner decoration
        self.set_fill_color(30, 41, 59) # Slate 800
        self.rect(0, 0, 210, 15, 'F')
        
        self.set_text_color(255, 255, 255)
        self.set_font('Helvetica', 'B', 10)
        self.cell(0, -6, 'STEGXTRACE FORENSICS REPORT', 0, 0, 'L')
        self.cell(0, -6, f'DATE: {datetime.date.today().isoformat()}', 0, 1, 'R')
        self.ln(10)

    def footer(self):
        self.set_y(-15)
        self.set_text_color(100, 116, 139) # Slate 500
        self.set_font('Helvetica', 'I', 8)
        self.cell(0, 10, f'Page {self.page_no()}/{{nb}}  -  StegXtract Steganography Forensics Toolkit', 0, 0, 'C')

class PDFReportGenerator:
    """Orchestrates PDF building from scan results dict."""

    def __init__(self, scan_results: Dict[str, Any], image_path: str, output_dir: str = "output"):
        self.results = scan_results
        self.image_path = os.path.abspath(image_path)
        self.filename = os.path.basename(image_path)
        self.output_dir = output_dir

    def _severity_color(self, pdf: FPDF, severity: str):
        """Configure fill color based on finding severity."""
        sev = severity.lower()
        if sev == "critical":
            pdf.set_text_color(220, 38, 38) # Red
        elif sev == "high":
            pdf.set_text_color(234, 88, 12) # Orange
        elif sev == "medium":
            pdf.set_text_color(202, 138, 4) # Yellow/Gold
        else:
            pdf.set_text_color(37, 99, 235) # Blue

    def generate(self) -> str:
        """Draw and export the PDF report."""
        pdf_path = os.path.join(self.output_dir, f"report_{os.path.splitext(self.filename)[0]}.pdf")
        
        pdf = StegXtractPDF(orientation='P', unit='mm', format='A4')
        pdf.alias_nb_pages()
        pdf.add_page()
        pdf.set_auto_page_break(auto=True, margin=15)

        # Title
        pdf.set_font('Helvetica', 'B', 24)
        pdf.set_text_color(15, 23, 42) # Slate 900
        pdf.cell(0, 15, 'StegXtract Analysis Report', ln=1)
        
        pdf.set_font('Helvetica', 'I', 10)
        pdf.set_text_color(71, 85, 105) # Slate 600
        pdf.cell(0, 5, f'Target: {self.filename}  |  Generated on: {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}', ln=1)
        pdf.ln(5)

        # ----------------------------------------------------
        # 1. Executive Summary Table
        # ----------------------------------------------------
        pdf.set_font('Helvetica', 'B', 14)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(0, 10, '1. Executive Summary', ln=1)
        
        pdf.set_font('Helvetica', '', 10)
        pdf.cell(50, 8, 'Target File:', 1)
        pdf.cell(0, 8, self.filename, 1, 1)
        
        fa = self.results.get("file_analysis", {})
        size = fa.get("file_info", {}).get("size_bytes", 0)
        pdf.cell(50, 8, 'File Size:', 1)
        pdf.cell(0, 8, f'{size} bytes', 1, 1)
        
        detected_type = fa.get("magic_bytes", {}).get("detected_type", "Unknown")
        pdf.cell(50, 8, 'Detected Magic Type:', 1)
        pdf.cell(0, 8, detected_type, 1, 1)

        # Scan indicators to calculate verdict
        findings_critical = []
        findings_high = []
        findings_medium = []

        fa_res = fa
        if fa_res.get("extension_mismatch", {}).get("mismatch"):
            findings_high.append("Extension mismatch vs magic bytes")
        if fa_res.get("trailer_analysis", {}).get("has_appended_data"):
            findings_high.append("Bytes appended after end-of-file trailer")
            
        sa = self.results.get("strings_analysis", {})
        if sa.get("flags_found"):
            for f in sa["flags_found"]:
                findings_critical.append(f"Flag in strings: {f}")
        if sa.get("base64_strings"):
            for b in sa["base64_strings"]:
                findings_medium.append(f"Decoded Base64: {b['decoded']}")

        lsb = self.results.get("lsb_analysis", {})
        if lsb.get("flags_found"):
            for f in lsb["flags_found"]:
                findings_critical.append(f"Flag in LSB: {f}")
        if lsb.get("successful_extractions"):
            for ext in lsb["successful_extractions"]:
                findings_high.append(f"LSB text ({ext['channel_key']})")

        pa = self.results.get("format_specific", {})
        if pa.get("crc_errors"):
            findings_high.append(f"{len(pa['crc_errors'])} PNG CRC errors")
        if pa.get("dimension_brute_force", {}).get("status") == "DIMENSIONS RECOVERED":
            findings_critical.append("Corrected IHDR cropped dimensions")

        ea = self.results.get("embedded_analysis", {})
        if ea.get("extracted_files"):
            for ex in ea["extracted_files"]:
                findings_critical.append(f"Carved file: {ex['name']}")

        verdict = "STEGO DETECTED" if findings_critical else ("SUSPICIOUS" if findings_high else "CLEAN")
        pdf.cell(50, 8, 'Forensic Verdict:', 1)
        if verdict == "STEGO DETECTED":
            pdf.set_text_color(220, 38, 38)
            pdf.set_font('Helvetica', 'B', 10)
        elif verdict == "SUSPICIOUS":
            pdf.set_text_color(234, 88, 12)
            pdf.set_font('Helvetica', 'B', 10)
        else:
            pdf.set_text_color(22, 163, 74)
            pdf.set_font('Helvetica', 'B', 10)
            
        pdf.cell(0, 8, verdict, 1, 1)
        pdf.set_text_color(15, 23, 42)
        pdf.set_font('Helvetica', '', 10)
        pdf.ln(5)

        # ----------------------------------------------------
        # 2. Findings Indicators
        # ----------------------------------------------------
        pdf.set_font('Helvetica', 'B', 14)
        pdf.cell(0, 10, '2. Findings & Threat Indicators', ln=1)
        
        pdf.set_font('Helvetica', '', 10)
        if not findings_critical and not findings_high and not findings_medium:
            pdf.cell(0, 8, 'No suspicious steganographic indicators found in automated scans.', ln=1)
        else:
            for f in findings_critical:
                self._severity_color(pdf, "critical")
                pdf.cell(30, 8, '  CRITICAL: ', 0)
                pdf.set_text_color(15, 23, 42)
                pdf.cell(0, 8, f, 0, 1)
            for f in findings_high:
                self._severity_color(pdf, "high")
                pdf.cell(30, 8, '  HIGH: ', 0)
                pdf.set_text_color(15, 23, 42)
                pdf.cell(0, 8, f, 0, 1)
            for f in findings_medium:
                self._severity_color(pdf, "medium")
                pdf.cell(30, 8, '  MEDIUM: ', 0)
                pdf.set_text_color(15, 23, 42)
                pdf.cell(0, 8, f, 0, 1)
        pdf.ln(5)

        # ----------------------------------------------------
        # 3. File Hashes
        # ----------------------------------------------------
        pdf.set_font('Helvetica', 'B', 14)
        pdf.cell(0, 10, '3. File Integrity & Hashes', ln=1)
        
        pdf.set_font('Helvetica', '', 10)
        hashes = fa.get("hashes", {})
        pdf.cell(40, 8, 'MD5:', 1)
        pdf.set_font('Courier', '', 9)
        pdf.cell(0, 8, hashes.get("md5", "N/A"), 1, 1)
        
        pdf.set_font('Helvetica', '', 10)
        pdf.cell(40, 8, 'SHA-1:', 1)
        pdf.set_font('Courier', '', 9)
        pdf.cell(0, 8, hashes.get("sha1", "N/A"), 1, 1)
        
        pdf.set_font('Helvetica', '', 10)
        pdf.cell(40, 8, 'SHA-256:', 1)
        pdf.set_font('Courier', '', 9)
        pdf.cell(0, 8, hashes.get("sha256", "N/A"), 1, 1)
        
        pdf.set_font('Helvetica', '', 10)
        pdf.ln(5)

        # ----------------------------------------------------
        # 4. Strings & Flags
        # ----------------------------------------------------
        pdf.set_font('Helvetica', 'B', 14)
        pdf.cell(0, 10, '4. Extracted Strings & Flags', ln=1)
        
        pdf.set_font('Helvetica', '', 10)
        pdf.cell(0, 6, f'Total ASCII strings extracted: {sa.get("ascii_strings_count", 0)}', ln=1)
        pdf.cell(0, 6, f'Total Unicode strings extracted: {sa.get("unicode_strings_count", 0)}', ln=1)
        
        if sa.get("flags_found"):
            pdf.ln(2)
            pdf.set_font('Helvetica', 'B', 11)
            pdf.set_text_color(220, 38, 38)
            pdf.cell(0, 8, 'Flags Found:', ln=1)
            pdf.set_font('Courier', 'B', 10)
            for f in sa["flags_found"]:
                pdf.cell(0, 6, f'  {f}', ln=1)
            pdf.set_text_color(15, 23, 42)
            pdf.set_font('Helvetica', '', 10)
        pdf.ln(5)

        # ----------------------------------------------------
        # 5. LSB Analysis
        # ----------------------------------------------------
        pdf.set_font('Helvetica', 'B', 14)
        pdf.cell(0, 10, '5. LSB Randomness Statistics', ln=1)
        
        pdf.set_font('Helvetica', 'B', 9)
        pdf.cell(30, 8, 'Channel', 1)
        pdf.cell(40, 8, 'One\'s Ratio', 1)
        pdf.cell(40, 8, 'Run Ratio', 1)
        pdf.cell(40, 8, 'Byte Entropy', 1)
        pdf.cell(0, 8, 'Verdict', 1, 1)
        
        pdf.set_font('Helvetica', '', 9)
        for k, v in lsb.get("lsb_randomness", {}).items():
            pdf.cell(30, 8, k, 1)
            pdf.cell(40, 8, f'{v.get("ratio_ones", 0):.4f}', 1)
            pdf.cell(40, 8, f'{v.get("run_ratio", 0):.4f}', 1)
            pdf.cell(40, 8, f'{v.get("byte_entropy", 0):.4f}', 1)
            pdf.cell(0, 8, v.get("verdict"), 1, 1)
            
        if lsb.get("successful_extractions"):
            pdf.ln(2)
            pdf.set_font('Helvetica', 'B', 10)
            pdf.cell(0, 8, 'LSB Readable Strings found:', ln=1)
            pdf.set_font('Courier', '', 9)
            for ext in lsb["successful_extractions"][:5]:
                pdf.multi_cell(0, 5, f'[{ext["channel_key"]} plane] Order: {ext["order"]} -> {ext["text_preview"][:150]}...', 0, 1)
            pdf.set_font('Helvetica', '', 10)
        pdf.ln(5)

        # ----------------------------------------------------
        # 6. Embedded Files (Carver)
        # ----------------------------------------------------
        pdf.set_font('Helvetica', 'B', 14)
        pdf.cell(0, 10, '6. Embedded Archives / Files', ln=1)
        
        if not ea.get("findings"):
            pdf.cell(0, 8, 'No embedded file signatures found in binary.', ln=1)
        else:
            pdf.set_font('Helvetica', 'B', 9)
            pdf.cell(50, 8, 'File Type', 1)
            pdf.cell(30, 8, 'Offset', 1)
            pdf.cell(35, 8, 'Size (Bytes)', 1)
            pdf.cell(0, 8, 'Status', 1, 1)
            
            pdf.set_font('Helvetica', '', 9)
            for ex in ea.get("extracted_files", []):
                pdf.cell(50, 8, ex["name"], 1)
                pdf.cell(30, 8, str(ex["offset"]), 1)
                pdf.cell(35, 8, f'{ex.get("size_bytes", 0)} bytes', 1)
                pdf.cell(0, 8, f'Extracted', 1, 1)
        pdf.ln(5)

        pdf.output(pdf_path)
        return pdf_path
