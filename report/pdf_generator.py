"""
StegXtract — Professional PDF Report Generator
===============================================

Generates a premium PDF forensic report with:
- Cover page with branding
- Executive summary with threat verdict
- Color-coded severity throughout
- All 12 analysis sections matching the MD report
- Embedded visual analysis images
- Professional table formatting
- Page headers/footers with page numbers
"""

import os
import datetime
import logging
from typing import Any, Dict, List, Optional

try:
    from fpdf import FPDF
except ImportError:
    FPDF = None  # Handled at generate() time

from utils.version import __version__

logger = logging.getLogger("stegxtract.pdf_report")

# Without fpdf2 the module must still import (the CLI and web UI import it
# unconditionally); generate() raises a clear error instead.
_FPDFBase = FPDF if FPDF is not None else object


# ====================================================================== #
#  Custom FPDF class with header/footer                                  #
# ====================================================================== #

class StegXtractPDF(_FPDFBase):
    """Custom FPDF subclass with StegXtract branding."""

    def header(self):
        self.set_fill_color(15, 23, 42)      # Slate-900
        self.rect(0, 0, 210, 14, "F")
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 9)
        self.set_y(3)
        self.cell(0, 8, f"STEGXTRACT v{__version__}  |  FORENSIC ANALYSIS REPORT", 0, 0, "L")
        self.cell(0, 8, datetime.date.today().isoformat(), 0, 1, "R")
        self.ln(6)

    def footer(self):
        self.set_y(-12)
        self.set_text_color(120, 120, 120)
        self.set_font("Helvetica", "I", 7)
        self.cell(
            0, 8,
            f"Page {self.page_no()}/{{nb}}  -  StegXtract - Ultimate Steganography CTF Forensics Toolkit",
            0, 0, "C",
        )

    # ----- fpdf2 compatibility ---------------------------------------------

    def cell(self, w=None, h=None, text="", border=0, ln=None, align=None, fill=False, **kwargs):
        """Accept the legacy ``ln`` argument and map it to ``new_x``/``new_y``.

        fpdf2 deprecated ``ln`` in 2.5.2 and will remove it; the report code
        uses the classic positional form throughout.
        """
        if ln is not None and "new_x" not in kwargs and "new_y" not in kwargs:
            if ln == 1:
                kwargs.update(new_x="LMARGIN", new_y="NEXT")
            elif ln == 2:
                kwargs.update(new_x="LEFT", new_y="NEXT")
            else:
                kwargs.update(new_x="RIGHT", new_y="TOP")
        if align is not None:
            kwargs["align"] = align
        return super().cell(w, h, text, border, fill=fill, **kwargs)

    # ----- helpers --------------------------------------------------------

    def mc(self, h: float, text: str) -> None:
        """multi_cell that returns the cursor to the left margin on the next line.

        fpdf2's default leaves the cursor at the right edge, so the next
        full-width cell has no room ("Not enough horizontal space").
        """
        self.multi_cell(0, h, text, new_x="LMARGIN", new_y="NEXT")

    def section_title(self, num: int, title: str) -> None:
        """Print a numbered section heading."""
        self.set_font("Helvetica", "B", 13)
        self.set_text_color(15, 23, 42)
        self.cell(0, 10, _safe_str(f"{num}. {title}"), ln=1)
        # Underline
        self.set_draw_color(59, 130, 246)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(3)

    def kv_row(self, key: str, value: str, key_w: int = 50) -> None:
        """Print a bordered key-value row."""
        try:
            self.set_font("Helvetica", "B", 9)
            self.cell(key_w, 7, _safe_str(key), 1)
            self.set_font("Helvetica", "", 9)
            self.cell(0, 7, _safe_str(value)[:100], 1, 1)
        except Exception:
            self.ln(7)

    def table_header(self, cols: List[tuple]) -> None:
        """Draw a table header row.  cols = [(label, width), ...]."""
        self.set_font("Helvetica", "B", 8)
        self.set_fill_color(241, 245, 249)
        for label, w in cols:
            self.cell(w, 7, label, 1, 0, "C", True)
        self.ln()

    def table_row(self, values: List[str], widths: List[int]) -> None:
        """Draw one data row."""
        try:
            self.set_font("Helvetica", "", 8)
            for val, w in zip(values, widths):
                self.cell(w, 6, _safe_str(val)[:50], 1)
            self.ln()
        except Exception:
            self.ln(6)

    def finding_line(self, severity: str, text: str) -> None:
        """Print a colored finding bullet. Skips on rendering errors."""
        colors = {
            "critical": (220, 38, 38),
            "high": (234, 88, 12),
            "medium": (202, 138, 4),
            "low": (37, 99, 235),
            "info": (100, 116, 139),
        }
        try:
            r, g, b = colors.get(severity.lower(), (0, 0, 0))
            self.set_text_color(r, g, b)
            self.set_font("Helvetica", "B", 9)
            self.cell(25, 6, f"  [{severity.upper()}]")
            self.set_text_color(30, 30, 30)
            self.set_font("Helvetica", "", 9)
            self.mc(6, _safe_str(text)[:120])
        except Exception:
            self.set_text_color(30, 30, 30)
            self.ln(6)


# ====================================================================== #
#  Utility                                                                #
# ====================================================================== #

def _safe_str(val: Any) -> str:
    """Ensure a printable string; replace chars that fpdf2 can't handle."""
    if val is None:
        return "N/A"
    s = str(val)
    # Strip control characters (except newline/tab for multi_cell)
    s = "".join(c if (c in "\n\t" or (ord(c) >= 32 and ord(c) != 127)) else "?" for c in s)
    # Replace common symbols with ASCII before the latin-1 conversion
    for src, dst in (("\u2014", "-"), ("\u2013", "-"), ("\u2022", "-"), ("\u2192", "->"),
                     ("\u2248", "~"), ("\u03b2", "beta"), ("\u2713", "OK"), ("\u2026", "...")):
        s = s.replace(src, dst)
    # fpdf core fonts use latin-1; anything else becomes '?'
    s = s.encode("latin-1", errors="replace").decode("latin-1")
    return s if s else "N/A"


def _g(d: Any, *keys, default=None):
    """Nested dict safe access."""
    for k in keys:
        if isinstance(d, dict):
            d = d.get(k, default)
        else:
            return default
    return d


# ====================================================================== #
#  Report Generator                                                       #
# ====================================================================== #

class PDFReportGenerator:
    """Builds a professional PDF forensic report from StegXtract scan results."""

    def __init__(self, scan_results: Dict[str, Any], image_path: str, output_dir: str = "output"):
        self.results = scan_results
        self.image_path = os.path.abspath(image_path)
        self.filename = os.path.basename(image_path)
        self.output_dir = output_dir

    def generate(self) -> str:
        """Build and export the PDF.  Returns the file path."""
        if FPDF is None:
            raise ImportError("fpdf2 is not installed. Run: pip install fpdf2")

        pdf_path = os.path.join(
            self.output_dir, f"report_{os.path.splitext(self.filename)[0]}.pdf"
        )

        pdf = StegXtractPDF(orientation="P", unit="mm", format="A4")
        pdf.alias_nb_pages()
        pdf.set_auto_page_break(auto=True, margin=18)

        fa = self.results.get("file_analysis", {})
        meta = self.results.get("metadata_analysis", {})
        sa = self.results.get("strings_analysis", {})
        ha = self.results.get("hex_analysis", {})
        fs = self.results.get("format_specific", {})
        lsb = self.results.get("lsb_analysis", {})
        pix = self.results.get("pixel_analysis", {})
        va = self.results.get("visual_analysis", {})
        ea = self.results.get("embedded_analysis", {})
        enc = self.results.get("encoding_detection", {})
        ext_tools = self.results.get("external_tools", {})

        # ── Collect findings ──────────────────────────────────────────
        findings = self._collect_findings(fa, sa, lsb, fs, ea, pix, meta, enc, ext_tools)
        total = sum(len(v) for v in findings.values())
        if findings["critical"]:
            verdict = "STEGO DETECTED"
            vr, vg, vb = 220, 38, 38
        elif findings["high"]:
            verdict = "SUSPICIOUS"
            vr, vg, vb = 234, 88, 12
        elif findings["medium"]:
            verdict = "INCONCLUSIVE"
            vr, vg, vb = 202, 138, 4
        else:
            verdict = "CLEAN"
            vr, vg, vb = 22, 163, 74

        # ── Cover page ────────────────────────────────────────────────
        pdf.add_page()
        pdf.set_font("Helvetica", "B", 28)
        pdf.set_text_color(15, 23, 42)
        pdf.ln(25)
        pdf.cell(0, 15, f"StegXtract v{__version__}", ln=1, align="C")
        pdf.set_font("Helvetica", "", 14)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(0, 10, "Steganography Forensic Analysis Report", ln=1, align="C")
        pdf.ln(15)

        pdf.set_font("Helvetica", "", 11)
        pdf.set_text_color(30, 30, 30)
        pdf.cell(0, 8, f"Target: {self.filename}", ln=1, align="C")
        pdf.cell(0, 8, f"Size: {_g(fa, 'file_info', 'size_bytes', default=0):,} bytes", ln=1, align="C")
        pdf.cell(0, 8, f"Date: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=1, align="C")
        pdf.ln(10)

        # Verdict badge
        pdf.set_font("Helvetica", "B", 18)
        pdf.set_text_color(vr, vg, vb)
        pdf.cell(0, 12, f"VERDICT: {verdict}", ln=1, align="C")
        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(80, 80, 80)
        pdf.cell(0, 8, f"Total Findings: {total}", ln=1, align="C")

        # ── 1. Executive Summary ──────────────────────────────────────
        pdf.add_page()
        pdf.section_title(1, "Executive Summary")

        pdf.kv_row("Target File", self.filename)
        pdf.kv_row("Full Path", self.image_path[:90])
        pdf.kv_row("File Size", f"{_g(fa, 'file_info', 'size_bytes', default=0):,} bytes")
        pdf.kv_row("Magic Type", str(_g(fa, 'magic_bytes', 'detected_type', default='Unknown')))
        pdf.kv_row("Shannon Entropy", str(_g(fa, 'entropy', 'entropy', default='N/A')))
        pdf.kv_row("Forensic Verdict", verdict)
        pdf.kv_row("Findings", f"C:{len(findings['critical'])} H:{len(findings['high'])} M:{len(findings['medium'])} L:{len(findings['low'])}")
        pdf.ln(5)

        # Flags (de-duplicated by the scanner)
        flags_summary = self.results.get("flags_summary") or []
        if flags_summary:
            pdf.set_font("Helvetica", "B", 11)
            pdf.set_text_color(220, 38, 38)
            pdf.cell(0, 8, f"Flags Found ({len(flags_summary)}):", ln=1)
            pdf.set_font("Courier", "B", 10)
            for item in flags_summary[:20]:
                srcs = ", ".join(item.get("sources", [])[:3])
                pdf.mc(6, _safe_str(f"  {item.get('flag')}   [{srcs}]")[:180])
            pdf.set_text_color(30, 30, 30)
            pdf.ln(2)

        # Key findings
        if total > 0:
            pdf.set_font("Helvetica", "B", 11)
            pdf.set_text_color(15, 23, 42)
            pdf.cell(0, 8, "Key Findings:", ln=1)
            for sev in ("critical", "high", "medium", "low"):
                for f in findings[sev][:5]:
                    pdf.finding_line(sev, f)
            pdf.ln(3)

        # ── 2. File Integrity ─────────────────────────────────────────
        pdf.section_title(2, "File Integrity & Hashes")
        hashes = fa.get("hashes", {})
        pdf.kv_row("MD5", hashes.get("md5", "N/A"))
        pdf.kv_row("SHA-1", hashes.get("sha1", "N/A"))
        pdf.kv_row("SHA-256", hashes.get("sha256", "N/A"))

        # Trailer
        trailer = fa.get("trailer", fa.get("trailer_analysis", {}))
        if isinstance(trailer, dict):
            pdf.kv_row("EOF Trailer", trailer.get("status", "N/A"))
            if trailer.get("has_appended_data"):
                pdf.kv_row("Appended Bytes", str(trailer.get("appended_bytes_count", 0)))
        pdf.ln(3)

        # ── 3. Metadata ──────────────────────────────────────────────
        pdf.section_title(3, "Metadata Analysis")
        exif = meta.get("exif", _g(meta, "exif_analysis", "exif", default={}))
        if isinstance(exif, dict) and exif:
            cols = [("Tag", 50), ("Value", 140)]
            pdf.table_header(cols)
            for k, v in list(exif.items())[:15]:
                pdf.table_row([str(k), str(v)[:80]], [50, 140])

        gps = meta.get("gps", _g(meta, "exif_analysis", "gps", default={}))
        if isinstance(gps, dict) and "latitude" in gps:
            pdf.ln(2)
            pdf.kv_row("GPS Latitude", str(gps["latitude"]))
            pdf.kv_row("GPS Longitude", str(gps["longitude"]))
        pdf.ln(3)

        # ── 4. Strings & Flags ────────────────────────────────────────
        pdf.section_title(4, "Strings & Flags")
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(0, 6, f"ASCII strings: {sa.get('ascii_strings_count', 0)}  |  Unicode strings: {sa.get('unicode_strings_count', 0)}", ln=1)
        if sa.get("flags_found"):
            pdf.ln(2)
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(220, 38, 38)
            pdf.cell(0, 7, "FLAGS DETECTED:", ln=1)
            pdf.set_font("Courier", "B", 10)
            for f in sa["flags_found"]:
                pdf.cell(0, 6, f"  {_safe_str(f)}", ln=1)
            pdf.set_text_color(30, 30, 30)
        pdf.ln(3)

        # ── 5. LSB Analysis ──────────────────────────────────────────
        pdf.section_title(5, "LSB Analysis")
        lsb_rand = lsb.get("lsb_randomness", {})
        if isinstance(lsb_rand, dict) and lsb_rand:
            cols = [("Channel", 30), ("1's Ratio", 30), ("Run Ratio", 30), ("Entropy", 30), ("Verdict", 70)]
            pdf.table_header(cols)
            for k, v in lsb_rand.items():
                if isinstance(v, dict):
                    pdf.table_row(
                        [k, f"{v.get('ratio_ones', 0):.4f}", f"{v.get('run_ratio', 0):.4f}",
                         f"{v.get('byte_entropy', 0):.4f}", str(v.get('verdict', 'N/A'))],
                        [30, 30, 30, 30, 70],
                    )

        if lsb.get("flags_found"):
            pdf.ln(2)
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(220, 38, 38)
            pdf.cell(0, 7, "FLAGS FOUND IN LSB:", ln=1)
            pdf.set_font("Courier", "B", 10)
            for f in lsb["flags_found"]:
                pdf.cell(0, 6, f"  {_safe_str(f)}", ln=1)
            pdf.set_text_color(30, 30, 30)

        if lsb.get("successful_extractions"):
            pdf.ln(2)
            pdf.set_font("Helvetica", "B", 9)
            pdf.cell(0, 7, "Readable LSB payloads:", ln=1)
            pdf.set_font("Courier", "", 8)
            for e in lsb["successful_extractions"][:5]:
                try:
                    text = f"[{e.get('channel_key', '?')}] {_safe_str(e.get('text_preview', ''))[:120]}"
                    pdf.mc(5, text)
                except Exception:
                    pass
        pdf.ln(3)

        # ── 6. Statistical Analysis ──────────────────────────────────
        pdf.section_title(6, "Statistical Pixel Analysis")
        if isinstance(pix, dict) and not pix.get("error"):
            ov = pix.get("overall_verdict", "N/A")
            pdf.kv_row("Overall Verdict", str(ov))

            # Chi-square
            chi_ch = _g(pix, "chi_square", "channels", default={})
            if isinstance(chi_ch, dict) and chi_ch:
                pdf.ln(2)
                pdf.set_font("Helvetica", "B", 10)
                pdf.cell(0, 7, "Chi-Square Test:", ln=1)
                cols = [("Channel", 30), ("Chi2", 35), ("P-Value", 35), ("Verdict", 90)]
                pdf.table_header(cols)
                for k, v in chi_ch.items():
                    if isinstance(v, dict):
                        pdf.table_row(
                            [k, str(v.get('chi2_statistic', 'N/A'))[:10],
                             str(v.get('p_value', 'N/A'))[:10], str(v.get('verdict', 'N/A'))],
                            [30, 35, 35, 90],
                        )

            # RS analysis
            rs_ch = _g(pix, "rs_analysis", "channels", default={})
            if isinstance(rs_ch, dict) and rs_ch:
                pdf.ln(2)
                pdf.set_font("Helvetica", "B", 10)
                pdf.cell(0, 7, "RS Analysis:", ln=1)
                cols = [("Channel", 25), ("R(M)", 25), ("S(M)", 25), ("R(-M)", 25), ("S(-M)", 25), ("Est.%", 25), ("Verdict", 40)]
                pdf.table_header(cols)
                for k, v in rs_ch.items():
                    if isinstance(v, dict):
                        est = (v.get("estimated_message_length", 0) or 0) * 100
                        pdf.table_row(
                            [k, str(v.get('R_M', ''))[:8], str(v.get('S_M', ''))[:8],
                             str(v.get('R_neg_M', ''))[:8], str(v.get('S_neg_M', ''))[:8],
                             f"{est:.1f}", str(v.get('verdict', ''))[:20]],
                            [25, 25, 25, 25, 25, 25, 40],
                        )
        pdf.ln(3)

        # ── 7. Embedded Files ────────────────────────────────────────
        pdf.section_title(7, "Embedded Files & Carving")
        extracted = ea.get("extracted_files", []) if isinstance(ea, dict) else []
        if extracted:
            cols = [("File Type", 50), ("Offset", 30), ("Size", 40), ("Status", 70)]
            pdf.table_header(cols)
            for ex in extracted:
                saved = os.path.basename(ex.get("saved_path", "")) if ex.get("saved_path") else "Extracted"
                pdf.table_row(
                    [str(ex.get('name', '?')), str(ex.get('offset', '?')),
                     f"{ex.get('size_bytes', 0):,} bytes", saved],
                    [50, 30, 40, 70],
                )
        else:
            pdf.set_font("Helvetica", "", 9)
            pdf.cell(0, 7, "No embedded files detected.", ln=1)
        pdf.ln(3)

        # ── 8. Encoding Detection ────────────────────────────────────
        pdf.section_title(8, "Encoding Detection")
        if isinstance(enc, dict) and enc.get("decoded_results"):
            decoded = enc["decoded_results"]
            cols = [("Encoding", 40), ("Confidence", 25), ("Decoded Data", 125)]
            pdf.table_header(cols)
            for dr in decoded[:10]:
                conf = dr.get("confidence", 0)
                pdf.table_row(
                    [str(dr.get('encoding_type', '?')), f"{conf:.0%}",
                     str(dr.get('decoded_data', ''))[:60]],
                    [40, 25, 125],
                )
            enc_flags = enc.get("flags_found", [])
            if enc_flags:
                pdf.ln(2)
                pdf.set_font("Helvetica", "B", 10)
                pdf.set_text_color(220, 38, 38)
                pdf.cell(0, 7, "FLAGS FOUND VIA DECODING:", ln=1)
                pdf.set_font("Courier", "B", 10)
                for f in enc_flags:
                    pdf.cell(0, 6, f"  {_safe_str(f)}", ln=1)
                pdf.set_text_color(30, 30, 30)
        else:
            pdf.set_font("Helvetica", "", 9)
            status = enc.get("status", enc.get("summary", "Not available")) if isinstance(enc, dict) else "N/A"
            pdf.cell(0, 7, str(status), ln=1)
        pdf.ln(3)

        # ── 9. Visual Analysis ───────────────────────────────────────
        pdf.section_title(9, "Visual Analysis")
        if isinstance(va, dict) and not va.get("error"):
            generated = va.get("generated_files", va.get("files", []))
            if isinstance(generated, list) and generated:
                pdf.set_font("Helvetica", "", 9)
                pdf.cell(0, 7, f"Generated {len(generated)} visual analysis images.", ln=1)
                # Try to embed up to 4 images
                embedded_count = 0
                for gf in generated[:8]:
                    img_path = gf if isinstance(gf, str) else gf.get("path", "")
                    if os.path.isfile(img_path) and embedded_count < 4:
                        try:
                            pdf.ln(2)
                            pdf.set_font("Helvetica", "I", 8)
                            pdf.cell(0, 5, os.path.basename(img_path), ln=1)
                            # Scale to fit page width
                            pdf.image(img_path, x=10, w=190)
                            pdf.ln(3)
                            embedded_count += 1
                        except Exception as e:
                            logger.debug("Failed to embed image %s: %s", img_path, e)
            else:
                pdf.set_font("Helvetica", "", 9)
                pdf.cell(0, 7, "Visual analysis images generated - see output directory.", ln=1)
        else:
            pdf.set_font("Helvetica", "", 9)
            pdf.cell(0, 7, "Visual analysis was skipped or not available.", ln=1)
        pdf.ln(3)

        # ── 10. External Tools ───────────────────────────────────────
        pdf.section_title(10, "External Tools")
        tool_results = ext_tools.get("tool_results", {}) if isinstance(ext_tools, dict) else {}
        if tool_results:
            labels = {"success": "[FOUND]", "ran": "[RAN]", "skipped": "[SKIP]", "error": "[ERR]"}
            for tool_name, tool_res in tool_results.items():
                if not isinstance(tool_res, dict):
                    continue
                status = tool_res.get("status", "unknown")
                pdf.set_font("Helvetica", "B", 10)
                pdf.set_text_color(15, 23, 42)
                pdf.cell(0, 7, f"{labels.get(status, '[?]')} {tool_name} - {status.upper()}", ln=1)
                pdf.set_font("Helvetica", "", 8)
                pdf.set_text_color(30, 30, 30)
                lines = tool_res.get("hits") if status == "success" else (
                    [tool_res.get("reason", "")] if status == "skipped" else tool_res.get("findings", [])[:1])
                for tf in (lines or [])[:3]:
                    if tf:
                        pdf.cell(0, 5, f"  - {_safe_str(tf)[:100]}", ln=1)
        elif isinstance(ext_tools, dict) and ext_tools.get("error"):
            pdf.set_font("Helvetica", "", 9)
            pdf.cell(0, 7, _safe_str(f"External tools failed: {ext_tools['error']}")[:120], ln=1)
        else:
            pdf.set_font("Helvetica", "", 9)
            pdf.cell(0, 7, "External tools were skipped or not available.", ln=1)

        # ── Output ────────────────────────────────────────────────────
        pdf.output(pdf_path)
        return pdf_path

    # ------------------------------------------------------------------ #
    #  Findings collector                                                 #
    # ------------------------------------------------------------------ #

    def _collect_findings(self, fa, sa, lsb, fs, ea, pix, meta, enc, ext) -> Dict[str, List[str]]:
        """Categorize all findings by severity.

        Uses the scanner's own finding list when present so the PDF, the
        Markdown report and the terminal all agree.
        """
        result = {"critical": [], "high": [], "medium": [], "low": []}
        scanner_findings = self.results.get("findings")
        if isinstance(scanner_findings, list):
            for f in scanner_findings:
                sev = f.get("severity", "info")
                if sev in result:
                    text = f.get("title", "")
                    if f.get("detail"):
                        text += f": {f['detail'].splitlines()[0]}"
                    result[sev].append(text)
            return result

        if isinstance(fa, dict):
            if _g(fa, "extension_mismatch", "mismatch"):
                result["high"].append("Extension mismatch detected")
            trailer = fa.get("trailer", fa.get("trailer_analysis", {}))
            if isinstance(trailer, dict) and trailer.get("has_appended_data"):
                result["high"].append(f"Appended data: {trailer.get('appended_bytes_count', 0):,} bytes")
            if _g(fa, "dual_headers", "found"):
                result["high"].append("Multiple file headers found")
            if _g(fa, "polyglot", "is_polyglot"):
                result["critical"].append("Polyglot file detected")

        if isinstance(sa, dict):
            for f in sa.get("flags_found", []):
                result["critical"].append(f"Flag in strings: {f}")

        if isinstance(lsb, dict):
            for f in lsb.get("flags_found", []):
                result["critical"].append(f"Flag in LSB: {f}")
            for e in lsb.get("successful_extractions", [])[:3]:
                result["high"].append(f"LSB payload: {e.get('channel_key', '?')}")

        if isinstance(fs, dict):
            if fs.get("crc_errors"):
                result["high"].append(f"{len(fs['crc_errors'])} PNG CRC errors")
            dim = fs.get("dimension_brute_force", {})
            if isinstance(dim, dict) and dim.get("status") == "DIMENSIONS RECOVERED":
                result["critical"].append("PNG dimensions corrected")

        if isinstance(ea, dict):
            for ex in ea.get("extracted_files", []):
                result["critical"].append(f"Embedded file: {ex.get('name')}")

        if isinstance(enc, dict):
            for f in enc.get("flags_found", []):
                result["critical"].append(f"Flag via decoding: {f}")

        if isinstance(ext, dict):
            for t, r in ext.items():
                if isinstance(r, dict) and r.get("status") == "success":
                    result["critical"].append(f"Tool success: {t}")

        return result
