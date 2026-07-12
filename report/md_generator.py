"""
Markdown Report Generator for StegXtract.
Compiles analysis results into a professional Markdown forensic report.
"""

import os
import datetime
from typing import Dict, Any

class MarkdownReportGenerator:
    """Generates a detailed markdown report of all steganography scan findings."""

    def __init__(self, scan_results: Dict[str, Any], image_path: str, output_dir: str = "output"):
        self.results = scan_results
        self.image_path = os.path.abspath(image_path)
        self.filename = os.path.basename(image_path)
        self.output_dir = output_dir

    def generate(self) -> str:
        """Create the markdown report and return its path."""
        report_path = os.path.join(self.output_dir, f"report_{os.path.splitext(self.filename)[0]}.md")
        
        # Calculate summary numbers
        findings_critical = []
        findings_high = []
        findings_medium = []

        # Parse results to pull out key findings
        fa = self.results.get("file_analysis", {})
        if fa.get("extension_mismatch", {}).get("mismatch"):
            findings_high.append("Extension mismatch: Magic bytes suggest different format than file suffix.")
        if fa.get("trailer_analysis", {}).get("has_appended_data"):
            findings_high.append(f"Appended data: {fa['trailer_analysis']['appended_bytes_count']} bytes found at the end of the file.")
            
        sa = self.results.get("strings_analysis", {})
        if sa.get("flags_found"):
            for f in sa["flags_found"]:
                findings_critical.append(f"CTF Flag found in strings: {f}")
        if sa.get("base64_strings"):
            for b in sa["base64_strings"]:
                findings_medium.append(f"Base64 string decoded: '{b['encoded']}' -> '{b['decoded']}'")

        lsb = self.results.get("lsb_analysis", {})
        if lsb.get("flags_found"):
            for f in lsb["flags_found"]:
                findings_critical.append(f"CTF Flag found in LSB bytes: {f}")
        if lsb.get("successful_extractions"):
            for ext in lsb["successful_extractions"]:
                findings_high.append(f"Readable LSB extraction ({ext['channel_key']}): Preview: {ext['text_preview']}")

        pa = self.results.get("format_specific", {})
        if pa.get("crc_errors"):
            for err in pa["crc_errors"]:
                findings_high.append(f"PNG CRC Mismatch: Chunk {err['type']} at offset {err['offset']} has corrupted CRC.")
        if pa.get("dimension_brute_force", {}).get("status") == "DIMENSIONS RECOVERED":
            findings_critical.append(f"PNG dimensions corrected from {pa['dimension_brute_force']['original_dimensions']} to {pa['dimension_brute_force']['correct_dimensions']}.")

        ea = self.results.get("embedded_analysis", {})
        if ea.get("extracted_files"):
            for ex in ea["extracted_files"]:
                findings_critical.append(f"Carved Embedded File: Type {ex['name']} ({ex['size_bytes']} bytes) -> Saved: {os.path.basename(ex['saved_path'])}")

        total_findings = len(findings_critical) + len(findings_high) + len(findings_medium)
        verdict = "🔴 STEGO DETECTED" if findings_critical else ("🟠 SUSPICIOUS" if findings_high else "🟢 CLEAN")

        md = []
        md.append(f"# 🔍 StegXtract Analysis Report")
        md.append(f"\n*Generated on: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}*")
        md.append(f"\n## 📋 Executive Summary")
        md.append(f"| Metric | Value |")
        md.append(f"| --- | --- |")
        md.append(f"| **Target File** | `{self.filename}` |")
        md.append(f"| **Full Path** | `{self.image_path}` |")
        md.append(f"| **File Size** | {fa.get('file_info', {}).get('size_bytes', 0)} bytes |")
        md.append(f"| **Verdict** | **{verdict}** |")
        md.append(f"| **Findings Count** | {total_findings} |")
        
        md.append(f"\n## 🎯 Findings & Indicators")
        if not findings_critical and not findings_high and not findings_medium:
            md.append("No suspicious indicators found.")
        else:
            for f in findings_critical:
                md.append(f"- 🔴 **CRITICAL**: {f}")
            for f in findings_high:
                md.append(f"- 🟠 **HIGH**: {f}")
            for f in findings_medium:
                md.append(f"- 🟡 **MEDIUM**: {f}")

        # File stats
        md.append(f"\n## 📁 File Analysis")
        md.append(f"| Hash Algorithm | Hex Digest |")
        md.append(f"| --- | --- |")
        md.append(f"| MD5 | `{fa.get('hashes', {}).get('md5')}` |")
        md.append(f"| SHA-1 | `{fa.get('hashes', {}).get('sha1')}` |")
        md.append(f"| SHA-256 | `{fa.get('hashes', {}).get('sha256')}` |")
        
        md.append(f"\n- **Shannon Entropy**: {fa.get('entropy', {}).get('entropy')}")
        md.append(f"- **Detected Magic Bytes**: {fa.get('magic_bytes', {}).get('detected_type')}")
        
        trailer = fa.get("trailer_analysis", {})
        md.append(f"- **EOF Trailer Check**: {trailer.get('status')} (Offset: {trailer.get('trailer_offset')})")
        if trailer.get("has_appended_data"):
            md.append(f"  - **Appended Data Preview (Hex)**: `{trailer.get('appended_data_preview')}`")

        # Metadata
        meta = self.results.get("metadata_analysis", {})
        md.append(f"\n## 📊 Metadata Analysis")
        exif = meta.get("exif_analysis", {}).get("exif", {})
        if exif:
            md.append("### EXIF Fields")
            md.append("| Property | Value |")
            md.append("| --- | --- |")
            for k, v in list(exif.items())[:20]: # Show up to 20 tags
                md.append(f"| {k} | {v} |")
        else:
            md.append("No EXIF metadata fields extracted.")

        comments = meta.get("comments", {})
        if comments:
            md.append("\n### Comments")
            for k, v in comments.items():
                md.append(f"- **{k}**: `{v}`")

        gps = meta.get("exif_analysis", {}).get("gps", {})
        if gps and "latitude" in gps:
            md.append(f"\n### GPS Location Coordinates")
            md.append(f"- Latitude: {gps['latitude']}")
            md.append(f"- Longitude: {gps['longitude']}")
            md.append(f"- Google Maps Link: [Open Map]({gps['google_maps_link']})")

        # Strings
        md.append(f"\n## 🔤 Strings Analysis")
        md.append(f"- ASCII strings found: {sa.get('ascii_strings_count')}")
        md.append(f"- Unicode strings found: {sa.get('unicode_strings_count')}")
        if sa.get("flags_found"):
            md.append("\n### Flags Found")
            for f in sa["flags_found"]:
                md.append(f"- `{f}`")
        if sa.get("urls_found"):
            md.append("\n### URLs Extracted")
            for u in sa["urls_found"][:10]:
                md.append(f"- {u}")
        if sa.get("emails_found"):
            md.append("\n### Emails Extracted")
            for e in sa["emails_found"]:
                md.append(f"- {e}")

        # LSB
        md.append(f"\n## 🧬 LSB Analysis")
        lsb_rand = lsb.get("lsb_randomness", {})
        if lsb_rand:
            md.append("| Channel | One's Ratio | Run Ratio | Entropy | Verdict |")
            md.append("| --- | --- | --- | --- | --- |")
            for k, v in lsb_rand.items():
                md.append(f"| {k} | {v.get('ratio_ones', 0):.4f} | {v.get('run_ratio', 0):.4f} | {v.get('byte_entropy', 0):.4f} | {v.get('verdict')} |")
        
        if lsb.get("successful_extractions"):
            md.append("\n### Readable LSB Payloads")
            for ext in lsb["successful_extractions"]:
                md.append(f"- **{ext['channel_key']} plane** (Order: {ext['order']}): `{ext['text_preview']}`")

        # Statistics
        pix = self.results.get("pixel_analysis", {})
        md.append(f"\n## 📈 Statistical Analysis")
        chi = pix.get("chi_square", {})
        if chi and "channels" in chi:
            md.append("### Chi-Square Stego Test")
            md.append("| Channel | Chi-Stat | P-Value | Verdict |")
            md.append("| --- | --- | --- | --- |")
            for k, v in chi.get("channels", {}).items():
                md.append(f"| {k} | {v.get('chi2_statistic')} | {v.get('p_value')} | {v.get('verdict')} |")

        rs = pix.get("rs_analysis", {})
        if rs and "channels" in rs:
            md.append("\n### RS-Analysis Test")
            md.append("| Channel | R+ / S+ | R- / S- | Est. Payload | Verdict |")
            md.append("| --- | --- | --- | --- | --- |")
            for k, v in rs.get("channels", {}).items():
                md.append(f"| {k} | {v.get('R_M')} / {v.get('S_M')} | {v.get('R_neg_M')} / {v.get('S_neg_M')} | {v.get('estimated_message_length') * 100:.2f}% | {v.get('verdict')} |")

        # Embedded files
        md.append(f"\n## 📦 Embedded Files & Carver")
        if not ea.get("findings"):
            md.append("No embedded file signatures detected.")
        else:
            md.append("| Type | Offset | Size | Status |")
            md.append("| --- | --- | --- | --- |")
            for ex in ea.get("extracted_files", []):
                md.append(f"| {ex['name']} | {ex['offset']} | {ex.get('size_bytes', 0)} bytes | SAVED AS `{os.path.basename(ex['saved_path'])}` |")

        # External tools results
        ext_tools = self.results.get("external_tools", {})
        if ext_tools and not isinstance(ext_tools, str):
            md.append(f"\n## 🔧 External Tools Results")
            for tool, res_val in ext_tools.items():
                if isinstance(res_val, dict):
                    status = res_val.get("status", "error")
                    md.append(f"### {tool} ({status.upper()})")
                    if status == "success":
                        output_prev = res_val.get("output", "")
                        if output_prev:
                            md.append(f"```\n{output_prev[:500]}\n```")
                    elif res_val.get("error"):
                        md.append(f"*Error: {res_val['error']}*")

        with open(report_path, "w", encoding="utf-8") as f_rep:
            f_rep.write("\n".join(md))
        
        return report_path
