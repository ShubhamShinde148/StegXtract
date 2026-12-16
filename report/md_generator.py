"""
StegXtract — Professional Markdown Report Generator
====================================================

Compiles all scan results into a comprehensive forensic report with:
- Executive summary + threat verdict
- File integrity & hashes
- Metadata analysis (EXIF, GPS, XMP, IPTC, ICC)
- Strings & flag detections
- Hex / trailer analysis
- Format-specific findings (PNG chunks, JPEG markers, GIF frames)
- LSB analysis with randomness stats
- Statistical analysis (Chi-Square, RS, SPA)
- Visual analysis (references to generated images)
- Embedded file carving results
- Encoding detection results
- External tools results
- Severity-coded findings throughout
"""

import os
import datetime
from typing import Any, Dict, List

from utils.config import cfg
from utils.version import __version__


class MarkdownReportGenerator:
    """Generates a professional Markdown forensic report from scan results."""

    def __init__(self, scan_results: Dict[str, Any], image_path: str, output_dir: str = "output"):
        self.results = scan_results
        self.image_path = os.path.abspath(image_path)
        self.filename = os.path.basename(image_path)
        self.output_dir = output_dir

    def generate(self) -> str:
        """Create the markdown report and return its file path."""
        report_path = os.path.join(
            self.output_dir, f"report_{os.path.splitext(self.filename)[0]}.md"
        )
        md = self._build_report()
        with open(report_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(md))
        return report_path

    # ------------------------------------------------------------------ #
    #  Helper to safely get nested dict values                            #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _g(d: Any, *keys, default=None):
        """Nested dict access: _g(d, 'a', 'b') == d['a']['b']."""
        for k in keys:
            if isinstance(d, dict):
                d = d.get(k, default)
            else:
                return default
        return d

    # ------------------------------------------------------------------ #
    #  Main report builder                                                #
    # ------------------------------------------------------------------ #

    def _build_report(self) -> List[str]:
        md: List[str] = []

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
        ext = self.results.get("external_tools", {})

        # ── Collect all findings ──────────────────────────────────────
        findings_c, findings_h, findings_m, findings_l, findings_i = (
            self._collect_findings(fa, sa, lsb, fs, ea, pix, meta, enc, ext)
        )
        total = len(findings_c) + len(findings_h) + len(findings_m) + len(findings_l) + len(findings_i)

        if findings_c:
            verdict = "🔴 STEGO DETECTED — Hidden data found!"
        elif findings_h:
            verdict = "🟠 SUSPICIOUS — Strong steganographic indicators"
        elif findings_m:
            verdict = "🟡 INCONCLUSIVE — Minor anomalies detected"
        else:
            verdict = "🟢 CLEAN — No steganographic indicators found"

        # ── Header ────────────────────────────────────────────────────
        md.append(f"# 🔍 StegXtract v{__version__} — Forensic Analysis Report")
        md.append(f"\n> **Generated**: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ")
        md.append(f"> **Target**: `{self.filename}`  ")
        scan_info = self.results.get("scan_info", {})
        if scan_info:
            md.append(f"> **Mode**: {str(scan_info.get('mode', '')).upper()} · "
                      f"**Duration**: {scan_info.get('duration_seconds', '?')}s  ")
        md.append(f"> **Verdict**: **{verdict}**")

        flags_summary = self.results.get("flags_summary") or []
        if flags_summary:
            md.append("\n## 🚩 Flags Found\n")
            md.append("| Flag | Found in |")
            md.append("| --- | --- |")
            for item in flags_summary:
                flag = str(item.get("flag", "")).replace("|", "\\|")
                md.append(f"| `{flag}` | {', '.join(item.get('sources', []))} |")

        # ── Table of Contents ─────────────────────────────────────────
        md.append("\n---\n## 📑 Table of Contents\n")
        toc = [
            "Executive Summary", "File Integrity & Hashes", "Metadata Analysis",
            "Strings & Flags", "Hex & Trailer Analysis", "Format-Specific Analysis",
            "LSB Analysis", "Statistical Pixel Analysis", "Visual Analysis",
            "Embedded Files", "Encoding Detection", "External Tools", "Audio Analysis",
            "Video Analysis",
        ]
        for i, section in enumerate(toc, 1):
            anchor = section.lower().replace(" ", "-").replace("&", "").replace("--", "-")
            md.append(f"{i}. [{section}](#{anchor})")

        # ── 1. Executive Summary ──────────────────────────────────────
        md.append("\n---\n## 📋 Executive Summary\n")
        md.append("| Metric | Value |")
        md.append("| --- | --- |")
        md.append(f"| **Target File** | `{self.filename}` |")
        md.append(f"| **Full Path** | `{self.image_path}` |")
        md.append(f"| **File Size** | {self._g(fa, 'file_info', 'size_bytes', default=0):,} bytes |")
        md.append(f"| **Magic Type** | {self._g(fa, 'magic_bytes', 'detected_type', default='Unknown')} |")
        md.append(f"| **Shannon Entropy** | {self._g(fa, 'entropy', 'entropy', default='N/A')} |")
        md.append(f"| **Verdict** | **{verdict}** |")
        md.append(f"| **Total Findings** | {total} (🔴{len(findings_c)} 🟠{len(findings_h)} 🟡{len(findings_m)} 🔵{len(findings_l)} ⚪{len(findings_i)}) |")

        if total > 0:
            md.append("\n### 🎯 Key Findings\n")
            for f in findings_c:
                md.append(f"- 🔴 **CRITICAL**: {f}")
            for f in findings_h:
                md.append(f"- 🟠 **HIGH**: {f}")
            for f in findings_m[:10]:
                md.append(f"- 🟡 **MEDIUM**: {f}")
            for f in findings_l[:5]:
                md.append(f"- 🔵 **LOW**: {f}")
            for f in findings_i[:5]:
                md.append(f"- ⚪ **INFO**: {f}")

        # ── 2. File Integrity & Hashes ────────────────────────────────
        md.append("\n---\n## 🔐 File Integrity & Hashes\n")
        hashes = fa.get("hashes", {})
        if hashes:
            md.append("| Algorithm | Digest |")
            md.append("| --- | --- |")
            for algo in ("md5", "sha1", "sha256"):
                md.append(f"| {algo.upper()} | `{hashes.get(algo, 'N/A')}` |")

        # Extension mismatch
        ext_mis = fa.get("extension_mismatch", {})
        if ext_mis.get("mismatch"):
            md.append(f"\n> ⚠️ **Extension Mismatch**: Detected `{ext_mis.get('detected_type')}` but extension is `{ext_mis.get('extension')}`")

        # Trailer
        trailer = fa.get("trailer", fa.get("trailer_analysis", {}))
        if isinstance(trailer, dict):
            md.append(f"\n- **EOF Trailer**: {trailer.get('status', 'N/A')}")
            if trailer.get("has_appended_data"):
                md.append(f"- **Appended Bytes**: {trailer.get('appended_bytes_count', 0):,}")
                preview = trailer.get("appended_data_preview", "")
                if preview:
                    md.append(f"- **Appended Data (hex)**: `{preview[:200]}`")

        # Dual headers
        dual = fa.get("dual_headers", {})
        if isinstance(dual, dict) and dual.get("found"):
            md.append("\n### Dual Headers Detected\n")
            for d in dual.get("details", []):
                md.append(f"- **{d.get('signature')}**: {d.get('count')} occurrences at offsets {d.get('offsets', [])[:5]}")

        # Polyglot
        poly = fa.get("polyglot", {})
        if isinstance(poly, dict) and poly.get("is_polyglot"):
            md.append(f"\n> 🚨 **Polyglot File**: Valid as: {', '.join(poly.get('matched_formats', []))}")

        # Entropy anomalies
        anom = fa.get("entropy_anomalies", {})
        if isinstance(anom, dict) and anom.get("anomalies_found"):
            md.append(f"\n### Entropy Anomaly Zones\n")
            md.append(f"Threshold: {anom.get('threshold', 'N/A')} (mean={anom.get('mean_entropy', 'N/A')}, σ={anom.get('std_entropy', 'N/A')})\n")
            zones = anom.get("zones", [])[:10]
            if zones:
                md.append("| Block | Offset | Entropy | Deviation |")
                md.append("| --- | --- | --- | --- |")
                for z in zones:
                    md.append(f"| {z.get('block_index')} | {z.get('offset_start')}-{z.get('offset_end')} | {z.get('entropy')} | {z.get('deviation')}σ |")

        # ── 3. Metadata Analysis ──────────────────────────────────────
        md.append("\n---\n## 📊 Metadata Analysis\n")
        if isinstance(meta, dict) and not meta.get("error"):
            # EXIF
            exif = meta.get("exif", meta.get("exif_analysis", {}).get("exif", {}))
            if isinstance(exif, dict) and exif:
                md.append("### EXIF Data\n")
                md.append("| Tag | Value |")
                md.append("| --- | --- |")
                for k, v in list(exif.items())[:25]:
                    md.append(f"| {k} | {str(v)[:100]} |")

            # GPS
            gps = meta.get("gps", meta.get("exif_analysis", {}).get("gps", {}))
            if isinstance(gps, dict) and "latitude" in gps:
                md.append(f"\n### 📍 GPS Coordinates\n")
                md.append(f"- **Latitude**: {gps['latitude']}")
                md.append(f"- **Longitude**: {gps['longitude']}")
                link = gps.get("google_maps_link", gps.get("maps_link", ""))
                if link:
                    md.append(f"- **Map**: [Open in Google Maps]({link})")

            # XMP
            xmp = meta.get("xmp", {})
            if isinstance(xmp, dict) and xmp and not xmp.get("error"):
                md.append("\n### XMP Metadata\n")
                for k, v in list(xmp.items())[:15]:
                    if k not in ("error", "status", "raw_xml"):
                        md.append(f"- **{k}**: {str(v)[:100]}")

            # Comments
            comments = meta.get("comments", {})
            if isinstance(comments, dict) and comments:
                md.append("\n### Image Comments\n")
                for k, v in comments.items():
                    md.append(f"- **{k}**: `{str(v)[:200]}`")

            # Anomalies/suspicious
            anomalies = meta.get("anomalies", meta.get("suspicious_metadata", {}))
            if isinstance(anomalies, dict) and (anomalies.get("suspicious") or anomalies.get("warnings")):
                md.append("\n### ⚠️ Suspicious Metadata\n")
                for w in anomalies.get("warnings", [])[:10]:
                    md.append(f"- {w}")
        else:
            md.append("No metadata extracted or metadata analysis failed.")

        # ── 4. Strings & Flags ────────────────────────────────────────
        md.append("\n---\n## 🔤 Strings & Flags\n")
        md.append(f"- ASCII strings found: {sa.get('ascii_strings_count', 0)}")
        md.append(f"- Unicode strings found: {sa.get('unicode_strings_count', 0)}")

        if sa.get("flags_found"):
            md.append("\n### 🚩 Flags Detected\n")
            for f in sa["flags_found"]:
                md.append(f"- `{f}`")
        if sa.get("base64_strings"):
            md.append("\n### Base64 Decoded\n")
            for b in sa["base64_strings"][:10]:
                md.append(f"- `{b.get('encoded', '')[:60]}` → `{b.get('decoded', '')[:60]}`")
        if sa.get("urls") or sa.get("urls_found"):
            urls = sa.get("urls", sa.get("urls_found", []))
            md.append("\n### URLs Found\n")
            for u in urls[:10]:
                md.append(f"- {u}")

        # ── 5. Hex & Trailer ─────────────────────────────────────────
        md.append("\n---\n## 🔢 Hex & Trailer Analysis\n")
        if isinstance(ha, dict) and not ha.get("error"):
            sigs = ha.get("embedded_signatures", [])
            if sigs:
                md.append("### Embedded Signatures Found\n")
                md.append("| Signature | Offset | Size |")
                md.append("| --- | --- | --- |")
                for sig in sigs[:15]:
                    md.append(f"| {sig.get('name', '?')} | {sig.get('offset', '?')} | {sig.get('size', 'N/A')} |")
            else:
                md.append("No embedded file signatures found in hex scan.")
        else:
            md.append("Hex analysis not available.")

        # ── 6. Format-Specific ────────────────────────────────────────
        md.append("\n---\n## 📐 Format-Specific Analysis\n")
        if isinstance(fs, dict) and not fs.get("error"):
            # PNG chunks
            chunks = fs.get("chunks", [])
            if chunks:
                md.append("### PNG Chunks\n")
                md.append("| Type | Offset | Size | CRC OK |")
                md.append("| --- | --- | --- | --- |")
                for c in chunks[:30]:
                    md.append(f"| {c.get('type', '?')} | {c.get('offset', '?')} | {c.get('size', '?')} | {c.get('crc_ok', '?')} |")

            # CRC errors
            crc_errs = fs.get("crc_errors", [])
            if crc_errs:
                md.append("\n### ⚠️ CRC Errors\n")
                for err in crc_errs:
                    md.append(f"- Chunk **{err.get('type')}** at offset {err.get('offset')}: expected `{err.get('expected_crc')}`, got `{err.get('actual_crc')}`")

            # Text chunks
            text_chunks = fs.get("text_chunks", [])
            if text_chunks:
                md.append("\n### PNG Text Data\n")
                for tc in text_chunks[:10]:
                    md.append(f"- **{tc.get('keyword', '?')}**: `{str(tc.get('text', ''))[:200]}`")

            # Dimension brute-force
            dim = fs.get("dimension_brute_force", {})
            if isinstance(dim, dict) and dim.get("status") == "DIMENSIONS RECOVERED":
                md.append(f"\n### 🚨 PNG Dimensions Corrected\n")
                md.append(f"- Original: {dim.get('original_dimensions')}")
                md.append(f"- Corrected: {dim.get('correct_dimensions')}")

            # JPEG comments
            if fs.get("comments"):
                md.append("\n### JPEG Comments\n")
                for c in fs["comments"][:5]:
                    md.append(f"- `{str(c)[:200]}`")

            # GIF frames
            if fs.get("frame_count"):
                md.append(f"\n- **GIF Frames**: {fs['frame_count']}")
        else:
            md.append(f"Format-specific analysis: {fs.get('status', fs.get('error', 'N/A'))}")

        # ── 7. LSB Analysis ───────────────────────────────────────────
        md.append("\n---\n## 🧬 LSB Analysis\n")
        lsb_rand = lsb.get("lsb_randomness", {})
        if isinstance(lsb_rand, dict) and lsb_rand:
            md.append("### LSB Randomness Statistics\n")
            md.append("| Channel | 1's Ratio | Run Ratio | Byte Entropy | Verdict |")
            md.append("| --- | --- | --- | --- | --- |")
            for k, v in lsb_rand.items():
                if isinstance(v, dict):
                    md.append(f"| {k} | {v.get('ratio_ones', 0):.4f} | {v.get('run_ratio', 0):.4f} | {v.get('byte_entropy', 0):.4f} | {v.get('verdict', 'N/A')} |")

        if lsb.get("flags_found"):
            md.append("\n### 🚩 Flags Found in LSB\n")
            for f in lsb["flags_found"]:
                md.append(f"- `{f}`")

        if lsb.get("successful_extractions"):
            md.append("\n### Readable LSB Payloads\n")
            for e in lsb["successful_extractions"][:10]:
                md.append(f"- **{e.get('channel_key', '?')}** (order: {e.get('order', '?')}): `{e.get('text_preview', '')[:200]}`")

        if lsb.get("payload_detected"):
            md.append("\n> 🚨 **Length header detected** — structured payload embedded in LSB data")

        # ── 8. Statistical Analysis ───────────────────────────────────
        md.append("\n---\n## 📈 Statistical Pixel Analysis\n")
        if isinstance(pix, dict) and not pix.get("error"):
            # Overall verdict
            ov = pix.get("overall_verdict", "N/A")
            md.append(f"**Overall Verdict**: {ov}\n")

            # Chi-square
            chi = pix.get("chi_square", {})
            chi_ch = chi.get("channels", {}) if isinstance(chi, dict) else {}
            if chi_ch:
                md.append("### Chi-Square Test\n")
                md.append("| Channel | χ² Statistic | P-Value | DOF | Verdict |")
                md.append("| --- | --- | --- | --- | --- |")
                for k, v in chi_ch.items():
                    if isinstance(v, dict):
                        md.append(f"| {k} | {v.get('chi2_statistic', 'N/A')} | {v.get('p_value', 'N/A')} | {v.get('degrees_of_freedom', 'N/A')} | {v.get('verdict', 'N/A')} |")

            # RS Analysis
            rs = pix.get("rs_analysis", {})
            rs_ch = rs.get("channels", {}) if isinstance(rs, dict) else {}
            if rs_ch:
                md.append("\n### RS Analysis\n")
                md.append("| Channel | R(M) | S(M) | R(-M) | S(-M) | Est. Length | Verdict |")
                md.append("| --- | --- | --- | --- | --- | --- | --- |")
                for k, v in rs_ch.items():
                    if isinstance(v, dict):
                        est = v.get("estimated_message_length", 0) or 0
                        md.append(f"| {k} | {v.get('R_M', 'N/A')} | {v.get('S_M', 'N/A')} | {v.get('R_neg_M', 'N/A')} | {v.get('S_neg_M', 'N/A')} | {est*100:.2f}% | {v.get('verdict', 'N/A')} |")

            # Sample Pairs
            spa = pix.get("sample_pairs", {})
            if isinstance(spa, dict) and spa.get("channels"):
                md.append("\n### Sample Pairs Analysis (SPA)\n")
                spa_ch = spa.get("channels", {})
                for k, v in spa_ch.items():
                    if isinstance(v, dict):
                        md.append(f"- **{k}**: estimated length = {v.get('estimated_message_length', 0)*100:.2f}%, verdict = {v.get('verdict', 'N/A')}")

            # Sliding chi-square
            sliding = pix.get("sliding_chi_square", {})
            if isinstance(sliding, dict) and sliding.get("embedding_cutoff_detected"):
                md.append(f"\n### Sliding Chi-Square\n")
                md.append(f"- Embedding cutoff detected at pixel ~{sliding.get('estimated_cutoff_pixel', '?')}")

            # Unique colors
            uc = pix.get("unique_colors", {})
            if isinstance(uc, dict):
                md.append(f"\n- **Unique Colors**: {uc.get('unique_colors', 'N/A')} / {uc.get('effective_max', 'N/A')} ({uc.get('verdict', '')})")

            # Entropy per channel
            ent = pix.get("entropy", {})
            if isinstance(ent, dict) and ent.get("channels"):
                md.append("\n### Per-Channel Entropy\n")
                for k, v in ent["channels"].items():
                    if isinstance(v, dict):
                        md.append(f"- **{k}**: {v.get('entropy', 'N/A')} bits {'⚠️' if v.get('is_high') else '✅'}")
        else:
            md.append("Statistical pixel analysis not available.")

        # ── 9. Visual Analysis ────────────────────────────────────────
        md.append("\n---\n## 🎨 Visual Analysis\n")
        if isinstance(va, dict) and not va.get("error"):
            generated = va.get("generated_files", va.get("files", []))
            if isinstance(generated, list) and generated:
                md.append(f"Generated {len(generated)} visual analysis images in the output directory:\n")
                for gf in generated[:20]:
                    fname = os.path.basename(gf) if isinstance(gf, str) else gf.get("filename", "?")
                    md.append(f"- `{fname}`")
            else:
                md.append("Visual analysis images generated in output directory.")
        else:
            md.append("Visual analysis was skipped or failed.")

        # ── 10. Embedded Files ────────────────────────────────────────
        md.append("\n---\n## 📦 Embedded Files\n")
        if isinstance(ea, dict):
            findings_list = ea.get("findings", [])
            extracted = ea.get("extracted_files", [])
            if extracted:
                md.append("| File | Offset | Size | Saved As |")
                md.append("| --- | --- | --- | --- |")
                for ex in extracted:
                    saved = os.path.basename(ex.get("saved_path", "")) if ex.get("saved_path") else "N/A"
                    md.append(f"| {ex.get('name', '?')} | {ex.get('offset', '?')} | {ex.get('size_bytes', 0):,} bytes | `{saved}` |")
            elif findings_list:
                md.append(f"Found {len(findings_list)} embedded signature(s) but extraction was not possible.")
            else:
                md.append("No embedded files detected.")
        else:
            md.append("Embedded file analysis not available.")

        # ── 11. Encoding Detection ────────────────────────────────────
        md.append("\n---\n## 🔡 Encoding Detection\n")
        if isinstance(enc, dict) and not enc.get("error"):
            summary = enc.get("summary", "")
            if summary:
                md.append(f"**Summary**: {summary}\n")
            decoded_results = enc.get("decoded_results", [])
            if decoded_results:
                md.append("| Encoding | Confidence | Decoded Data |")
                md.append("| --- | --- | --- |")
                for dr in decoded_results[:15]:
                    conf = dr.get("confidence", 0)
                    md.append(f"| {dr.get('encoding_type', '?')} | {conf:.0%} | `{str(dr.get('decoded_data', ''))[:100]}` |")
            enc_flags = enc.get("flags_found", [])
            if enc_flags:
                md.append("\n### 🚩 Flags Found via Decoding\n")
                for f in enc_flags:
                    md.append(f"- `{f}`")
        else:
            status = enc.get("status", enc.get("error", "Not available"))
            md.append(f"Encoding detection: {status}")

        # ── 12. External Tools ────────────────────────────────────────
        md.append("\n---\n## 🔧 External Tools\n")
        tool_results = ext.get("tool_results", {}) if isinstance(ext, dict) else {}
        if tool_results:
            md.append("| Tool | Status | Result |")
            md.append("| --- | --- | --- |")
            emojis = {"success": "✅", "ran": "▶️", "skipped": "⏭️", "error": "❌"}
            for tool_name, tool_res in tool_results.items():
                if not isinstance(tool_res, dict):
                    continue
                status = tool_res.get("status", "unknown")
                if status == "success":
                    note = "; ".join(str(h) for h in tool_res.get("hits", [])[:3])
                elif status == "skipped":
                    note = tool_res.get("reason", "")
                elif status == "error":
                    note = tool_res.get("error") or "; ".join(tool_res.get("errors", [])[:1])
                else:
                    note = (tool_res.get("findings") or [""])[0]
                note = str(note).replace("|", "\\|").replace("\n", " ")[:160]
                md.append(f"| {tool_name} | {emojis.get(status, '❔')} {status} | {note} |")
            for tool_name, tool_res in tool_results.items():
                output = tool_res.get("raw_output", "") if isinstance(tool_res, dict) else ""
                if tool_res.get("status") == "success" and output:
                    md.append(f"\n**{tool_name} output**\n\n```\n{str(output)[:800]}\n```")
        elif isinstance(ext, dict) and ext.get("error"):
            md.append(f"External tools failed: {ext['error']}")
        else:
            md.append("External tools were skipped (`--no-external`) or not available.")

        # ── 13. Audio Analysis ────────────────────────────────────────
        audio = self.results.get("audio_analysis", {})
        md.append("\n---\n## 🔊 Audio Analysis\n")
        if isinstance(audio, dict) and not audio.get("error"):
            audio_info = audio.get("audio_info", {})
            if audio_info:
                md.append("| Property | Value |")
                md.append("| --- | --- |")
                md.append(f"| **Format** | {audio_info.get('format', 'N/A')} |")
                md.append(f"| **Sample Rate** | {audio_info.get('sample_rate', 'N/A')} Hz |")
                md.append(f"| **Channels** | {audio_info.get('channels', 'N/A')} |")
                md.append(f"| **Bit Depth** | {audio_info.get('bit_depth', 'N/A')} |")
                md.append(f"| **Duration** | {audio_info.get('duration_seconds', 'N/A')}s |")

            # Spectrograms
            spec_files = audio.get("spectrogram_files", [])
            if spec_files:
                md.append("\n### 📈 Spectrograms\n")
                md.append("> **Check these spectrograms for hidden text!** CTF flags are often embedded as visible patterns.\n")
                for sf in spec_files:
                    md.append(f"- `{os.path.basename(sf)}`")

            # DTMF
            dtmf = audio.get("dtmf_decoded", "")
            if dtmf:
                md.append(f"\n### 📞 DTMF Tones Decoded\n")
                md.append(f"**Decoded sequence**: `{dtmf}`\n")

            # Morse
            morse = audio.get("morse_decoded", "")
            if morse:
                md.append(f"\n### 📡 Morse Code Decoded\n")
                md.append(f"**Decoded message**: `{morse}`\n")

            # LSB
            lsb_audio = audio.get("lsb_extraction", {})
            if isinstance(lsb_audio, dict) and lsb_audio.get("readable_text"):
                md.append(f"\n### 🔑 Audio LSB Extraction\n")
                md.append(f"**Method**: {lsb_audio.get('method', 'audio_lsb')}\n")
                md.append(f"```\n{lsb_audio['readable_text'][:500]}\n```")

            # Phase
            phase = audio.get("phase_analysis", {})
            if isinstance(phase, dict) and phase.get("suspicious"):
                md.append(f"\n### ⚠️ Phase Encoding Anomaly\n")
                md.append(f"{phase.get('details', 'Phase discontinuities detected')}")

            # Flags
            audio_flags = audio.get("flags_found", [])
            if audio_flags:
                md.append("\n### 🚩 Flags Found in Audio\n")
                for af in audio_flags:
                    md.append(f"- 🔴 `{af}`")

            verdict = audio.get("overall_verdict", "CLEAN")
            md.append(f"\n**Audio Verdict**: {verdict}")
        elif isinstance(audio, dict) and audio.get("error"):
            md.append(f"Audio analysis error: {audio['error']}")
        else:
            md.append("No audio file detected or audio analysis was not applicable.")

        # ── 14. Video Analysis ────────────────────────────────────────
        video = self.results.get("video_analysis", {})
        md.append("\n---\n## 🎬 Video Analysis\n")
        if isinstance(video, dict) and not video.get("error") and video.get("frames_extracted", 0) > 0:
            v_info = video.get("video_info", {})
            if v_info:
                md.append("| Property | Value |")
                md.append("| --- | --- |")
                md.append(f"| **Format** | {v_info.get('format', 'N/A')} |")
                md.append(f"| **Frames Extracted** | {video.get('frames_extracted', 0)} |")
                if 'width' in v_info:
                    md.append(f"| **Dimensions** | {v_info.get('width', '?')}x{v_info.get('height', '?')} |")
                if 'frame_count' in v_info:
                    md.append(f"| **Total Frames** | {v_info.get('frame_count', 'N/A')} |")

            # Frame differences
            diffs = video.get("frame_differences", [])
            suspicious_diffs = [d for d in diffs if isinstance(d, dict) and d.get("suspicious_lsb")]
            if suspicious_diffs:
                md.append("\n### ⚠️ Suspicious Frame Transitions\n")
                md.append("| Frames | LSB-Only Changes | Change Ratio |")
                md.append("| --- | --- | --- |")
                for d in suspicious_diffs[:10]:
                    md.append(f"| {d.get('frames', '?')} | {d.get('lsb_only_changes', 0):,} | {d.get('change_ratio', 0):.4f} |")

            # Inter-frame stego
            inter = video.get("inter_frame_stego", {})
            if isinstance(inter, dict) and inter.get("suspicious"):
                md.append(f"\n### 🔴 Inter-Frame Steganography Detected\n")
                md.append(f"**Technique**: {inter.get('technique', 'Unknown')}\n")
                md.append(f"{inter.get('details', '')}")

            # Frame LSB
            lsb_results = video.get("lsb_frame_analysis", [])
            payloads = [r for r in lsb_results if isinstance(r, dict) and r.get("readable_text")]
            if payloads:
                md.append("\n### 🔑 Frame LSB Payloads\n")
                for p in payloads[:5]:
                    md.append(f"- **Frame {p.get('frame_index', '?')}**: `{p['readable_text'][:100]}`")

            # Flags
            video_flags = video.get("flags_found", [])
            if video_flags:
                md.append("\n### 🚩 Flags Found in Video\n")
                for vf in video_flags:
                    md.append(f"- 🔴 `{vf}`")

            verdict = video.get("overall_verdict", "CLEAN")
            md.append(f"\n**Video Verdict**: {verdict}")
        elif isinstance(video, dict) and video.get("error"):
            md.append(f"Video analysis error: {video['error']}")
        else:
            md.append("No video file detected or video analysis was not applicable.")

        # ── 15. DCT Analysis (JPEG) ──────────────────────────────────
        dct = self.results.get("dct_analysis", {})
        if isinstance(dct, dict) and not dct.get("error") and dct.get("dct_info"):
            md.append("\n---\n## 🔬 DCT Coefficient Analysis (JPEG)\n")
            dct_info = dct.get("dct_info", {})
            md.append("| Property | Value |")
            md.append("| --- | --- |")
            md.append(f"| **Total 8×8 Blocks** | {dct_info.get('total_blocks', 0):,} |")
            md.append(f"| **Total AC Coefficients** | {dct_info.get('total_ac_coefficients', 0):,} |")
            md.append(f"| **Zero AC Ratio** | {dct_info.get('zero_ac_ratio', 0):.4f} |")

            # JSteg
            jsteg = dct.get("jsteg_detection", {})
            if jsteg.get("detected"):
                md.append(f"\n### 🔴 JSteg Embedding Detected\n")
                md.append(f"- **Chi² p-value**: {jsteg.get('p_value', '?')}")
                md.append(f"- **Confidence**: {jsteg.get('confidence', 0)}%")
                md.append(f"- {jsteg.get('details', '')}")

            # F5
            f5 = dct.get("f5_detection", {})
            if f5.get("detected"):
                md.append(f"\n### 🔴 F5 Embedding Detected\n")
                md.append(f"- **Zero ratio anomaly**: {f5.get('actual_zero_ratio', '?')} vs expected {f5.get('expected_zero_ratio', '?')}")
                md.append(f"- **Confidence**: {f5.get('confidence', 0)}%")

            # OutGuess
            og = dct.get("outguess_detection", {})
            if og.get("detected"):
                md.append(f"\n### 🟠 OutGuess Embedding Detected\n")
                md.append(f"- **Confidence**: {og.get('confidence', 0)}%")
                md.append(f"- {og.get('details', '')}")

            # Quantization tables
            qt_list = dct.get("quantization_tables", [])
            if qt_list:
                md.append("\n### Quantization Table Analysis\n")
                for qt in qt_list:
                    md.append(f"- Table {qt.get('table_id', '?')}: Quality ≈{qt.get('estimated_quality', '?')} — {qt.get('known_tool_match', 'Unknown')}")

            md.append(f"\n**DCT Verdict**: {dct.get('overall_verdict', 'CLEAN')}")

        # ── 16. Nuclear Analysis ──────────────────────────────────────
        nuclear = self.results.get("nuclear_analysis", {})
        if isinstance(nuclear, dict) and not nuclear.get("error"):
            md.append("\n---\n## ☢️ Nuclear Analysis\n")

            xor_res = nuclear.get("xor_bruteforce", [])
            if xor_res:
                md.append("### XOR Brute-Force Results\n")
                md.append("| Key | Confidence | Flag? | Preview |")
                md.append("| --- | --- | --- | --- |")
                for xr in xor_res[:10]:
                    md.append(f"| `{xr.get('key_hex', '?')}` | {xr.get('confidence', 0)}% | {'✅' if xr.get('is_flag') else '—'} | `{xr.get('decoded_text', '')[:60]}` |")

            smart_count = nuclear.get("smart_passwords_generated", 0)
            if smart_count:
                md.append(f"\n### Smart Passwords Generated: {smart_count}\n")
                samples = nuclear.get("smart_passwords_sample", [])
                if samples:
                    md.append("Sample: " + ", ".join(f"`{s}`" for s in samples[:10]))

        # ── 17. Recommendations ───────────────────────────────────────
        if cfg("report.include_recommendations", True):
            md.append("\n---\n## 💡 Recommendations\n")
            recs = self._generate_recommendations()
            if recs:
                for i, rec in enumerate(recs, 1):
                    md.append(f"{i}. {rec}")
            else:
                md.append("No specific recommendations. Image appears clean.")

        # ── Footer ────────────────────────────────────────────────────
        md.append("\n---\n")
        md.append(f"*Report generated by StegXtract v{__version__} — Ultimate Steganography CTF Forensics Toolkit*  ")
        md.append(f"*{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}*")

        return md

    # ------------------------------------------------------------------ #
    #  Findings collector                                                 #
    # ------------------------------------------------------------------ #

    def _collect_findings(self, fa, sa, lsb, fs, ea, pix, meta, enc, ext):
        """Categorize findings by severity.

        Uses the scanner's finding list when present (same counts as the
        terminal); falls back to walking the raw results for older data.
        """
        c: List[str] = []  # critical
        h: List[str] = []  # high
        m: List[str] = []  # medium
        l: List[str] = []  # low
        i: List[str] = []  # info

        scanner_findings = self.results.get("findings")
        if isinstance(scanner_findings, list):
            buckets = {"critical": c, "high": h, "medium": m, "low": l, "info": i}
            for f in scanner_findings:
                text = f"**{f.get('title', '')}**"
                if f.get("detail"):
                    text += " — " + f["detail"].replace("\n", " · ")
                buckets.get(f.get("severity", "info"), i).append(text)
            return c, h, m, l, i

        # File analysis
        if isinstance(fa, dict):
            if self._g(fa, "extension_mismatch", "mismatch"):
                h.append(f"Extension mismatch: {self._g(fa, 'extension_mismatch', 'detected_type')} vs {self._g(fa, 'extension_mismatch', 'extension')}")
            trailer = fa.get("trailer", fa.get("trailer_analysis", {}))
            if isinstance(trailer, dict) and trailer.get("has_appended_data"):
                h.append(f"Appended data: {trailer.get('appended_bytes_count', 0):,} bytes after EOF")
            if self._g(fa, "dual_headers", "found"):
                h.append("Multiple file headers detected (possible file concatenation)")
            if self._g(fa, "polyglot", "is_polyglot"):
                c.append(f"Polyglot file: valid as {', '.join(self._g(fa, 'polyglot', 'matched_formats', default=[]))}")
            if self._g(fa, "entropy_anomalies", "anomalies_found"):
                zones = self._g(fa, "entropy_anomalies", "zones", default=[])
                m.append(f"{len(zones)} entropy anomaly zone(s) detected")

        # Strings
        if isinstance(sa, dict):
            for f in sa.get("flags_found", []):
                c.append(f"CTF flag in strings: {f}")
            for b in sa.get("base64_strings", [])[:3]:
                m.append(f"Base64 decoded: {b.get('decoded', '')[:60]}")

        # LSB
        if isinstance(lsb, dict):
            for f in lsb.get("flags_found", []):
                c.append(f"CTF flag in LSB: {f}")
            for e in lsb.get("successful_extractions", [])[:3]:
                h.append(f"LSB payload ({e.get('channel_key', '?')}): {e.get('text_preview', '')[:60]}")
            if lsb.get("payload_detected"):
                h.append("Structured LSB payload with length header detected")

        # Format-specific
        if isinstance(fs, dict):
            for err in fs.get("crc_errors", []):
                h.append(f"PNG CRC error: chunk {err.get('type')} at offset {err.get('offset')}")
            dim = fs.get("dimension_brute_force", {})
            if isinstance(dim, dict) and dim.get("status") == "DIMENSIONS RECOVERED":
                c.append(f"PNG dimensions corrected: {dim.get('original_dimensions')} → {dim.get('correct_dimensions')}")
            for comment in fs.get("comments", [])[:2]:
                m.append(f"Image comment: {str(comment)[:60]}")

        # Embedded
        if isinstance(ea, dict):
            for ex in ea.get("extracted_files", []):
                c.append(f"Embedded file extracted: {ex.get('name')} ({ex.get('size_bytes', 0):,} bytes)")

        # Pixel stats
        if isinstance(pix, dict):
            chi_ch = self._g(pix, "chi_square", "channels", default={})
            if isinstance(chi_ch, dict):
                for k, v in chi_ch.items():
                    if isinstance(v, dict) and "likely_stego" in v.get("verdict", ""):
                        h.append(f"Chi-Square stego detected: {k} (p={v.get('p_value')})")

        # Metadata
        if isinstance(meta, dict):
            gps = meta.get("gps", self._g(meta, "exif_analysis", "gps", default={}))
            if isinstance(gps, dict) and "latitude" in gps:
                m.append(f"GPS coordinates found: {gps['latitude']}, {gps['longitude']}")

        # Encoding
        if isinstance(enc, dict):
            for f in enc.get("flags_found", []):
                c.append(f"Flag via encoding decode: {f}")

        # External tools
        if isinstance(ext, dict):
            for tool_name, tool_res in ext.items():
                if isinstance(tool_res, dict) and tool_res.get("status") == "success":
                    c.append(f"External tool success: {tool_name}")

        return c, h, m, l, i

    # ------------------------------------------------------------------ #
    #  Recommendations generator                                           #
    # ------------------------------------------------------------------ #

    def _generate_recommendations(self) -> List[str]:
        """Generate context-aware recommendations based on scan findings."""
        recs: List[str] = []

        # LSB findings
        lsb = self.results.get("lsb_analysis", {})
        if isinstance(lsb, dict):
            if lsb.get("successful_extractions"):
                recs.append("LSB payload detected — try decoding extracted data with `base64 -d` or `xxd`")
            if lsb.get("length_header_found"):
                recs.append("Length header found in LSB — use `zsteg` with specific plane for full extraction")

        # Pixel analysis
        pix = self.results.get("pixel_analysis", {})
        if isinstance(pix, dict) and pix.get("overall_verdict") == "likely_stego":
            recs.append("Statistics indicate LSB replacement — check the bit-plane images and try "
                        "`zsteg -a` or StegSolve; the payload may be encrypted (try steghide/openstego passwords)")
        sliding = pix.get("sliding_chi_square", {}) if isinstance(pix, dict) else {}
        if isinstance(sliding, dict) and sliding.get("embedding_cutoff_detected"):
            recs.append(f"Payload appears to stop near pixel {sliding.get('estimated_cutoff_pixel')} — "
                        "it was written sequentially from the top-left")

        # Appended data
        hex_res = self.results.get("hex_analysis", {})
        if isinstance(hex_res, dict):
            appended = hex_res.get("appended_data", {})
            if isinstance(appended, dict) and appended.get("length_bytes"):
                recs.append(f"{appended['length_bytes']} bytes follow the image end marker — see the carved "
                            "files in the output folder, or run `binwalk -e` / `foremost`; try `--nuclear` for XOR keys")

        # PNG tampering
        fs = self.results.get("format_specific", {})
        if isinstance(fs, dict) and fs.get("dimension_brute_force", {}).get("fixed_file"):
            recs.append(f"Open the dimension-fixed copy: `{fs['dimension_brute_force']['fixed_file']}`")

        # Metadata
        meta = self.results.get("metadata_analysis", {})
        if isinstance(meta, dict):
            if isinstance(meta.get("gps"), dict) and meta["gps"].get("latitude"):
                recs.append("GPS coordinates found — check the location for clues")
            if meta.get("comments"):
                recs.append("Metadata comments present — they may hold a password for steghide/outguess")

        # External tools
        ext = self.results.get("external_tools", {})
        if isinstance(ext, dict):
            avail = ext.get("tool_availability", {})
            if isinstance(avail, dict):
                missing = [t for t, v in avail.items() if not v]
                if missing:
                    recs.append(f"Install missing tools for deeper analysis: {', '.join(missing[:5])}")

        # JPEG DCT
        dct = self.results.get("dct_analysis", {})
        if isinstance(dct, dict):
            if dct.get("jsteg_detection", {}).get("detected"):
                recs.append("JSteg detected — try `jsteg reveal image.jpg output.txt`")
            if dct.get("f5_detection", {}).get("detected"):
                recs.append("F5 detected — try F5 extractor with common passwords")
            if dct.get("outguess_detection", {}).get("detected"):
                recs.append("OutGuess detected — try `outguess -r image.jpg output.txt`")

        # Nuclear suggestions
        if not recs:
            recs.append("Try `--nuclear` mode for XOR brute-force and exhaustive analysis")
            recs.append("Try `steghide extract -sf image.jpg` with common passwords")
            recs.append("Check image in StegSolve for visual bit-plane anomalies")

        return recs
