"""
StegXtract v2.0 — Web UI
=========================

Flask-based web frontend for StegXtract with drag-and-drop file upload,
real-time scan progress, and inline report viewing.

Usage:
    python web_ui.py              # Start on http://localhost:5000
    python web_ui.py --port 8080  # Custom port
"""

import os
import sys
import json
import uuid
import argparse
import threading
from datetime import datetime

# Add parent to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    from flask import Flask, request, jsonify, send_file, render_template_string
except ImportError:
    print("Flask not installed. Install with: pip install flask")
    print("Then run: python web_ui.py")
    sys.exit(1)

from core.scanner import StegXtractScanner
from report.md_generator import MarkdownReportGenerator
from report.pdf_generator import PDFReportGenerator

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024  # 100MB max upload

UPLOAD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads")
OUTPUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")
os.makedirs(UPLOAD_DIR, exist_ok=True)

# Active scans tracking
active_scans = {}

# ---------------------------------------------------------------------------
# HTML Template (Single Page App — no external deps)
# ---------------------------------------------------------------------------

HTML_TEMPLATE = r"""
<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>StegXtract v2.0 — Web Scanner</title>
    <style>
        :root {
            --bg-primary: #0a0e17;
            --bg-secondary: #111827;
            --bg-card: #1a2332;
            --bg-hover: #243044;
            --text-primary: #e2e8f0;
            --text-secondary: #94a3b8;
            --text-muted: #64748b;
            --accent: #3b82f6;
            --accent-glow: rgba(59, 130, 246, 0.3);
            --success: #22c55e;
            --warning: #f59e0b;
            --danger: #ef4444;
            --critical: #dc2626;
            --border: #1e293b;
            --border-focus: #3b82f6;
            --radius: 12px;
            --shadow: 0 4px 24px rgba(0,0,0,0.4);
        }

        * { margin: 0; padding: 0; box-sizing: border-box; }

        body {
            font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            min-height: 100vh;
            line-height: 1.6;
        }

        .container { max-width: 960px; margin: 0 auto; padding: 2rem 1.5rem; }

        /* Header */
        .header {
            text-align: center;
            padding: 3rem 0 2rem;
            border-bottom: 1px solid var(--border);
            margin-bottom: 2rem;
        }
        .header h1 {
            font-size: 2.5rem;
            background: linear-gradient(135deg, #3b82f6, #8b5cf6, #06b6d4);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 0.5rem;
        }
        .header .subtitle { color: var(--text-secondary); font-size: 1rem; }
        .badge-row { display: flex; gap: 0.5rem; justify-content: center; margin-top: 1rem; flex-wrap: wrap; }
        .badge {
            display: inline-block; padding: 0.25rem 0.75rem; border-radius: 20px;
            font-size: 0.75rem; font-weight: 600; border: 1px solid var(--border);
            background: var(--bg-secondary);
        }

        /* Drop Zone */
        .drop-zone {
            border: 2px dashed var(--border);
            border-radius: var(--radius);
            padding: 4rem 2rem;
            text-align: center;
            cursor: pointer;
            transition: all 0.3s ease;
            background: var(--bg-secondary);
            margin-bottom: 1.5rem;
        }
        .drop-zone:hover, .drop-zone.dragover {
            border-color: var(--accent);
            background: rgba(59, 130, 246, 0.05);
            box-shadow: 0 0 30px var(--accent-glow);
        }
        .drop-zone .icon { font-size: 3rem; margin-bottom: 1rem; }
        .drop-zone .label { font-size: 1.1rem; color: var(--text-secondary); }
        .drop-zone .formats { font-size: 0.8rem; color: var(--text-muted); margin-top: 0.5rem; }

        /* Options */
        .options {
            display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem; margin-bottom: 1.5rem;
        }
        .option-group { background: var(--bg-card); padding: 1rem; border-radius: var(--radius); }
        .option-group label { display: block; font-size: 0.85rem; color: var(--text-secondary); margin-bottom: 0.5rem; }
        select, input[type="file"] {
            width: 100%; padding: 0.5rem; border-radius: 8px;
            border: 1px solid var(--border); background: var(--bg-secondary);
            color: var(--text-primary); font-size: 0.9rem;
        }
        select:focus { border-color: var(--border-focus); outline: none; }

        /* Button */
        .scan-btn {
            width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;
            border: none; border-radius: var(--radius); cursor: pointer;
            background: linear-gradient(135deg, #3b82f6, #8b5cf6);
            color: white; transition: all 0.3s ease;
            text-transform: uppercase; letter-spacing: 1px;
        }
        .scan-btn:hover { transform: translateY(-2px); box-shadow: 0 8px 25px var(--accent-glow); }
        .scan-btn:disabled { opacity: 0.5; cursor: not-allowed; transform: none; }

        /* Progress */
        .progress-section { display: none; margin: 2rem 0; }
        .progress-bar-bg {
            background: var(--bg-secondary); border-radius: 20px; height: 8px;
            overflow: hidden; margin: 1rem 0;
        }
        .progress-bar-fill {
            height: 100%; background: linear-gradient(90deg, #3b82f6, #8b5cf6);
            border-radius: 20px; transition: width 0.5s ease; width: 0%;
        }
        .progress-status { text-align: center; color: var(--text-secondary); font-size: 0.9rem; }
        @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.5; } }
        .scanning { animation: pulse 1.5s infinite; }

        /* Results */
        .results-section { display: none; margin-top: 2rem; }
        .findings-grid {
            display: grid; grid-template-columns: repeat(5, 1fr);
            gap: 0.75rem; margin: 1.5rem 0;
        }
        .finding-card {
            text-align: center; padding: 1rem; border-radius: var(--radius);
            background: var(--bg-card); border: 1px solid var(--border);
        }
        .finding-card .count { font-size: 2rem; font-weight: 700; }
        .finding-card .label { font-size: 0.75rem; color: var(--text-secondary); text-transform: uppercase; }
        .finding-card.critical .count { color: var(--critical); }
        .finding-card.high .count { color: var(--warning); }
        .finding-card.medium .count { color: #eab308; }
        .finding-card.low .count { color: var(--accent); }
        .finding-card.info .count { color: var(--text-muted); }

        /* Findings List */
        .findings-list { margin: 1.5rem 0; }
        .finding-item {
            display: flex; align-items: flex-start; gap: 0.75rem;
            padding: 0.75rem 1rem; border-radius: 8px;
            background: var(--bg-card); margin-bottom: 0.5rem;
            border-left: 3px solid var(--border);
        }
        .finding-item.critical { border-left-color: var(--critical); }
        .finding-item.high { border-left-color: var(--warning); }
        .finding-item.medium { border-left-color: #eab308; }
        .finding-item .finding-title { font-weight: 600; font-size: 0.9rem; }
        .finding-item .finding-detail { color: var(--text-secondary); font-size: 0.8rem; }

        /* Download Buttons */
        .download-row { display: flex; gap: 1rem; margin: 1.5rem 0; flex-wrap: wrap; }
        .dl-btn {
            flex: 1; padding: 0.75rem; text-align: center; border-radius: var(--radius);
            text-decoration: none; font-weight: 600; font-size: 0.9rem;
            transition: all 0.3s ease; min-width: 150px; border: 1px solid var(--border);
            cursor: pointer; color: var(--text-primary);
        }
        .dl-btn.md { background: var(--bg-card); }
        .dl-btn.pdf { background: linear-gradient(135deg, #3b82f6, #8b5cf6); border: none; color: white; }
        .dl-btn:hover { transform: translateY(-2px); box-shadow: var(--shadow); }

        /* Report Preview */
        .report-preview {
            background: var(--bg-secondary); border-radius: var(--radius);
            padding: 1.5rem; margin: 1.5rem 0; max-height: 500px;
            overflow-y: auto; font-family: 'Courier New', monospace; font-size: 0.85rem;
            white-space: pre-wrap; border: 1px solid var(--border);
            line-height: 1.5;
        }

        .verdict-banner {
            padding: 1rem 1.5rem; border-radius: var(--radius); margin: 1rem 0;
            font-size: 1.1rem; font-weight: 700; text-align: center;
        }
        .verdict-banner.clean { background: rgba(34,197,94,0.15); border: 1px solid var(--success); color: var(--success); }
        .verdict-banner.suspicious { background: rgba(245,158,11,0.15); border: 1px solid var(--warning); color: var(--warning); }
        .verdict-banner.stego { background: rgba(239,68,68,0.15); border: 1px solid var(--danger); color: var(--danger); }

        .scan-meta { display: flex; gap: 2rem; justify-content: center; color: var(--text-secondary); font-size: 0.85rem; margin: 1rem 0; }

        /* Footer */
        .footer { text-align: center; padding: 2rem 0; color: var(--text-muted); font-size: 0.8rem; border-top: 1px solid var(--border); margin-top: 3rem; }

        /* File info */
        .file-info {
            display: flex; align-items: center; gap: 1rem; padding: 1rem;
            background: var(--bg-card); border-radius: var(--radius);
            margin-bottom: 1rem; border: 1px solid var(--border);
        }
        .file-info .name { font-weight: 600; }
        .file-info .size { color: var(--text-muted); font-size: 0.85rem; }
        .file-info .remove { margin-left: auto; cursor: pointer; color: var(--danger); font-size: 1.2rem; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>&#x1F50D; StegXtract v2.0</h1>
            <p class="subtitle">Ultimate Steganography CTF Forensics Toolkit</p>
            <div class="badge-row">
                <span class="badge">&#x1F5BC; Image</span>
                <span class="badge">&#x1F50A; Audio</span>
                <span class="badge">&#x1F3AC; Video</span>
                <span class="badge">&#x1F4CA; 60+ Techniques</span>
                <span class="badge">&#x1F4C4; PDF + MD Reports</span>
            </div>
        </div>

        <!-- Upload -->
        <div id="uploadSection">
            <div class="drop-zone" id="dropZone" onclick="document.getElementById('fileInput').click()">
                <div class="icon">&#x1F4E4;</div>
                <div class="label">Drag & drop your file here, or click to browse</div>
                <div class="formats">PNG &bull; JPEG &bull; GIF &bull; BMP &bull; TIFF &bull; WebP &bull; WAV &bull; MP3 &bull; FLAC &bull; MP4 &bull; AVI</div>
                <input type="file" id="fileInput" style="display:none"
                    accept=".png,.jpg,.jpeg,.gif,.bmp,.tiff,.webp,.wav,.mp3,.flac,.ogg,.mp4,.avi,.mkv,.webm">
            </div>
            <div id="fileInfo" class="file-info" style="display:none">
                <span id="fileIcon">&#x1F5BC;</span>
                <div>
                    <div class="name" id="fileName"></div>
                    <div class="size" id="fileSize"></div>
                </div>
                <span class="remove" id="removeFile" onclick="clearFile()">&#x2715;</span>
            </div>

            <div class="options">
                <div class="option-group">
                    <label>Scan Mode</label>
                    <select id="scanMode">
                        <option value="normal">Normal (Recommended)</option>
                        <option value="quick">Quick (Fast)</option>
                        <option value="deep">Deep (Maximum)</option>
                    </select>
                </div>
                <div class="option-group">
                    <label>Report Format</label>
                    <select id="reportFormat">
                        <option value="both">PDF + Markdown</option>
                        <option value="pdf">PDF Only</option>
                        <option value="md">Markdown Only</option>
                    </select>
                </div>
            </div>

            <button class="scan-btn" id="scanBtn" onclick="startScan()" disabled>
                &#x1F50D; Start Forensic Scan
            </button>
        </div>

        <!-- Progress -->
        <div class="progress-section" id="progressSection">
            <h3 style="text-align:center; margin-bottom: 1rem;">&#x1F50D; Scanning in progress...</h3>
            <div class="progress-bar-bg">
                <div class="progress-bar-fill" id="progressBar"></div>
            </div>
            <p class="progress-status scanning" id="progressStatus">Initializing scan...</p>
        </div>

        <!-- Results -->
        <div class="results-section" id="resultsSection">
            <h2 style="text-align:center; margin-bottom: 0.5rem;">&#x2705; Scan Complete</h2>
            <div class="scan-meta">
                <span id="scanDuration"></span>
                <span id="scanMode2"></span>
                <span id="scanFile"></span>
            </div>

            <div id="verdictBanner" class="verdict-banner clean"></div>

            <div class="findings-grid" id="findingsGrid"></div>

            <div class="findings-list" id="findingsList"></div>

            <div class="download-row">
                <a class="dl-btn md" id="dlMd" style="display:none">&#x1F4DD; Download Markdown Report</a>
                <a class="dl-btn pdf" id="dlPdf" style="display:none">&#x1F4C4; Download PDF Report</a>
            </div>

            <h3 style="margin: 1rem 0 0.5rem;">&#x1F4CB; Report Preview</h3>
            <div class="report-preview" id="reportPreview"></div>

            <button class="scan-btn" onclick="resetUI()" style="margin-top:1.5rem; background: var(--bg-card); border: 1px solid var(--border);">
                &#x1F504; Scan Another File
            </button>
        </div>

        <div class="footer">
            StegXtract v2.0 &mdash; by Shubham Shinde &bull;
            <a href="https://github.com/ShubhamShinde148/StegXtract" style="color: var(--accent); text-decoration:none;">GitHub</a>
        </div>
    </div>

    <script>
        let selectedFile = null;
        const dropZone = document.getElementById('dropZone');
        const fileInput = document.getElementById('fileInput');

        // Drag & Drop
        dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.classList.add('dragover'); });
        dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
        dropZone.addEventListener('drop', e => {
            e.preventDefault(); dropZone.classList.remove('dragover');
            if (e.dataTransfer.files.length) { selectedFile = e.dataTransfer.files[0]; showFileInfo(); }
        });
        fileInput.addEventListener('change', () => { if (fileInput.files.length) { selectedFile = fileInput.files[0]; showFileInfo(); } });

        function showFileInfo() {
            document.getElementById('fileInfo').style.display = 'flex';
            document.getElementById('fileName').textContent = selectedFile.name;
            document.getElementById('fileSize').textContent = formatSize(selectedFile.size);
            const ext = selectedFile.name.split('.').pop().toLowerCase();
            const audioExts = ['wav','mp3','flac','ogg','aac'];
            const videoExts = ['mp4','avi','mkv','webm','mov','gif'];
            document.getElementById('fileIcon').textContent = audioExts.includes(ext) ? '\uD83D\uDD0A' : videoExts.includes(ext) ? '\uD83C\uDFAC' : '\uD83D\uDDBC';
            document.getElementById('scanBtn').disabled = false;
            dropZone.style.display = 'none';
        }

        function clearFile() {
            selectedFile = null; fileInput.value = '';
            document.getElementById('fileInfo').style.display = 'none';
            document.getElementById('scanBtn').disabled = true;
            dropZone.style.display = '';
        }

        function formatSize(bytes) {
            if (bytes < 1024) return bytes + ' B';
            if (bytes < 1048576) return (bytes/1024).toFixed(1) + ' KB';
            return (bytes/1048576).toFixed(1) + ' MB';
        }

        async function startScan() {
            if (!selectedFile) return;
            const formData = new FormData();
            formData.append('file', selectedFile);
            formData.append('mode', document.getElementById('scanMode').value);
            formData.append('format', document.getElementById('reportFormat').value);

            document.getElementById('uploadSection').style.display = 'none';
            document.getElementById('progressSection').style.display = 'block';
            document.getElementById('resultsSection').style.display = 'none';

            // Simulate progress
            let progress = 0;
            const steps = ['File Analysis...', 'Metadata Analysis...', 'Strings & Hex...', 'Format-Specific...', 'LSB Analysis...', 'Statistical Analysis...', 'Visual Analysis...', 'Encoding Detection...', 'External Tools...', 'Generating Reports...'];
            let stepIdx = 0;
            const progressInterval = setInterval(() => {
                progress = Math.min(progress + Math.random() * 8, 90);
                document.getElementById('progressBar').style.width = progress + '%';
                if (stepIdx < steps.length && progress > (stepIdx + 1) * 9) {
                    document.getElementById('progressStatus').textContent = steps[stepIdx++];
                }
            }, 500);

            try {
                const resp = await fetch('/api/scan', { method: 'POST', body: formData });
                clearInterval(progressInterval);
                document.getElementById('progressBar').style.width = '100%';
                document.getElementById('progressStatus').textContent = 'Complete!';

                if (!resp.ok) { const err = await resp.json(); alert('Scan failed: ' + (err.error || 'Unknown error')); resetUI(); return; }

                const data = await resp.json();
                setTimeout(() => showResults(data), 500);
            } catch (err) {
                clearInterval(progressInterval);
                alert('Scan failed: ' + err.message);
                resetUI();
            }
        }

        function showResults(data) {
            document.getElementById('progressSection').style.display = 'none';
            document.getElementById('resultsSection').style.display = 'block';

            // Meta
            document.getElementById('scanDuration').textContent = '\u23F1 ' + (data.duration || 0).toFixed(2) + 's';
            document.getElementById('scanMode2').textContent = '\uD83D\uDD27 ' + (data.mode || 'normal').toUpperCase();
            document.getElementById('scanFile').textContent = '\uD83D\uDCC1 ' + (data.filename || '');

            // Verdict
            const vb = document.getElementById('verdictBanner');
            const verdict = data.verdict || 'CLEAN';
            vb.textContent = verdict;
            vb.className = 'verdict-banner ' + (verdict.includes('CRITICAL') ? 'stego' : verdict.includes('SUSPICIOUS') ? 'suspicious' : 'clean');

            // Findings grid
            const fc = data.findings_count || {};
            const grid = document.getElementById('findingsGrid');
            grid.innerHTML = '';
            [['critical','CRITICAL','\uD83D\uDD34'],['high','HIGH','\uD83D\uDFE0'],['medium','MEDIUM','\uD83D\uDFE1'],['low','LOW','\uD83D\uDD35'],['info','INFO','\u26AA']].forEach(([k,l,e]) => {
                grid.innerHTML += `<div class="finding-card ${k}"><div class="count">${fc[k]||0}</div><div class="label">${e} ${l}</div></div>`;
            });

            // Findings list
            const fl = document.getElementById('findingsList');
            fl.innerHTML = '';
            (data.findings || []).forEach(f => {
                fl.innerHTML += `<div class="finding-item ${f.severity||''}"><div><div class="finding-title">${f.title||''}</div><div class="finding-detail">${f.detail||''}</div></div></div>`;
            });

            // Downloads
            if (data.md_path) {
                const btn = document.getElementById('dlMd');
                btn.style.display = 'block';
                btn.href = '/api/download?path=' + encodeURIComponent(data.md_path);
            }
            if (data.pdf_path) {
                const btn = document.getElementById('dlPdf');
                btn.style.display = 'block';
                btn.href = '/api/download?path=' + encodeURIComponent(data.pdf_path);
            }

            // Report preview
            document.getElementById('reportPreview').textContent = data.report_preview || 'No report preview available';
        }

        function resetUI() {
            clearFile();
            document.getElementById('uploadSection').style.display = '';
            document.getElementById('progressSection').style.display = 'none';
            document.getElementById('resultsSection').style.display = 'none';
            document.getElementById('dlMd').style.display = 'none';
            document.getElementById('dlPdf').style.display = 'none';
        }
    </script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# API Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    """Serve the main web UI."""
    return render_template_string(HTML_TEMPLATE)


@app.route("/api/scan", methods=["POST"])
def api_scan():
    """Handle file upload and run StegXtract scan."""
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "Empty filename"}), 400

    mode = request.form.get("mode", "normal")
    report_format = request.form.get("format", "both")

    # Save uploaded file
    scan_id = str(uuid.uuid4())[:8]
    filename = file.filename
    safe_name = f"{scan_id}_{filename}"
    filepath = os.path.join(UPLOAD_DIR, safe_name)
    file.save(filepath)

    try:
        # Run scan
        base_name = os.path.splitext(filename)[0]
        output_dir = os.path.join(OUTPUT_DIR, f"{scan_id}_{base_name}")

        scanner = StegXtractScanner(
            filepath=filepath,
            output_dir=output_dir,
            mode=mode,
            no_visual=True,  # Skip visual for web (saves time)
            no_external=True,  # Skip external tools for web safety
        )
        results = scanner.scan()

        # Generate reports
        md_path = ""
        pdf_path = ""

        if report_format in ("both", "md"):
            try:
                md_gen = MarkdownReportGenerator(results, filepath, output_dir)
                md_path = md_gen.generate()
            except Exception:
                pass

        if report_format in ("both", "pdf"):
            try:
                pdf_gen = PDFReportGenerator(results, filepath, output_dir)
                pdf_path = pdf_gen.generate()
            except Exception:
                pass

        # Build verdict
        total = sum(scanner.findings_count.values())
        if scanner.findings_count.get("critical", 0) > 0:
            verdict = "🔴 CRITICAL — Steganographic data confirmed"
        elif scanner.findings_count.get("high", 0) > 0:
            verdict = "🟠 SUSPICIOUS — Strong steganographic indicators"
        elif scanner.findings_count.get("medium", 0) > 0:
            verdict = "🟡 POSSIBLE — Some anomalies detected"
        elif total > 0:
            verdict = "🔵 LOW — Minor findings"
        else:
            verdict = "🟢 CLEAN — No steganographic indicators found"

        # Read report preview
        report_preview = ""
        if md_path and os.path.isfile(md_path):
            try:
                with open(md_path, "r", encoding="utf-8", errors="replace") as f:
                    report_preview = f.read()[:5000]
            except Exception:
                pass

        # Collect key findings for display
        findings = []
        # LSB findings
        lsb = results.get("lsb_analysis", {})
        if isinstance(lsb, dict):
            for ext_item in lsb.get("successful_extractions", []):
                if isinstance(ext_item, dict):
                    findings.append({
                        "severity": "high",
                        "title": f"LSB Payload: {ext_item.get('plane', '')}",
                        "detail": str(ext_item.get("preview", ""))[:100],
                    })

        # Pixel analysis
        pix = results.get("pixel_analysis", {})
        if isinstance(pix, dict):
            for sig in pix.get("stego_signals", []):
                findings.append({"severity": "high", "title": "Statistical Anomaly", "detail": str(sig)[:100]})

        # Flags
        for section_name, section_data in results.items():
            if isinstance(section_data, dict):
                for flag in section_data.get("flags_found", []):
                    findings.append({"severity": "critical", "title": "CTF Flag Found!", "detail": str(flag)})

        return jsonify({
            "success": True,
            "filename": filename,
            "duration": scanner.scan_duration,
            "mode": mode,
            "verdict": verdict,
            "findings_count": scanner.findings_count,
            "findings": findings[:20],
            "md_path": md_path,
            "pdf_path": pdf_path,
            "report_preview": report_preview,
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        # Clean up upload
        try:
            os.remove(filepath)
        except OSError:
            pass


@app.route("/api/download")
def api_download():
    """Download a generated report file."""
    path = request.args.get("path", "")
    if not path or not os.path.isfile(path):
        return jsonify({"error": "File not found"}), 404
    # Security: only allow files in output dir
    abs_path = os.path.abspath(path)
    abs_output = os.path.abspath(OUTPUT_DIR)
    if not abs_path.startswith(abs_output):
        return jsonify({"error": "Access denied"}), 403
    return send_file(abs_path, as_attachment=True)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="StegXtract Web UI")
    parser.add_argument("--host", default="0.0.0.0", help="Host to bind (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=5000, help="Port to bind (default: 5000)")
    parser.add_argument("--debug", action="store_true", help="Enable debug mode")
    args = parser.parse_args()

    print(f"""
  ╔══════════════════════════════════════════════════╗
  ║  StegXtract v2.0 — Web UI                       ║
  ║  http://localhost:{args.port}                        ║
  ╠══════════════════════════════════════════════════╣
  ║  Drag & drop any image/audio/video file          ║
  ║  Press Ctrl+C to stop                            ║
  ╚══════════════════════════════════════════════════╝
    """)

    app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == "__main__":
    main()
