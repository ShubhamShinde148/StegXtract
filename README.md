<p align="center">
  <h1 align="center">🔍 StegXtract v2.2</h1>
  <p align="center">
    <b>Ultimate Steganography CTF Forensics Toolkit</b><br>
    <i>A-to-Z comprehensive image, audio & video steganographic analysis &bull; Windows + Kali Linux</i>
  </p>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&logo=python" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-green?style=for-the-badge" alt="Platform">
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge" alt="License">
  <img src="https://img.shields.io/badge/Version-2.2-red?style=for-the-badge" alt="Version">
</p>

---

## 🚀 What is StegXtract?

**StegXtract** is a professional-grade, all-in-one steganography forensics toolkit designed for **CTF competitions** and **digital forensics investigations**. It performs an exhaustive A-to-Z analysis of **image, audio, and video files** to detect, extract, and report any hidden data — no matter how advanced the technique.

Drop in an image, audio, or video file. Get a full forensic report. That's it.

> **80+ analysis techniques** | **Image + Audio + Video** | **MD / PDF / JSON reports** | **Web UI** | **Nuclear Mode**

### What's new in 2.2
- **Far fewer false positives.** File signatures are structurally validated, flag detection rejects random noise, and the RS / SPA / WS / F5 estimators were re-implemented. Clean photos now scan clean instead of reporting dozens of "flags".
- **Each flag reported once**, with every place it was found (strings, LSB plane, carved archive, XOR key...).
- **Finds more:** files hidden in LSB streams are saved and unpacked, carved ZIP/GZIP/BZIP2 archives are extracted and searched (weak ZIP passwords are tried), tampered PNG dimensions are fixed automatically, XOR on appended data works, and external-tool results reach the report.
- **`config/settings.yaml` is actually applied** (plus `--config FILE`), custom flag formats with `--flag-format`, and `-f json` reports.
- **Safer Web UI:** binds to `127.0.0.1` by default, sanitised uploads, validated options, no path-based downloads, no HTML injection from scanned files.

See [CHANGELOG.md](CHANGELOG.md) for the full list.

---

## ⚡ Feature Matrix (80+ Techniques)

### 🔬 File-Level Analysis
| Feature | Description |
|---------|-------------|
| Magic Byte Detection | 20+ signatures (PNG, JPEG, GIF, BMP, TIFF, WebP, HEIC, AVIF, ICO, PSD, SVG, PDF, ZIP, RAR, 7z) |
| Extension Mismatch | Detects renamed files |
| Shannon Entropy | Global + per-block entropy with anomaly zone detection |
| Dual-Header Detection | Finds multiple image/archive headers (concatenation stego) |
| Polyglot Detection | Identifies files valid as 2+ formats simultaneously |
| EOF Trailer Analysis | Smart trailer detection with nested-image awareness (chunk-walk for PNG, marker-walk for JPEG) |
| Slack Space Analysis | Compares expected vs actual file size |
| File Hashing | MD5, SHA-1, SHA-256 |

### 📊 Metadata Forensics
| Feature | Description |
|---------|-------------|
| EXIF Extraction | Full tag extraction with GPS coordinate conversion |
| XMP Parsing | Structured key-value parsing (not just raw XML) |
| IPTC-IIM | With tag-name mapping and extended-length support |
| ICC Profile | Color space, rendering intent, profile class |
| Thumbnail Extraction | With thumbnail-vs-main-image comparison |
| Integrity Checks | Timeline analysis, tamper-indicative software detection |
| MakerNote Detection | Camera-specific proprietary data |

### 🧬 LSB Steganography
| Feature | Description |
|---------|-------------|
| Per-Channel Extraction | R, G, B, A — bits 0-7 |
| Multi-Channel Interleaved | All 6 orderings: RGB, RBG, GRB, GBR, BRG, BGR |
| Pixel Traversals | Row-major, Column-major, Zigzag, Spiral, Hilbert curve |
| Multi-Bit Plane | Extracts across multiple bit planes |
| Length Header Detection | Auto-detects 32-bit length headers (stego tool signatures) |
| Alpha Channel Attacks | Data hidden in fully opaque pixels |
| Palette Stego Detection | EzStego/Gifshuffle pattern analysis |
| Auto Flag Detection | Regex-based CTF flag finding in all extracted data |

### 📈 Statistical Analysis
| Feature | Description |
|---------|-------------|
| Chi-Square Attack | Westfeld's even/odd pair-based chi-square (proper PoV) |
| RS Analysis | Full Fridrich et al. implementation with vectorized numpy |
| Sample Pairs Analysis (SPA) | Dumitrescu-Wu-Wang method for message length estimation |
| Sliding-Window Chi-Square | Detects WHERE embedding stops in pixel stream |
| Weighted Stego (WS) | Fridrich-Goljan / Ker estimator of the LSB-replacement payload |
| Histogram Analysis | Z-score spike detection, flat channel detection |
| Per-Channel Entropy | Shannon entropy per color channel |
| Unique Color Ratio | RGB uniqueness analysis |

### 🔡 Encoding Detection (17 Decoders)
| # | Encoding | Details |
|---|----------|---------|
| 1 | Base64 | Standard + URL-safe |
| 2 | Base32 | Case-insensitive |
| 3 | Base85/ASCII85 | Both variants |
| 4 | Hex | With/without 0x prefix, space-separated |
| 5 | Binary | 8-bit groups to ASCII |
| 6 | Octal | Backslash and space-separated |
| 7 | Morse Code | . and - with / word separators |
| 8 | ROT13/ROTn | All 25 rotations with English scoring |
| 9 | URL Encoding | Percent-encoded strings |
| 10 | Unicode Escapes | \uXXXX sequences |
| 11 | Reversed Strings | With word/flag detection |
| 12 | Braille Unicode | U+2800-U+28FF mapping |
| 13 | Caesar Brute-Force | Top-3 by English score |
| 14 | Atbash Cipher | A↔Z substitution |
| 15 | A1Z26 | Number-to-letter (1=A, 2=B) |
| 16 | NATO Phonetic | Alpha-Bravo-Charlie decoding |
| 17 | Auto Flag Scan | CTF patterns across all decodings |

### 🔧 External Tool Integration (14 Tools)
| Tool | Platform | Purpose |
|------|----------|---------|
| steghide | Windows/Linux | JPEG/BMP password brute-force |
| stegseek | Linux | Fast steghide cracker (rockyou.txt) |
| zsteg | Linux | PNG/BMP LSB analysis |
| outguess | Linux | JPEG extraction with password brute-force |
| jsteg | Linux | JPEG LSB reveal |
| foremost | Linux | File carving |
| exiftool | Windows/Linux | Deep metadata analysis |
| pngcheck | Windows/Linux | PNG structure validation |
| stegcracker | Linux | Steghide brute-force |
| openstego | Linux | OpenStego extraction with password brute-force |
| stegoveritas | Linux | Comprehensive stego analysis |
| strings | Windows/Linux | String extraction (Python fallback on Windows) |
| binwalk | Windows/Linux | Signature scanning + extraction |
| identify | Windows/Linux | ImageMagick verbose analysis |

### 📄 Report Generation
| Feature | Details |
|---------|---------|
| Markdown Report | 14-section professional report with TOC, severity coding, embedded image references |
| PDF Report | Cover page, branded headers/footers, color-coded tables, embedded visual analysis images |
| Visual Analysis | 40+ generated images (bit planes, channel separations, edge detection, enhanced LSB) |

### 🔊 Audio Steganography (NEW!)
| Feature | Description |
|---------|-------------|
| Spectrogram Generation | Full-frequency + high-frequency (>15kHz) + inverted spectrograms — CTF flags visible as text |
| Audio LSB Extraction | LSB from 16-bit PCM samples with length-header detection |
| DTMF Tone Detection | Goertzel algorithm decodes phone keypad tones to digits |
| Morse Code Detection | Amplitude-based dot/dash detection with auto-decode |
| Phase Encoding Detection | Phase discontinuity analysis for phase-encoding stego |
| Audio Metadata | RIFF INFO chunks (WAV), ID3v1 tags (MP3) |
| Audio Strings/Flags | CTF flag pattern search in raw audio bytes |
| Format Support | WAV, MP3, FLAC, OGG (with ffmpeg auto-conversion) |

### 🎬 Video Frame Steganography (NEW!)
| Feature | Description |
|---------|-------------|
| Frame Extraction | GIF (Pillow native) + MP4/AVI/MKV/WebM (via ffmpeg) |
| Per-Frame LSB Analysis | LSB extraction on each extracted frame |
| Frame Differencing | Pixel-level difference between consecutive frames |
| Inter-Frame Stego Detection | Detects LSB-only changes across frame transitions |
| Duplicate Frame Detection | Flags suspicious frame ordering patterns |
| Video Metadata | RIFF, MP4 atoms, ffprobe integration |
| Video Strings/Flags | CTF flag pattern search in raw bytes |

### 🌐 Web UI (NEW!)
| Feature | Description |
|---------|-------------|
| Drag & Drop Upload | Dark-themed premium web interface |
| Real-Time Progress | Animated progress bar during scan |
| Severity Dashboard | Color-coded findings grid |
| Report Preview | Inline markdown report viewing |
| Report Download | One-click PDF/MD download |

### 🔬 JPEG DCT Analysis (NEW!)
| Feature | Description |
|---------|-------------|
| JSteg Detection | Chi-square test on AC coefficient LSB pairs |
| F5 Detection | Calibrated histogram-shrinkage estimate (JPEG quality ≤ ~85, where calibration is reliable) |
| OutGuess Detection | Histogram discontinuity in unused coefficients |
| Quantization Table Fingerprinting | Known stego-tool signature matching |
| DCT Histogram Visualization | Auto-generated AC coefficient histogram |

### ☢️ Nuclear Mode (NEW!)
| Feature | Description |
|---------|-------------|
| XOR Brute-Force | All 256 single-byte keys tested on extracted data |
| Smart Password Generation | Auto-derive from filename, EXIF dates, GPS, dimensions |
| All-Offset String Extraction | Deep string search at every byte offset |
| Batch Directory Scanning | `--dir` flag scans all files recursively |
| Auto-Recommendations | AI-like next-step suggestions based on findings |

---

## 📦 Installation

### Quick Install

```bash
# Kali Linux (one-click)
git clone https://github.com/ShubhamShinde148/StegXtract.git
cd StegXtract
chmod +x scripts/setup_kali.sh && sudo ./scripts/setup_kali.sh

# Windows (PowerShell as Admin)
git clone https://github.com/ShubhamShinde148/StegXtract.git
cd StegXtract
.\scripts\setup_windows.ps1

# Manual pip install
pip install Pillow numpy scipy fpdf2 colorama matplotlib flask pyyaml
```

### Requirements
- **Python 3.8+**
- **pip packages**: `Pillow`, `numpy`, `scipy`, `fpdf2`, `colorama`, `matplotlib`, `flask` (for Web UI), `pyyaml`

```bash
# Option 1: pip install (recommended)
pip install stegxtract

# Option 2: Clone the repository
git clone https://github.com/ShubhamShinde148/StegXtract.git
cd StegXtract
pip install -r requirements.txt
```

### External Tools (Optional — for maximum analysis)

**Kali Linux** (most tools pre-installed):
```bash
sudo apt install steghide stegseek outguess foremost exiftool pngcheck binwalk
sudo gem install zsteg
pip install stegoveritas stegcracker
```

**Windows**:
- steghide: Download from [steghide.sourceforge.net](http://steghide.sourceforge.net/)
- exiftool: Download from [exiftool.org](https://exiftool.org/)
- binwalk: `pip install binwalk`
- Other tools: Most are Linux-only; StegXtract gracefully skips unavailable tools

---

## 🎮 Usage

### Basic Scan
```bash
python stegxtract.py challenge.png
```

### Deep Scan (Maximum Analysis)
```bash
python stegxtract.py challenge.png --deep
```

### Quick Scan (Fast Mode)
```bash
python stegxtract.py challenge.png --quick
```

### Audio File Analysis
```bash
python stegxtract.py secret.wav                      # Full audio stego analysis
python stegxtract.py message.mp3 --no-external       # Audio + skip external tools
```

### Video Frame Analysis
```bash
python stegxtract.py animation.gif                   # GIF frame extraction + stego
python stegxtract.py challenge.mp4                   # Video frame analysis (needs ffmpeg)
```

### Web UI (Browser-Based)
```bash
pip install flask
python web_ui.py                                     # Open http://localhost:5000 (this machine only)
python web_ui.py --port 8080                         # Custom port
python web_ui.py --host 0.0.0.0                      # Expose on your network (no login — trusted networks only)
python web_ui.py --allow-nuclear                     # Offer nuclear mode in the browser
```
The Web UI never runs external tools on uploads, and `--debug` is refused unless bound to localhost.

### Custom Flag Formats, Config and JSON
```bash
python stegxtract.py challenge.png --flag-format MYCTF   # also detect MYCTF{...} (repeatable)
python stegxtract.py challenge.png -f json               # machine-readable report_<name>.json
python stegxtract.py challenge.png -f all                # Markdown + PDF + JSON
python stegxtract.py challenge.png --config my.yaml      # override config/settings.yaml
```
`config/settings.yaml` controls default mode/format, the file-size limit, tool timeouts, custom tool paths, password lists, archive extraction and nuclear options. Command-line flags always win.

### ☢️ Nuclear Mode (Maximum Brute-Force)
```bash
python stegxtract.py challenge.png --nuclear         # XOR brute-force + smart passwords
python stegxtract.py challenge.jpg --nuclear -w rockyou.txt  # Nuclear + custom wordlist
```

### 📁 Batch Directory Scanning
```bash
python stegxtract.py --dir ./ctf_images/             # Scan all files in directory
python stegxtract.py --dir ./challenge/ --deep -f pdf # Deep scan batch + PDF reports
```

### With Custom Wordlist
```bash
python stegxtract.py challenge.jpg -w /usr/share/wordlists/rockyou.txt
```

### Skip External Tools (Pure Python)
```bash
python stegxtract.py challenge.png --no-external
```

### Markdown Report Only
```bash
python stegxtract.py challenge.png -f md
```

### Check Available Tools
```bash
python stegxtract.py --tools
```

### All Options
```
usage: stegxtract.py [-h] [-o OUTPUT] [-d DIR] [-f {both,md,pdf,json,all}]
                     [-m {quick,normal,deep,nuclear}] [-w WORDLIST]
                     [--flag-format PREFIX] [--config FILE] [--tools]
                     [--no-visual] [--no-external] [--deep] [--quick]
                     [--nuclear] [--version]
                     [image]

StegXtract 🔍 — Ultimate Steganography CTF Forensics Toolkit

Modes:
  quick   — Skip slow operations (pixel stats, visual, deep LSB)
  normal  — Standard analysis (default)
  deep    — Exhaustive brute-force, all traversals, max analysis
  nuclear — Everything in deep + XOR brute-force + smart passwords
```

---

## 🏗️ Architecture

```
StegXtract/
├── stegxtract.py              # CLI entry point (--dir, --nuclear)
├── web_ui.py                  # Flask Web UI
├── core/
│   ├── scanner.py             # Master orchestrator (runs only the steps that apply)
│   ├── signatures.py          # Validated file signatures + exact carve sizes
│   ├── file_analyzer.py       # Magic bytes, entropy, polyglot, dual-header
│   ├── metadata_analyzer.py   # EXIF, XMP, IPTC, ICC, thumbnail forensics
│   ├── string_analyzer.py     # ASCII/Unicode string extraction
│   ├── hex_analyzer.py        # Hex dump, embedded signature scanning
│   ├── lsb_analyzer.py        # LSB extraction (5 traversals × 6 orderings)
│   ├── pixel_analyzer.py      # Chi-square, RS, SPA, sliding chi-square
│   ├── visual_analyzer.py     # Bit plane images, channel separations
│   ├── png_analyzer.py        # PNG chunk parsing, CRC validation, IHDR brute-force
│   ├── jpeg_analyzer.py       # JPEG marker analysis, quantization tables
│   ├── dct_analyzer.py        # JPEG DCT: JSteg/F5/OutGuess detection (NEW)
│   ├── gif_analyzer.py        # GIF frame + palette stego analysis
│   ├── audio_analyzer.py      # WAV/MP3/FLAC spectrogram, DTMF, Morse, LSB
│   ├── video_analyzer.py      # Video frame extraction + inter-frame stego
│   ├── embedded_analyzer.py   # File carving and extraction
│   ├── encoding_detector.py   # 17 encoding decoders with auto-flag detection
│   └── external_tools.py      # 14 tools + smart passwords + XOR brute-force
├── report/
│   ├── md_generator.py        # Professional Markdown report (17 sections)
│   ├── pdf_generator.py       # Professional PDF report with embedded images
│   └── json_generator.py      # Machine-readable JSON report
├── config/
│   └── settings.yaml          # Global configuration
├── scripts/
│   ├── setup_kali.sh          # One-click Kali/Debian setup
│   └── setup_windows.ps1      # One-click Windows setup
├── utils/
│   ├── colors.py              # Colored terminal output
│   ├── config.py              # Loads config/settings.yaml (+ --config)
│   ├── flags.py               # Shared CTF flag detection (+ --flag-format)
│   ├── version.py             # Single version number
│   ├── wordlist.py            # Built-in password list + wordlist streaming
│   └── platform_check.py      # Cross-platform tool detection
├── requirements.txt
└── README.md
```

---

## 🏆 Why StegXtract?

| Feature | StegXtract v2.2 | zsteg | stegsolve | stegseek | Aperisolve |
|---------|-----------|-------|-----------|----------|------------|
| Multi-format (PNG/JPEG/GIF/BMP/Audio/Video) | ✅ | PNG only | ✅ | JPEG only | Images |
| Chi-Square + RS + SPA | ✅ | ❌ | ❌ | ❌ | ❌ |
| JPEG DCT Stego (JSteg/F5/OutGuess) | ✅ | ❌ | ❌ | ❌ | ❌ |
| 5 pixel traversal orders | ✅ | ❌ | ❌ | ❌ | ❌ |
| 17 encoding decoders | ✅ | ❌ | ❌ | ❌ | ❌ |
| Nuclear Mode (XOR brute-force) | ✅ | ❌ | ❌ | ❌ | ❌ |
| Smart Password Generation | ✅ | ❌ | ❌ | ❌ | ❌ |
| Batch Directory Scanning | ✅ | ❌ | ❌ | ❌ | ❌ |
| GIF Palette Stego Detection | ✅ | ❌ | ❌ | ❌ | ❌ |
| Professional PDF/MD reports (17 sections) | ✅ | ❌ | ❌ | ❌ | ❌ |
| Auto Recommendations | ✅ | ❌ | ❌ | ❌ | ❌ |
| 14 external tool integration | ✅ | ❌ | ❌ | ❌ | ✅ |
| Cross-platform (Win + Linux) | ✅ | Linux | Java | Linux | Web |
| Auto CTF flag detection | ✅ | Partial | ❌ | ❌ | ❌ |
| Polyglot detection | ✅ | ❌ | ❌ | ❌ | ❌ |
| Entropy anomaly zones | ✅ | ❌ | ❌ | ❌ | ❌ |

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

<p align="center">
  <b>Built for CTF players, by CTF players</b><br>
  <i>Drop an image. Get the flag. 🚩</i>
</p>
