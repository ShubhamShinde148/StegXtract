# 🔍 StegXtract
### *Extract the Invisible. Decode the Impossible.*

[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://python.org)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-green.svg)]()
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)]()

**StegXtract** is the ultimate, cross-platform steganography analysis and extraction tool designed specifically for CTF players and digital forensics experts. It performs an A-to-Z comprehensive scan of image files to discover, extract, and report hidden payloads.

```
  ____  _            __  ___                  _   
 / ___|| |_ ___  __ _\ \/ / |_ _ __ __ _  ___| |_ 
 \___ \| __/ _ \/ _` |\  /| __| '__/ _` |/ __| __|
  ___) | ||  __/ (_| |/  \| |_| | | (_| | (__| |_ 
 |____/ \__\___|\__, /_/\_\\__|_|  \__,_|\___|\__|
                |___/                             
```

---

## 🚀 Key Features

*   **50 Analysis Techniques**: Integrates 50 native and wrapper analysis routines.
*   **Fully Cross-Platform**: Native Python analysis covers 80%+ of techniques and works out of the box on Windows and Linux/Kali.
*   **LSB Brute Force**: Auto-analyzes Least Significant Bits across all channels, bit planes, pixel orderings (row, column, zigzag, spiral, Hilbert), and encoding patterns.
*   **Advanced Steganalysis**: Runs Chi-Square attacks and Regular-Singular (RS) analysis to mathematically estimate payload ratios.
*   **PNG CRC & Size Repair**: Scans and fixes dimensions of corrupted/cropped PNGs via IHDR CRC brute-forcing.
*   **Automatic Data Carver**: Native binwalk fallback that carves out embedded ZIP, RAR, 7z, PDF, PNG, etc.
*   **Professional Reporting**: Generates clean, color-coded summaries in both Markdown and PDF formats.

---

## ⚡ Quick Start

### Installation

```bash
# Clone the repository
git clone https://github.com/ShubhamShinde148/StegXtract.git
cd StegXtract

# Install Python requirements
pip install -r requirements.txt
```

*Note: For PDF report generation, `fpdf2` is required (automatically installed via requirements).*

### Optional: External CLI Tools (Linux / Kali Linux)
StegXtract automatically detects and integrates external tools if they are available in your path:

```bash
# Install core forensics utilities
sudo apt update
sudo apt install steghide foremost outguess pngcheck exiftool

# Install zsteg (requires ruby-dev)
sudo apt install ruby-dev
sudo gem install zsteg
```

---

## 📖 Usage

### Standard Scan
Performs a comprehensive scan, auto-extracts visual bit planes, carves embedded files, and outputs Markdown + PDF reports:
```bash
python stegxtract.py target.png
```

### Deep Analysis
Runs all LSB combinatorials, deeper keyword scans, and attempts password brute-forcing:
```bash
python stegxtract.py target.jpg --mode deep
```

### Custom Wordlist
Use a specific wordlist for steghide/stegseek password cracking:
```bash
python stegxtract.py target.jpg --wordlist /usr/share/wordlists/rockyou.txt
```

### Check Available Tools
Verify which optional external tools are currently installed and active:
```bash
python stegxtract.py --tools
```

---

## 🛠️ Supported Analysis Modules

1.  **File Analyzer**: Magic bytes detection, extension mismatches, size checks, and file hashing (MD5, SHA-256).
2.  **Metadata Analyzer**: EXIF tag parser, Adobe XMP extractor, IPTC records scanner, ICC profile checker, and embedded thumbnail carver.
3.  **Strings Analyzer**: Extract ASCII & Unicode (LE/BE) strings, search for URL/Email formats, regex match CTF flags, base64/hex word auto-decoding.
4.  **Hex Analyzer**: Verifies logical EOF bounds, extracts data appended after EOF, maps large null/padding regions.
5.  **LSB Analyzer**: Single-channel R/G/B/A extractions, interleaved multi-channel extraction (RGB, BGR, etc.), pixel traversal variations (Zigzag, Spiral, Hilbert curve), LSB plane visualization.
6.  **Pixel Stats**: Chi-Square Goodness-of-Fit test for pixel pairs, Regular-Singular (RS) steganographic estimation, unique color ratio analysis.
7.  **Visual Analyzer**: Generates R/G/B LSB bit planes, separated channel grayscales, color palette randomizations.
8.  **Format-Specific**: PNG chunk CRC validator, IHDR dimension brute-forcer, JPEG marker table generator, GIF frame delay binary decoder.
9.  **Embedded File Carver**: Scans signatures and extracts ZIP, RAR, 7z, PDF, PNG, WEBP, WAV, etc.
10. **External wrappers**: Graceful subprocess wrapping of `zsteg`, `steghide`, `stegseek`, `foremost`, `outguess`, `pngcheck`, and `exiftool`.

---

## 📄 License
This project is licensed under the MIT License.
