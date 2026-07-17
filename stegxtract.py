#!/usr/bin/env python3
"""
StegXtract v2.1 - Ultimate Steganography CTF Forensics Tool.
Main entry point for command-line execution.

Supports: PNG, JPEG, GIF, BMP, TIFF, WebP, WAV, MP3, FLAC, OGG, MP4, AVI, GIF
Platforms: Windows + Kali Linux
"""

import os
import sys
import glob
import platform
import argparse

# Add parent directory to path for modules
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.scanner import StegXtractScanner
from report.md_generator import MarkdownReportGenerator
from report.pdf_generator import PDFReportGenerator
from utils.colors import banner, success, error, info, warning
from utils.platform_check import get_available_tools, print_tool_status

__version__ = "2.1.0"

SUPPORTED_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tiff", ".tif", ".webp",
    ".wav", ".mp3", ".flac", ".ogg", ".aac",
    ".mp4", ".avi", ".mkv", ".webm", ".mov",
}


def scan_single(image_path, args):
    """Run a full scan on a single file and generate reports."""
    scanner = StegXtractScanner(
        filepath=image_path,
        output_dir=args.output,
        mode=args.mode,
        wordlist=args.wordlist,
        no_visual=args.no_visual,
        no_external=args.no_external,
    )
    results = scanner.scan()

    output_dir = scanner.output_dir
    md_path = ""
    pdf_path = ""

    if args.format in ["both", "md"]:
        md_gen = MarkdownReportGenerator(results, image_path, output_dir)
        md_path = md_gen.generate()
        success(f"Markdown report generated: {md_path}")

    if args.format in ["both", "pdf"]:
        try:
            pdf_gen = PDFReportGenerator(results, image_path, output_dir)
            pdf_path = pdf_gen.generate()
            success(f"PDF report generated: {pdf_path}")
        except Exception as e:
            error(f"Failed to generate PDF report: {str(e)} (Ensure 'fpdf2' is installed)")

    print("-" * 75)
    total_findings = sum(scanner.findings_count.values())
    if total_findings > 0:
        success(f"StegXtract scan complete! {total_findings} finding(s) detected. Review the reports and output folder.")
    else:
        success("StegXtract scan complete! No obvious steganographic indicators found. Review reports for details.")

    return scanner.findings_count, total_findings


def scan_directory(dir_path, args):
    """Scan all supported files in a directory recursively."""
    banner()
    info(f"Batch scanning directory: {dir_path}")
    print("-" * 75)

    # Discover files
    files = []
    for root, dirs, filenames in os.walk(dir_path):
        dirs[:] = [d for d in dirs if d not in ("output", "__pycache__", ".git")]
        for fname in sorted(filenames):
            ext = os.path.splitext(fname)[1].lower()
            if ext in SUPPORTED_EXTENSIONS:
                files.append(os.path.join(root, fname))

    if not files:
        error(f"No supported files found in: {dir_path}")
        return

    info(f"Found {len(files)} supported file(s)")
    print()

    # Scan each file
    summary = []
    for i, fpath in enumerate(files, 1):
        print(f"\n{'='*75}")
        info(f"[{i}/{len(files)}] Scanning: {os.path.basename(fpath)}")
        print(f"{'='*75}")
        try:
            findings, total = scan_single(fpath, args)
            summary.append({
                "file": os.path.basename(fpath),
                "path": fpath,
                "findings": total,
                "breakdown": dict(findings),
            })
        except Exception as e:
            error(f"Failed to scan {os.path.basename(fpath)}: {e}")
            summary.append({
                "file": os.path.basename(fpath),
                "path": fpath,
                "findings": -1,
                "error": str(e),
            })

    # Print batch summary
    print(f"\n{'='*75}")
    print(f"  BATCH SCAN SUMMARY — {len(files)} file(s)")
    print(f"{'='*75}")
    for item in summary:
        if item["findings"] < 0:
            print(f"  ❌ {item['file']}: ERROR — {item.get('error', 'Unknown')}")
        elif item["findings"] > 0:
            print(f"  🔴 {item['file']}: {item['findings']} finding(s)")
        else:
            print(f"  🟢 {item['file']}: CLEAN")
    print(f"{'='*75}")
    total_all = sum(max(s["findings"], 0) for s in summary)
    success(f"Batch complete! {total_all} total finding(s) across {len(files)} file(s).")


def main():
    parser = argparse.ArgumentParser(
        description="StegXtract 🔍 — Ultimate Steganography CTF Forensics Toolkit (Windows + Linux)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python stegxtract.py challenge.png                  # Full scan with MD+PDF report
  python stegxtract.py challenge.png --deep            # Deep scan (max analysis)
  python stegxtract.py challenge.png --nuclear         # Nuclear scan (brute-force everything)
  python stegxtract.py challenge.png --quick           # Quick scan (skip slow ops)
  python stegxtract.py secret.wav                      # Audio stego analysis
  python stegxtract.py animation.gif                   # GIF/Video frame analysis
  python stegxtract.py --dir ./ctf_images/             # Batch scan entire directory
  python stegxtract.py challenge.png -w rockyou.txt    # With custom wordlist
  python stegxtract.py challenge.png --no-external     # Skip external CLI tools
  python stegxtract.py --tools                         # Show available tools
        """,
    )
    parser.add_argument("image", nargs="?", help="Path to the image/audio/video file to scan")
    parser.add_argument("-o", "--output", help="Custom output directory")
    parser.add_argument("-d", "--dir", help="Scan all supported files in a directory recursively")
    parser.add_argument(
        "-f", "--format",
        choices=["both", "md", "pdf"],
        default="both",
        help="Report format (default: both)",
    )
    parser.add_argument(
        "-m", "--mode",
        choices=["quick", "normal", "deep", "nuclear"],
        default="normal",
        help="Scan depth mode (default: normal)",
    )
    parser.add_argument("-w", "--wordlist", help="Custom wordlist path for brute-force")
    parser.add_argument(
        "--tools",
        action="store_true",
        help="Show availability of external CLI tools and exit",
    )
    parser.add_argument(
        "--no-visual",
        action="store_true",
        help="Skip generating visual bit plane/channels files (faster)",
    )
    parser.add_argument(
        "--no-external",
        action="store_true",
        help="Skip running external CLI tools",
    )
    # Shorthand aliases for mode
    parser.add_argument(
        "--deep",
        action="store_true",
        help="Shortcut for --mode deep (maximum analysis)",
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Shortcut for --mode quick (fast scan, skip slow operations)",
    )
    parser.add_argument(
        "--nuclear",
        action="store_true",
        help="Shortcut for --mode nuclear (brute-force everything, 30+ min)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"StegXtract {__version__}",
    )

    args = parser.parse_args()

    # Handle mode shortcuts
    if args.nuclear:
        args.mode = "nuclear"
    elif args.deep:
        args.mode = "deep"
    elif args.quick:
        args.mode = "quick"

    # Handle tools status check
    if args.tools:
        banner()
        print(f"  StegXtract v{__version__} | Python {platform.python_version()} | {platform.system()} {platform.release()}")
        print()
        print_tool_status()
        sys.exit(0)

    # Handle directory batch scan
    if args.dir:
        dir_path = args.dir
        if not os.path.isdir(dir_path):
            error(f"Error: Directory '{dir_path}' not found.")
            sys.exit(1)
        try:
            scan_directory(dir_path, args)
        except KeyboardInterrupt:
            print("\n" + warning("Batch scan interrupted by user."))
            sys.exit(130)
        sys.exit(0)

    # Validate image path is supplied
    if not args.image:
        banner()
        parser.print_help()
        print("\n" + error("Error: Please specify a file to scan, or use --dir for batch scanning."))
        sys.exit(1)

    image_path = args.image
    if not os.path.isfile(image_path):
        error(f"Error: Target file '{image_path}' not found or is not a file.")
        sys.exit(1)

    # Launch single-file scan
    try:
        scan_single(image_path, args)
    except KeyboardInterrupt:
        print("\n" + warning("Scan interrupted by user."))
        sys.exit(130)
    except Exception as e:
        error(f"Scan aborted due to critical error: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
