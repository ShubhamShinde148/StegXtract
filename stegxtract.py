#!/usr/bin/env python3
"""
StegXtract - Ultimate Steganography CTF Forensics Tool.
Main entry point for command-line execution.

Supports: PNG, JPEG, GIF, BMP, TIFF, WebP, WAV, MP3, FLAC, OGG
Platforms: Windows + Kali Linux
"""

import os
import sys
import platform
import argparse

# Add parent directory to path for modules
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.scanner import StegXtractScanner
from report.md_generator import MarkdownReportGenerator
from report.pdf_generator import PDFReportGenerator
from utils.colors import banner, success, error, info, warning
from utils.platform_check import get_available_tools, print_tool_status

__version__ = "2.0.0"


def main():
    parser = argparse.ArgumentParser(
        description="StegXtract 🔍 — Ultimate Steganography CTF Forensics Toolkit (Windows + Linux)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python stegxtract.py challenge.png                  # Full scan with MD+PDF report
  python stegxtract.py challenge.png --deep            # Deep scan (max analysis)
  python stegxtract.py challenge.png --quick           # Quick scan (skip slow ops)
  python stegxtract.py secret.wav                      # Audio stego analysis (spectrogram/DTMF/Morse)
  python stegxtract.py challenge.png -w rockyou.txt    # With custom wordlist
  python stegxtract.py challenge.png --no-external     # Skip external CLI tools
  python stegxtract.py --tools                         # Show available tools
        """,
    )
    parser.add_argument("image", nargs="?", help="Path to the image/audio file to scan")
    parser.add_argument("-o", "--output", help="Custom output directory")
    parser.add_argument(
        "-f", "--format",
        choices=["both", "md", "pdf"],
        default="both",
        help="Report format (default: both)",
    )
    parser.add_argument(
        "-m", "--mode",
        choices=["quick", "normal", "deep"],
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
        "--version",
        action="version",
        version=f"StegXtract {__version__}",
    )

    args = parser.parse_args()

    # Handle --deep / --quick shortcuts
    if args.deep:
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

    # Validate image path is supplied
    if not args.image:
        banner()
        parser.print_help()
        print("\n" + error("Error: Please specify the image file path to scan."))
        sys.exit(1)

    image_path = args.image
    if not os.path.isfile(image_path):
        error(f"Error: Target file '{image_path}' not found or is not a file.")
        sys.exit(1)

    # Launch scanning orchestrator
    try:
        scanner = StegXtractScanner(
            filepath=image_path,
            output_dir=args.output,
            mode=args.mode,
            wordlist=args.wordlist,
            no_visual=args.no_visual,
            no_external=args.no_external,
        )
        results = scanner.scan()

        # Determine output format and call generator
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
