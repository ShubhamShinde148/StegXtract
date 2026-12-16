#!/usr/bin/env python3
"""
StegXtract - Ultimate Steganography CTF Forensics Tool.
Main entry point for command-line execution.

Supports: PNG, JPEG, GIF, BMP, TIFF, WebP, WAV, MP3, FLAC, OGG, MP4, AVI
Platforms: Windows + Kali Linux
"""

import os
import sys
import platform
import argparse

# Add this directory to the path so the core/report/utils packages resolve
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils.version import __version__
from utils.config import load_config, cfg, loaded_sources
from utils.flags import register_prefixes
from utils.colors import banner, success, error, info, warning
from utils.platform_check import print_tool_status

SUPPORTED_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tiff", ".tif", ".webp",
    ".wav", ".mp3", ".flac", ".ogg", ".aac",
    ".mp4", ".avi", ".mkv", ".webm", ".mov",
}
REPORT_FORMATS = ["both", "md", "pdf", "json", "all"]
MODES = ["quick", "normal", "deep", "nuclear"]


def write_reports(results, file_path, output_dir, report_format):
    """Write the requested report formats. Returns {format: path}."""
    from report.md_generator import MarkdownReportGenerator
    from report.pdf_generator import PDFReportGenerator
    from report.json_generator import JSONReportGenerator

    wanted = {
        "both": ("md", "pdf"), "md": ("md",), "pdf": ("pdf",),
        "json": ("json",), "all": ("md", "pdf", "json"),
    }.get(report_format, ("md", "pdf"))
    paths = {}
    if "md" in wanted:
        paths["md"] = MarkdownReportGenerator(results, file_path, output_dir).generate()
        success(f"Markdown report: {paths['md']}")
    if "pdf" in wanted:
        try:
            paths["pdf"] = PDFReportGenerator(results, file_path, output_dir).generate()
            success(f"PDF report: {paths['pdf']}")
        except ImportError as e:
            error(f"PDF report skipped: {e}")
        except Exception as e:
            error(f"Failed to generate PDF report: {e}")
    if "json" in wanted:
        paths["json"] = JSONReportGenerator(results, file_path, output_dir).generate()
        success(f"JSON report: {paths['json']}")
    return paths


def scan_single(image_path, args):
    """Run a full scan on a single file and generate reports."""
    from core.scanner import StegXtractScanner

    scanner = StegXtractScanner(
        filepath=image_path,
        output_dir=args.output,
        mode=args.mode,
        wordlist=args.wordlist,
        no_visual=args.no_visual,
        no_external=args.no_external,
    )
    results = scanner.scan()
    write_reports(results, image_path, scanner.output_dir, args.format)

    print("-" * 75)
    total_findings = sum(scanner.findings_count.values())
    if scanner.flags:
        success(f"Scan complete: {len(scanner.flags)} flag(s) and {total_findings} finding(s). "
                f"See {scanner.output_dir}")
    elif total_findings > 0:
        success(f"Scan complete: {total_findings} finding(s). Review the reports in {scanner.output_dir}")
    else:
        success("Scan complete: no steganographic indicators found. Review the reports for details.")
    return scanner.findings_count, total_findings, list(scanner.flags)


def scan_directory(dir_path, args):
    """Scan all supported files in a directory recursively."""
    from core.scanner import FileTooLargeError

    banner()
    info(f"Batch scanning directory: {dir_path}")
    print("-" * 75)

    files = []
    for root, dirs, filenames in os.walk(dir_path):
        dirs[:] = [d for d in dirs if d not in ("output", "__pycache__", ".git", "uploads")]
        for fname in sorted(filenames):
            if os.path.splitext(fname)[1].lower() in SUPPORTED_EXTENSIONS:
                files.append(os.path.join(root, fname))

    if not files:
        error(f"No supported files found in: {dir_path}")
        return

    info(f"Found {len(files)} supported file(s)")
    print()

    # A shared -o would make every file overwrite the previous file's report.
    base_output = args.output
    summary = []
    for i, fpath in enumerate(files, 1):
        print(f"\n{'=' * 75}")
        info(f"[{i}/{len(files)}] Scanning: {os.path.basename(fpath)}")
        print(f"{'=' * 75}")
        if base_output:
            rel = os.path.splitext(os.path.relpath(fpath, dir_path))[0]
            args.output = os.path.join(base_output, rel)
        try:
            findings, total, flags = scan_single(fpath, args)
            summary.append({"file": os.path.basename(fpath), "findings": total, "flags": flags})
        except FileTooLargeError as e:
            warning(f"Skipped: {e}")
            summary.append({"file": os.path.basename(fpath), "findings": -1, "error": "skipped (too large)"})
        except Exception as e:
            error(f"Failed to scan {os.path.basename(fpath)}: {e}")
            summary.append({"file": os.path.basename(fpath), "findings": -1, "error": str(e)})
    args.output = base_output

    print(f"\n{'=' * 75}")
    print(f"  BATCH SCAN SUMMARY — {len(files)} file(s)")
    print(f"{'=' * 75}")
    for item in summary:
        if item["findings"] < 0:
            print(f"  ❌ {item['file']}: {item.get('error', 'Unknown error')}")
        elif item.get("flags"):
            print(f"  🚩 {item['file']}: {', '.join(item['flags'][:3])}")
        elif item["findings"] > 0:
            print(f"  🔴 {item['file']}: {item['findings']} finding(s)")
        else:
            print(f"  🟢 {item['file']}: CLEAN")
    print(f"{'=' * 75}")
    total_all = sum(max(s["findings"], 0) for s in summary)
    success(f"Batch complete! {total_all} total finding(s) across {len(files)} file(s).")


def build_parser():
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
  python stegxtract.py challenge.png --flag-format MYCTF   # Also detect MYCTF{...}
  python stegxtract.py challenge.png -f json           # Machine-readable report
  python stegxtract.py challenge.png --config my.yaml  # Custom settings file
  python stegxtract.py --tools                         # Show available tools
        """,
    )
    parser.add_argument("image", nargs="?", help="Path to the image/audio/video file to scan")
    parser.add_argument("-o", "--output", help="Custom output directory")
    parser.add_argument("-d", "--dir", help="Scan all supported files in a directory recursively")
    default_format = cfg("scan.default_format", "both")
    parser.add_argument("-f", "--format", choices=REPORT_FORMATS,
                        default=default_format if default_format in REPORT_FORMATS else "both",
                        help="Report format: both (md+pdf), md, pdf, json, all (default from settings: %(default)s)")
    default_mode = cfg("scan.default_mode", "normal")
    parser.add_argument("-m", "--mode", choices=MODES,
                        default=default_mode if default_mode in MODES else "normal",
                        help="Scan depth mode (default from settings: %(default)s)")
    parser.add_argument("-w", "--wordlist", help="Custom wordlist path for password brute-force")
    parser.add_argument("--flag-format", action="append", default=[], metavar="PREFIX",
                        help="Extra flag prefix to detect, e.g. MYCTF for MYCTF{...} (repeatable)")
    parser.add_argument("--config", metavar="FILE", help="Settings YAML to load on top of config/settings.yaml")
    parser.add_argument("--tools", action="store_true", help="Show availability of external CLI tools and exit")
    parser.add_argument("--no-visual", action="store_true",
                        default=not cfg("output.save_visual", True),
                        help="Skip generating bit plane/channel images (faster)")
    parser.add_argument("--no-external", action="store_true",
                        default=not cfg("tools.use_external", True),
                        help="Skip running external CLI tools")
    parser.add_argument("--deep", action="store_true", help="Shortcut for --mode deep (maximum analysis)")
    parser.add_argument("--quick", action="store_true", help="Shortcut for --mode quick (skip slow operations)")
    parser.add_argument("--nuclear", action="store_true",
                        help="Shortcut for --mode nuclear (XOR brute-force, every password list)")
    parser.add_argument("--version", action="version", version=f"StegXtract {__version__}")
    return parser


def main():
    # Load settings first: they provide the argparse defaults.
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--config")
    pre_args, _ = pre.parse_known_args()
    try:
        load_config(pre_args.config)
    except FileNotFoundError as e:
        error(str(e))
        sys.exit(1)

    parser = build_parser()
    args = parser.parse_args()

    if args.nuclear:
        args.mode = "nuclear"
    elif args.deep:
        args.mode = "deep"
    elif args.quick:
        args.mode = "quick"

    register_prefixes(list(cfg("scan.flag_prefixes", []) or []) + list(args.flag_format))

    if args.tools:
        banner()
        print(f"  StegXtract v{__version__} | Python {platform.python_version()} | "
              f"{platform.system()} {platform.release()}")
        sources = loaded_sources()
        print(f"  Settings: {', '.join(sources) if sources else 'built-in defaults'}")
        print()
        print_tool_status()
        sys.exit(0)

    if args.dir:
        if not os.path.isdir(args.dir):
            error(f"Error: Directory '{args.dir}' not found.")
            sys.exit(1)
        try:
            scan_directory(args.dir, args)
        except KeyboardInterrupt:
            print()
            warning("Batch scan interrupted by user.")
            sys.exit(130)
        sys.exit(0)

    if not args.image:
        banner()
        parser.print_help()
        print()
        error("Error: Please specify a file to scan, or use --dir for batch scanning.")
        sys.exit(1)

    if not os.path.isfile(args.image):
        error(f"Error: Target file '{args.image}' not found or is not a file.")
        sys.exit(1)

    from core.scanner import FileTooLargeError
    try:
        scan_single(args.image, args)
    except KeyboardInterrupt:
        print()
        warning("Scan interrupted by user.")
        sys.exit(130)
    except FileTooLargeError as e:
        error(str(e))
        sys.exit(1)
    except Exception as e:
        error(f"Scan aborted due to critical error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
