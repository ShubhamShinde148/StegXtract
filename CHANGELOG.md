# Changelog

## 2.2.0

### Fixed
- **Tool did not start without fpdf2.** `report/pdf_generator.py` subclassed `FPDF` at import time even when the import had failed, so every command (including `--version`) crashed. The module now imports without fpdf2 and only PDF generation reports the missing package.
- **Hundreds of fake flags.** LSB text was checked after stripping non-printable bytes, so random noise "passed" and a loose `word{...}` regex matched it. A clean photo produced 80+ critical findings. Flag detection is now shared (`utils/flags.py`), works on raw bytes, and accepts generic `word{...}` matches only when they look like a real flag.
- **False file signatures.** Two-byte magics (`BM`, `MZ`) and EXIF TIFF headers were reported as embedded files, polyglots and dual headers in normal photos. `core/signatures.py` validates each format's structure and skips thumbnails inside metadata.
- **Broken statistical detectors.** SPA estimated ~99% payload on every image, RS used a wrong formula, WS measured something unrelated, and F5 compared against an arbitrary "expected" zero ratio. RS (Fridrich-Goljan-Du), SPA (Dumitrescu-Wu-Wang), WS (Fridrich-Goljan / Ker) and a calibrated F5 estimate were re-implemented and checked on clean photos and photos with 15%, 30% and 100% LSB payloads.
- **External tool results never reached the findings or reports** (the scanner and both report generators read the wrong keys). Successful extractions/cracks are now reported, and recovered files are searched for flags.
- **Nuclear XOR never ran** (it read a key that did not exist). It now decodes the data appended after the image end, tries 2-4 byte repeating keys too, and ranks real text above printable noise.
- **Encoding detection never ran** (the strings module did not return strings). Caesar/ROT/Atbash output no longer produces 25 rotated copies of every flag.
- **Smart passwords were generated but never tried**, and read metadata keys that did not exist. They are now part of the steghide / outguess / openstego password list together with `wordlists/common.txt`, the built-in mini wordlist (deep/nuclear) and `-w`.
- `config/settings.yaml` was never loaded; `utils/wordlist.py` was never used.
- Progress counter was wrong for JPEGs; image-only steps ran (and failed) on WAV/MP4 files.
- PNG dimension recovery reported "Height fixed" results as not recovered; text-chunk, comment, URL, polyglot-format and entropy-zone keys were misread.
- Audio/video LSB "readable text" counted Unicode replacement characters as printable.
- Version numbers disagreed (CLI 2.1.0, pyproject 2.0.0, setup.py 1.0.0, web 2.0); `requirements.txt` lacked flask and pyyaml; `setup_kali.sh` used unquoted `>=` (a shell redirection).
- `.gitignore` ignored every `*.md` file.
- PDF: `multi_cell` left the cursor at the right edge ("Not enough horizontal space"); deprecated `ln=` calls are mapped to `new_x/new_y`.

### Security (Web UI)
- Binds to `127.0.0.1` by default; `--debug` is refused on non-local hosts (Werkzeug debugger = remote code execution).
- Upload names are sanitised (`secure_filename`), extensions, modes and formats are validated, nuclear mode is opt-in, and concurrent scans are limited.
- Reports download by scan ID only; the old `?path=` endpoint (prefix check only) is gone.
- Scan output (flags, strings, metadata) is inserted with `textContent`, so a crafted file cannot inject HTML/JS into the page.
- Carved archives are unpacked with a size budget (zip-bomb guard) and sanitised member names (no path traversal).

### Added
- Flags are de-duplicated across modules and listed first in the terminal, Markdown, PDF, JSON and Web UI, with every place they were found.
- Files hidden in LSB streams (ZIP, PNG, PDF, ...) are detected, saved and unpacked.
- Carved ZIP/GZIP/BZIP2 files are extracted and searched; weak ZIP passwords are tried.
- Tampered PNG dimensions are recovered (height, width, then both) and a fixed copy is written.
- Sliding chi-square cutoff detection, confirmed by SPA on both sides of the cutoff.
- `-f json` / `-f all`, `--flag-format PREFIX`, `--config FILE`; settings for timeouts, tool paths, password lists, archive extraction, file-size limit.
- `stegxtract-web` console script; version defined once in `utils/version.py`.
