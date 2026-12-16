"""
Validated file-signature scanning shared by the file, hex and embedded analyzers.

Matching raw magic bytes alone produces many false positives: two-byte
magics such as ``BM`` or ``MZ`` occur by chance every ~64 KiB of compressed
data, and every EXIF block contains a TIFF header. Each signature here has
a structural validator, and where the format allows it an end finder, so
carved files get their exact size.
"""

import struct
import zlib
from typing import Callable, Dict, List, Optional, Tuple

Validator = Callable[[bytes, int], bool]
EndFinder = Callable[[bytes, int], Optional[int]]

_MAX_HITS_PER_TYPE = 50


def _u16le(d: bytes, i: int) -> int:
    return struct.unpack_from("<H", d, i)[0]


def _u32le(d: bytes, i: int) -> int:
    return struct.unpack_from("<I", d, i)[0]


def _u32be(d: bytes, i: int) -> int:
    return struct.unpack_from(">I", d, i)[0]


# --------------------------------------------------------------------------- #
#  Validators and end finders                                                  #
# --------------------------------------------------------------------------- #

def _png_ok(d: bytes, i: int) -> bool:
    return d[i + 8:i + 16] == b"\x00\x00\x00\x0dIHDR"


def _png_end(d: bytes, i: int) -> Optional[int]:
    pos = i + 8
    n = len(d)
    for _ in range(100000):
        if pos + 12 > n:
            return None
        length = _u32be(d, pos)
        ctype = d[pos + 4:pos + 8]
        if not ctype.isalpha():
            return None
        pos += 12 + length
        if ctype == b"IEND":
            return pos if pos <= n else None
    return None


_JPEG_SECOND = set(range(0xE0, 0xF0)) | {0xDB, 0xC0, 0xC2, 0xC4, 0xFE, 0xDD}


def _jpeg_ok(d: bytes, i: int) -> bool:
    if i + 6 > len(d) or d[i + 3] not in _JPEG_SECOND:
        return False
    seg_len = struct.unpack_from(">H", d, i + 4)[0]
    nxt = i + 4 + seg_len
    return seg_len >= 2 and nxt < len(d) and d[nxt] == 0xFF


def _jpeg_segments(d: bytes, i: int) -> Tuple[List[Tuple[int, int, int]], Optional[int]]:
    """Walk JPEG header segments. Returns ([(marker, start, end)], sos_offset)."""
    segs = []
    pos = i + 2
    n = len(d)
    while pos + 4 <= n:
        if d[pos] != 0xFF:
            return segs, None
        marker = d[pos + 1]
        if marker == 0xFF:  # fill byte
            pos += 1
            continue
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        seg_len = struct.unpack_from(">H", d, pos + 2)[0]
        if seg_len < 2:
            return segs, None
        segs.append((marker, pos, pos + 2 + seg_len))
        if marker == 0xDA:
            return segs, pos
        pos += 2 + seg_len
    return segs, None


def _jpeg_end(d: bytes, i: int) -> Optional[int]:
    _, sos = _jpeg_segments(d, i)
    if sos is None:
        return None
    eoi = d.find(b"\xff\xd9", sos)
    return eoi + 2 if eoi != -1 else None


def _gif_ok(d: bytes, i: int) -> bool:
    if i + 13 > len(d):
        return False
    w, h = _u16le(d, i + 6), _u16le(d, i + 8)
    return 0 < w <= 16384 and 0 < h <= 16384


def _gif_end(d: bytes, i: int) -> Optional[int]:
    n = len(d)
    pos = i + 13
    flags = d[i + 10]
    if flags & 0x80:
        pos += 3 * (2 ** ((flags & 0x07) + 1))

    def skip_sub_blocks(p: int) -> Optional[int]:
        while p < n:
            size = d[p]
            p += 1
            if size == 0:
                return p
            p += size
        return None

    for _ in range(200000):
        if pos >= n:
            return None
        b = d[pos]
        if b == 0x3B:
            return pos + 1
        if b == 0x21:
            nxt = skip_sub_blocks(pos + 2)
        elif b == 0x2C:
            if pos + 10 > n:
                return None
            lflags = d[pos + 9]
            p = pos + 10
            if lflags & 0x80:
                p += 3 * (2 ** ((lflags & 0x07) + 1))
            nxt = skip_sub_blocks(p + 1)  # +1 skips LZW minimum code size
        else:
            return None
        if nxt is None:
            return None
        pos = nxt
    return None


def _bmp_ok(d: bytes, i: int) -> bool:
    if i + 18 > len(d):
        return False
    size = _u32le(d, i + 2)
    reserved = _u32le(d, i + 6)
    off = _u32le(d, i + 10)
    dib = _u32le(d, i + 14)
    return (reserved == 0 and 26 <= size <= len(d) - i and 26 <= off < size
            and dib in (12, 40, 52, 56, 64, 108, 124))


def _bmp_end(d: bytes, i: int) -> Optional[int]:
    return i + _u32le(d, i + 2)


def _tiff_ok(d: bytes, i: int) -> bool:
    if i + 10 > len(d):
        return False
    le = d[i:i + 2] == b"II"
    ifd = (_u32le(d, i + 4) if le else _u32be(d, i + 4))
    if ifd < 8 or i + ifd + 2 > len(d):
        return False
    count = (_u16le(d, i + ifd) if le else struct.unpack_from(">H", d, i + ifd)[0])
    return 1 <= count <= 500


def _zip_ok(d: bytes, i: int) -> bool:
    if i + 30 > len(d):
        return False
    version = _u16le(d, i + 4)
    name_len = _u16le(d, i + 26)
    if version > 100 or not (1 <= name_len <= 1024) or i + 30 + name_len > len(d):
        return False
    name = d[i + 30:i + 30 + name_len]
    return all(32 <= c < 127 or c >= 0x80 for c in name)


def _zip_end(d: bytes, i: int) -> Optional[int]:
    eocd = d.find(b"PK\x05\x06", i)
    if eocd == -1 or eocd + 22 > len(d):
        return None
    comment_len = _u16le(d, eocd + 20)
    return min(eocd + 22 + comment_len, len(d))


def _7z_end(d: bytes, i: int) -> Optional[int]:
    if i + 32 > len(d):
        return None
    next_off, next_size = struct.unpack_from("<QQ", d, i + 12)
    end = i + 32 + next_off + next_size
    return end if end <= len(d) else None


def _gzip_ok(d: bytes, i: int) -> bool:
    if i + 10 > len(d):
        return False
    flg, xfl, os_byte = d[i + 3], d[i + 8], d[i + 9]
    return (flg & 0xE0) == 0 and xfl in (0, 2, 4) and (os_byte <= 13 or os_byte == 255)


def _gzip_end(d: bytes, i: int) -> Optional[int]:
    chunk = d[i:i + 64 * 1024 * 1024]
    try:
        dec = zlib.decompressobj(wbits=31)
        dec.decompress(chunk, 1)  # output capped; input kept in unconsumed_tail
        rounds = 0
        while dec.unconsumed_tail and not dec.eof and rounds < 200:
            dec.decompress(dec.unconsumed_tail, 1024 * 1024)
            rounds += 1
        if dec.eof:
            return i + len(chunk) - len(dec.unused_data)
    except zlib.error:
        return None
    return None


def _bz2_ok(d: bytes, i: int) -> bool:
    return (i + 10 <= len(d) and 0x31 <= d[i + 3] <= 0x39
            and d[i + 4:i + 10] in (b"1AY&SY", b"\x17rE8P\x90"))


def _pdf_ok(d: bytes, i: int) -> bool:
    return d[i + 5:i + 6] in (b"1", b"2") and d[i + 6:i + 7] == b"."


def _pdf_end(d: bytes, i: int) -> Optional[int]:
    eof = d.rfind(b"%%EOF")
    if eof < i:
        return None
    end = eof + 5
    while end < len(d) and d[end] in (0x0A, 0x0D):
        end += 1
    return end


def _elf_ok(d: bytes, i: int) -> bool:
    return i + 7 <= len(d) and d[i + 4] in (1, 2) and d[i + 5] in (1, 2) and d[i + 6] == 1


def _pe_ok(d: bytes, i: int) -> bool:
    if i + 0x40 > len(d):
        return False
    lfanew = _u32le(d, i + 0x3C)
    return 0x40 <= lfanew <= 4096 and d[i + lfanew:i + lfanew + 4] == b"PE\x00\x00"


def _sqlite_end(d: bytes, i: int) -> Optional[int]:
    if i + 32 > len(d):
        return None
    page = struct.unpack_from(">H", d, i + 16)[0]
    page = 65536 if page == 1 else page
    count = _u32be(d, i + 28)
    end = i + page * count
    return end if count and end <= len(d) else None


def _riff_kind(d: bytes, i: int) -> Optional[str]:
    kind = d[i + 8:i + 12]
    return {b"WAVE": "WAV Audio", b"AVI ": "AVI Video", b"WEBP": "WebP Image"}.get(kind)


def _riff_ok(d: bytes, i: int) -> bool:
    return i + 12 <= len(d) and _riff_kind(d, i) is not None


def _riff_end(d: bytes, i: int) -> Optional[int]:
    end = i + 8 + _u32le(d, i + 4)
    return end if end <= len(d) else None


def _always(_d: bytes, _i: int) -> bool:
    return True


# name, magic, extension, validator, end finder
SIGNATURES: List[Tuple[str, bytes, str, Validator, Optional[EndFinder]]] = [
    ("PNG Image", b"\x89PNG\r\n\x1a\n", ".png", _png_ok, _png_end),
    ("JPEG Image", b"\xff\xd8\xff", ".jpg", _jpeg_ok, _jpeg_end),
    ("GIF Image", b"GIF87a", ".gif", _gif_ok, _gif_end),
    ("GIF Image", b"GIF89a", ".gif", _gif_ok, _gif_end),
    ("BMP Image", b"BM", ".bmp", _bmp_ok, _bmp_end),
    ("TIFF Image", b"II*\x00", ".tiff", _tiff_ok, None),
    ("TIFF Image", b"MM\x00*", ".tiff", _tiff_ok, None),
    ("ZIP Archive", b"PK\x03\x04", ".zip", _zip_ok, _zip_end),
    ("RAR Archive", b"Rar!\x1a\x07\x00", ".rar", _always, None),
    ("RAR5 Archive", b"Rar!\x1a\x07\x01\x00", ".rar", _always, None),
    ("7z Archive", b"7z\xbc\xaf\x27\x1c\x00", ".7z", _always, _7z_end),
    ("GZIP Archive", b"\x1f\x8b\x08", ".gz", _gzip_ok, _gzip_end),
    ("BZIP2 Archive", b"BZh", ".bz2", _bz2_ok, None),
    ("PDF Document", b"%PDF-", ".pdf", _pdf_ok, _pdf_end),
    ("ELF Executable", b"\x7fELF", ".elf", _elf_ok, None),
    ("PE Executable", b"MZ", ".exe", _pe_ok, None),
    ("SQLite Database", b"SQLite format 3\x00", ".db", _always, _sqlite_end),
    ("RIFF Container", b"RIFF", ".riff", _riff_ok, _riff_end),
    ("OGG Media", b"OggS\x00", ".ogg", _always, None),
    ("FLAC Audio", b"fLaC\x00\x00\x00\x22", ".flac", _always, None),
    ("7z/XZ Archive", b"\xfd7zXZ\x00", ".xz", _always, None),
]

_RIFF_EXT = {"WAV Audio": ".wav", "AVI Video": ".avi", "WebP Image": ".webp"}

# Types that legitimately live inside image metadata (EXIF thumbnails, TIFF headers).
_METADATA_TYPES = {"JPEG Image", "TIFF Image"}


def metadata_ranges(data: bytes) -> List[Tuple[int, int]]:
    """Byte ranges of host metadata where thumbnails/TIFF headers are normal."""
    ranges: List[Tuple[int, int]] = []
    if data[:3] == b"\xff\xd8\xff":
        segs, _ = _jpeg_segments(data, 0)
        for marker, start, end in segs:
            if 0xE0 <= marker <= 0xEF:
                ranges.append((start, end))
    elif data[:8] == b"\x89PNG\r\n\x1a\n":
        pos = 8
        while pos + 12 <= len(data):
            length = _u32be(data, pos)
            ctype = data[pos + 4:pos + 8]
            if ctype in (b"eXIf", b"iCCP", b"zTXt", b"iTXt"):
                ranges.append((pos, pos + 12 + length))
            pos += 12 + length
            if ctype == b"IEND":
                break
    elif data[:4] in (b"II*\x00", b"MM\x00*"):
        ranges.append((0, len(data)))  # TIFF files contain thumbnails by design
    return ranges


def scan(data: bytes, include_offset0: bool = False) -> List[Dict]:
    """Return validated embedded signatures sorted by offset.

    Each hit: ``{name, offset, extension, signature_hex, end, size}``.
    ``end``/``size`` are ``None`` when the format has no reliable end marker.
    Hits inside another hit's known extent (e.g. ZIP members, a PNG's own
    chunks) and thumbnails inside host metadata are dropped.
    """
    meta = metadata_ranges(data)
    hits: List[Dict] = []
    for name, magic, ext, ok, end_fn in SIGNATURES:
        start = 0 if include_offset0 else 1
        count = 0
        while count < _MAX_HITS_PER_TYPE:
            idx = data.find(magic, start)
            if idx == -1:
                break
            start = idx + 1
            try:
                if not ok(data, idx):
                    continue
            except (struct.error, IndexError):
                continue
            real_name, real_ext = name, ext
            if name == "RIFF Container":
                real_name = _riff_kind(data, idx) or name
                real_ext = _RIFF_EXT.get(real_name, ext)
            if real_name in _METADATA_TYPES and any(s <= idx < e for s, e in meta):
                continue
            end = None
            if end_fn is not None:
                try:
                    end = end_fn(data, idx)
                except (struct.error, IndexError, ValueError):
                    end = None
            hits.append({
                "name": real_name,
                "offset": idx,
                "extension": real_ext,
                "signature_hex": magic.hex(),
                "end": end,
                "size": (end - idx) if end else None,
            })
            count += 1

    hits.sort(key=lambda h: h["offset"])
    # Drop hits nested inside an earlier hit with a known extent.
    result: List[Dict] = []
    for h in hits:
        if any(p["end"] and p["offset"] < h["offset"] < p["end"] for p in result):
            continue
        result.append(h)
    return result


def host_extent(data: bytes) -> Optional[int]:
    """Logical end of the host file at offset 0 if its format has one."""
    for name, magic, _ext, ok, end_fn in SIGNATURES:
        if data.startswith(magic) and end_fn is not None:
            try:
                if ok(data, 0):
                    return end_fn(data, 0)
            except (struct.error, IndexError, ValueError):
                return None
    return None
