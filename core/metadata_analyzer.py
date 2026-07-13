"""
Metadata Analyzer for StegXtract.

Professional-grade metadata extraction and forensic analysis module.
Extracts EXIF, GPS, XMP, IPTC, ICC profiles, thumbnails, and comments.
Performs integrity checks, timeline analysis, and entropy analysis to
detect steganographic payloads or evidence of metadata tampering.
"""

import io
import logging
import math
import os
import re
import struct
from collections import OrderedDict
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS

logger = logging.getLogger("StegXtract.metadata")

# ---------------------------------------------------------------------------
# IPTC dataset-name lookup (record 2 only — the "application record")
# ---------------------------------------------------------------------------
IPTC_TAGS: Dict[int, str] = {
    0: "RecordVersion", 3: "ObjectTypeReference", 4: "ObjectAttributeReference",
    5: "ObjectName", 7: "EditStatus", 8: "EditorialUpdate", 10: "Urgency",
    12: "SubjectReference", 15: "Category", 20: "SupplementalCategory",
    22: "FixtureIdentifier", 25: "Keywords", 26: "ContentLocationCode",
    27: "ContentLocationName", 30: "ReleaseDate", 35: "ReleaseTime",
    37: "ExpirationDate", 38: "ExpirationTime", 40: "SpecialInstructions",
    45: "ReferenceService", 47: "ReferenceDate", 50: "ReferenceNumber",
    55: "DateCreated", 60: "TimeCreated", 62: "DigitalCreationDate",
    63: "DigitalCreationTime", 65: "OriginatingProgram", 70: "ProgramVersion",
    75: "ObjectCycle", 80: "By-line", 85: "By-lineTitle", 90: "City",
    92: "Sub-location", 95: "Province-State", 100: "CountryCode",
    101: "Country", 103: "OriginalTransmissionReference", 105: "Headline",
    110: "Credit", 115: "Source", 116: "CopyrightNotice", 118: "Contact",
    120: "Caption-Abstract", 122: "Writer-Editor", 130: "ImageType",
    131: "ImageOrientation", 135: "LanguageIdentifier",
}

# Known tamper-indicative software names
SUSPICIOUS_SOFTWARE: List[str] = [
    "gimp", "photoshop", "paint.net", "affinity", "pixlr",
    "snapseed", "lightroom", "capture one", "darktable",
    "imagemagick", "exiftool", "jhead", "hex",
]

# ICC profile class codes  →  human labels
ICC_PROFILE_CLASSES: Dict[bytes, str] = {
    b"scnr": "Input (Scanner)", b"mntr": "Display (Monitor)",
    b"prtr": "Output (Printer)", b"link": "DeviceLink",
    b"spac": "ColorSpace Conversion", b"abst": "Abstract",
    b"nmcl": "NamedColor",
}

ICC_RENDERING_INTENTS: Dict[int, str] = {
    0: "Perceptual", 1: "Media-Relative Colorimetric",
    2: "Saturation", 3: "ICC-Absolute Colorimetric",
}


def _shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy of a byte sequence (bits per byte)."""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    length = len(data)
    entropy = 0.0
    for count in freq:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return entropy


def _str_entropy(text: str) -> float:
    """Shannon entropy of a UTF-8 encoded string."""
    return _shannon_entropy(text.encode("utf-8", errors="replace"))


class MetadataAnalyzer:
    """Extracts and forensically analyzes image metadata."""

    def __init__(self, filepath: str, output_dir: Optional[str] = None) -> None:
        self.filepath: str = filepath
        self.output_dir: str = output_dir or "output"
        os.makedirs(self.output_dir, exist_ok=True)

        # Read file data ONCE and share the buffer across all methods
        with open(self.filepath, "rb") as fh:
            self._data: bytes = fh.read()

    # ------------------------------------------------------------------
    # EXIF extraction
    # ------------------------------------------------------------------
    def extract_exif(self) -> Dict[str, Any]:
        """Extract EXIF metadata, including decoded GPS coordinates."""
        try:
            with Image.open(io.BytesIO(self._data)) as img:
                exif_data = img.getexif()
                if not exif_data:
                    return {"status": "No EXIF data found"}

                exif: Dict[str, Any] = {}
                for tag_id in exif_data:
                    tag = TAGS.get(tag_id, f"Tag_{tag_id}")
                    value = exif_data.get(tag_id)
                    if isinstance(value, bytes):
                        try:
                            value = value.decode(errors="replace")
                        except Exception:
                            value = value.hex()
                    exif[str(tag)] = value

                # --- GPS sub-IFD ---
                gps_info: Dict[str, Any] = {}
                try:
                    if hasattr(img, "_getexif"):
                        raw_exif = img._getexif()
                        if raw_exif:
                            for tag, value in raw_exif.items():
                                decoded = TAGS.get(tag, tag)
                                if decoded == "GPSInfo":
                                    for t in value:
                                        sub_tag = GPSTAGS.get(t, t)
                                        gps_info[str(sub_tag)] = value[t]
                except Exception as e:
                    logger.warning("GPS extraction failed: %s", e)

        except Exception as e:
            return {"error": f"Failed to open image for EXIF: {e}"}

        # Decode GPS coordinates
        formatted_gps = self._format_gps(gps_info)

        return {
            "exif": exif,
            "gps_raw": {str(k): str(v) for k, v in gps_info.items()},
            "gps": formatted_gps,
        }

    @staticmethod
    def _format_gps(gps_info: Dict[str, Any]) -> Dict[str, Any]:
        """Convert raw GPS EXIF tags to decimal coordinates."""
        if not gps_info:
            return {}
        try:
            lat_ref = gps_info.get("GPSLatitudeRef")
            lat = gps_info.get("GPSLatitude")
            lon_ref = gps_info.get("GPSLongitudeRef")
            lon = gps_info.get("GPSLongitude")

            if lat and lon and lat_ref and lon_ref:
                def _to_deg(value: Any) -> float:
                    d, m, s = float(value[0]), float(value[1]), float(value[2])
                    return d + (m / 60.0) + (s / 3600.0)

                latitude = _to_deg(lat)
                if lat_ref != "N":
                    latitude = -latitude

                longitude = _to_deg(lon)
                if lon_ref != "E":
                    longitude = -longitude

                return {
                    "latitude": latitude,
                    "longitude": longitude,
                    "google_maps_link": f"https://www.google.com/maps?q={latitude},{longitude}",
                }
        except Exception as e:
            logger.warning("GPS coordinate formatting failed: %s", e)
            return {"error": f"Failed to format GPS: {e}"}
        return {}

    # ------------------------------------------------------------------
    # XMP extraction  — structured key-value parse, not raw XML dump
    # ------------------------------------------------------------------
    def extract_xmp(self) -> Dict[str, Any]:
        """Extract and parse XMP data into structured key-value pairs."""
        xmp_segments: List[str] = []
        start_idx = 0
        while True:
            idx = self._data.find(b"<x:xmpmeta", start_idx)
            if idx == -1:
                break
            end_idx = self._data.find(b"</x:xmpmeta>", idx)
            if end_idx == -1:
                break
            chunk = self._data[idx : end_idx + len(b"</x:xmpmeta>")]
            try:
                xmp_segments.append(chunk.decode("utf-8", errors="replace"))
            except Exception:
                xmp_segments.append(chunk.hex())
            start_idx = end_idx + 1

        if not xmp_segments:
            return {"status": "No XMP data found"}

        # Parse XML segments into key-value pairs
        parsed: Dict[str, str] = OrderedDict()
        for segment in xmp_segments:
            # Extract simple attributes:  ns:Tag="value"
            for match in re.finditer(
                r'(\w+:\w+)\s*=\s*"([^"]*)"', segment
            ):
                key, val = match.group(1), match.group(2)
                if key.startswith("xmlns:") or key in ("x:xmptk",):
                    continue  # skip namespace declarations
                parsed[key] = val

            # Extract element text:  <ns:Tag>value</ns:Tag>
            for match in re.finditer(
                r"<(\w+:\w+)>([^<]+)</\1>", segment
            ):
                parsed[match.group(1)] = match.group(2).strip()

            # Extract rdf:li items grouped by parent tag
            for bag_match in re.finditer(
                r"<(\w+:\w+)>\s*<rdf:(?:Bag|Seq|Alt)>(.*?)</rdf:(?:Bag|Seq|Alt)>\s*</\1>",
                segment,
                re.DOTALL,
            ):
                parent_tag = bag_match.group(1)
                items = re.findall(r"<rdf:li[^>]*>([^<]+)</rdf:li>", bag_match.group(2))
                if items:
                    parsed[parent_tag] = "; ".join(items)

        return {
            "xmp_segments": xmp_segments,
            "xmp_parsed": dict(parsed),
        }

    # ------------------------------------------------------------------
    # IPTC extraction  — with extended-length support (bit 15 flag)
    # ------------------------------------------------------------------
    def extract_iptc(self) -> Dict[str, Any]:
        """Extract IPTC-IIM records with extended length support."""
        iptc_records: List[Dict[str, Any]] = []
        idx = 0
        content = self._data
        content_len = len(content)

        while True:
            idx = content.find(b"\x1c\x02", idx)
            if idx == -1:
                break
            if idx + 5 > content_len:
                break

            record_type = content[idx + 2]
            raw_len = int.from_bytes(content[idx + 3 : idx + 5], byteorder="big")

            # Extended length: if bit 15 is set, the lower 15 bits give the
            # number of *subsequent* bytes that encode the real length.
            if raw_len & 0x8000:
                len_of_length = raw_len & 0x7FFF
                if idx + 5 + len_of_length > content_len:
                    idx += 2
                    continue
                record_len = int.from_bytes(
                    content[idx + 5 : idx + 5 + len_of_length], byteorder="big"
                )
                data_start = idx + 5 + len_of_length
            else:
                record_len = raw_len
                data_start = idx + 5

            if data_start + record_len > content_len:
                idx += 2
                continue

            data = content[data_start : data_start + record_len]
            try:
                decoded_data = data.decode("utf-8", errors="replace")
            except Exception:
                decoded_data = data.hex()

            tag_name = IPTC_TAGS.get(record_type, f"Unknown_{record_type}")
            iptc_records.append(
                {
                    "tag": record_type,
                    "tag_name": tag_name,
                    "type": record_type,  # backward compat
                    "length": record_len,
                    "data": decoded_data,
                }
            )
            idx = data_start + record_len

        if not iptc_records:
            return {"status": "No IPTC data found"}
        return {"iptc_records": iptc_records}

    # ------------------------------------------------------------------
    # ICC profile parsing
    # ------------------------------------------------------------------
    def extract_icc_profile(self) -> Dict[str, Any]:
        """Extract and parse ICC profile details."""
        try:
            with Image.open(io.BytesIO(self._data)) as img:
                icc = img.info.get("icc_profile")
        except Exception as e:
            return {"error": f"Failed to open image for ICC: {e}"}

        if not icc:
            return {"status": "No ICC profile found"}

        result: Dict[str, Any] = {
            "profile_bytes_length": len(icc),
            "profile_preview_hex": icc[:128].hex(),
        }

        # Parse ICC header (128 bytes minimum)
        if len(icc) >= 128:
            try:
                # Bytes 12-15: profile/device class
                profile_class_raw = icc[12:16]
                result["profile_class_raw"] = profile_class_raw.decode("ascii", errors="replace")
                result["profile_class"] = ICC_PROFILE_CLASSES.get(
                    profile_class_raw, f"Unknown ({profile_class_raw.hex()})"
                )

                # Bytes 16-19: color space of data
                color_space = icc[16:20].decode("ascii", errors="replace").strip()
                result["color_space"] = color_space

                # Bytes 20-23: profile connection space (PCS)
                pcs = icc[20:24].decode("ascii", errors="replace").strip()
                result["pcs"] = pcs

                # Bytes 64-67: rendering intent
                rendering_intent = int.from_bytes(icc[64:68], byteorder="big")
                result["rendering_intent"] = ICC_RENDERING_INTENTS.get(
                    rendering_intent, f"Unknown ({rendering_intent})"
                )

                # Bytes 48-51: device manufacturer
                manufacturer = icc[48:52].decode("ascii", errors="replace").strip()
                if manufacturer and manufacturer != "\x00\x00\x00\x00":
                    result["device_manufacturer"] = manufacturer

                # Bytes 52-55: device model
                model = icc[52:56].decode("ascii", errors="replace").strip()
                if model and model != "\x00\x00\x00\x00":
                    result["device_model"] = model

                # Profile description tag — search the tag table
                result["description"] = self._icc_get_text_tag(icc, b"desc")

            except Exception as e:
                logger.warning("ICC header parse error: %s", e)

        return result

    @staticmethod
    def _icc_get_text_tag(icc: bytes, sig: bytes) -> Optional[str]:
        """Read a text-type tag from ICC profile data."""
        if len(icc) < 132:
            return None
        try:
            tag_count = int.from_bytes(icc[128:132], byteorder="big")
            offset = 132
            for _ in range(tag_count):
                if offset + 12 > len(icc):
                    break
                tag_sig = icc[offset : offset + 4]
                tag_offset = int.from_bytes(icc[offset + 4 : offset + 8], byteorder="big")
                tag_size = int.from_bytes(icc[offset + 8 : offset + 12], byteorder="big")
                if tag_sig == sig and tag_offset + tag_size <= len(icc):
                    tag_data = icc[tag_offset : tag_offset + tag_size]
                    # Type signature is first 4 bytes of tag data
                    type_sig = tag_data[:4]
                    if type_sig == b"desc" and len(tag_data) > 12:
                        str_len = int.from_bytes(tag_data[8:12], byteorder="big")
                        return tag_data[12 : 12 + str_len].decode(
                            "ascii", errors="replace"
                        ).rstrip("\x00")
                    elif type_sig == b"mluc" and len(tag_data) > 28:
                        # Multi-localized Unicode
                        str_offset = int.from_bytes(tag_data[20:24], byteorder="big")
                        str_length = int.from_bytes(tag_data[24:28], byteorder="big")
                        raw = tag_data[str_offset : str_offset + str_length]
                        return raw.decode("utf-16-be", errors="replace").rstrip("\x00")
                offset += 12
        except Exception:
            pass
        return None

    # ------------------------------------------------------------------
    # Thumbnail extraction — correct APP1-relative offset
    # ------------------------------------------------------------------
    def _find_app1_tiff_header_offset(self) -> Optional[int]:
        """Locate the TIFF header inside the JPEG APP1 (Exif) segment.

        JPEG APP1 structure:
          FF E1  <2-byte length>  "Exif\\x00\\x00"  <TIFF header starts here>

        Tags 513/514 store offsets relative to this TIFF header position.
        """
        idx = 0
        data = self._data
        data_len = len(data)

        # Must start with SOI (FF D8)
        if data_len < 2 or data[:2] != b"\xff\xd8":
            return None

        idx = 2
        while idx < data_len - 1:
            if data[idx] != 0xFF:
                idx += 1
                continue
            marker = data[idx + 1]
            if marker == 0xE1:  # APP1
                if idx + 4 > data_len:
                    return None
                seg_length = int.from_bytes(data[idx + 2 : idx + 4], byteorder="big")
                # Check for "Exif\x00\x00"
                exif_header_pos = idx + 4
                if (
                    exif_header_pos + 6 <= data_len
                    and data[exif_header_pos : exif_header_pos + 6] == b"Exif\x00\x00"
                ):
                    # TIFF header starts right after "Exif\x00\x00"
                    return exif_header_pos + 6
                # Some APP1 segments are XMP, skip those
                idx += 2 + seg_length
                continue
            elif marker == 0xDA:  # SOS — stop searching
                break
            elif 0xE0 <= marker <= 0xEF or marker == 0xFE:
                # Other APP / COM segments — skip
                if idx + 4 > data_len:
                    break
                seg_length = int.from_bytes(data[idx + 2 : idx + 4], byteorder="big")
                idx += 2 + seg_length
            else:
                idx += 2
        return None

    def extract_thumbnail(self) -> Dict[str, Any]:
        """Extract embedded EXIF thumbnail with correct offset handling.

        Tags 513 (JPEGInterchangeFormat) and 514 (JPEGInterchangeFormatLength)
        store the offset **relative to the TIFF header inside APP1**, not from
        file offset 0.  This method finds the TIFF header first.
        """
        try:
            with Image.open(io.BytesIO(self._data)) as img:
                if not hasattr(img, "_getexif"):
                    return {"status": "No thumbnail found"}
                exif = img._getexif()
                if not exif:
                    return {"status": "No thumbnail found"}

                offset = exif.get(513)  # JPEGInterchangeFormat
                length = exif.get(514)  # JPEGInterchangeFormatLength

                if not offset or not length:
                    return {"status": "No thumbnail found"}

        except Exception as e:
            return {"error": f"Failed to extract thumbnail: {e}"}

        # Compute real file offset = TIFF header position + tag-513 value
        tiff_base = self._find_app1_tiff_header_offset()
        if tiff_base is not None:
            real_offset = tiff_base + offset
        else:
            # Fallback for non-JPEG or unusual layouts — use raw value
            real_offset = offset
            logger.warning(
                "Could not find APP1 TIFF header; using raw thumbnail offset %d",
                offset,
            )

        if real_offset + length > len(self._data):
            return {"error": "Thumbnail offset/length exceeds file size"}

        thumb_data = self._data[real_offset : real_offset + length]

        # Validate that extracted data looks like JPEG
        if len(thumb_data) < 2 or thumb_data[:2] != b"\xff\xd8":
            return {"error": "Extracted thumbnail data is not valid JPEG"}

        # Save thumbnail
        thumb_name = f"extracted_thumb_{os.path.basename(self.filepath)}"
        thumb_path = os.path.join(self.output_dir, thumb_name)
        with open(thumb_path, "wb") as f_out:
            f_out.write(thumb_data)

        result: Dict[str, Any] = {
            "status": "Thumbnail extracted",
            "size_bytes": len(thumb_data),
            "saved_path": thumb_path,
        }

        # --- Thumbnail vs main image comparison ---
        result.update(self._compare_thumbnail(thumb_data))

        return result

    def _compare_thumbnail(self, thumb_data: bytes) -> Dict[str, Any]:
        """Compare thumbnail to main image for dimension/content mismatches."""
        comparison: Dict[str, Any] = {}
        try:
            with Image.open(io.BytesIO(self._data)) as main_img:
                main_size = main_img.size
                main_mode = main_img.mode

            with Image.open(io.BytesIO(thumb_data)) as thumb_img:
                thumb_size = thumb_img.size
                thumb_mode = thumb_img.mode

            comparison["main_dimensions"] = f"{main_size[0]}x{main_size[1]}"
            comparison["thumbnail_dimensions"] = f"{thumb_size[0]}x{thumb_size[1]}"

            # Aspect ratio comparison
            main_aspect = main_size[0] / max(main_size[1], 1)
            thumb_aspect = thumb_size[0] / max(thumb_size[1], 1)
            aspect_diff = abs(main_aspect - thumb_aspect)
            comparison["aspect_ratio_diff"] = round(aspect_diff, 4)

            mismatches: List[str] = []
            if aspect_diff > 0.1:
                mismatches.append(
                    f"Aspect ratio mismatch (main={main_aspect:.3f}, thumb={thumb_aspect:.3f})"
                )
            if main_mode != thumb_mode:
                mismatches.append(
                    f"Color mode mismatch (main={main_mode}, thumb={thumb_mode})"
                )

            # Content comparison: resize main to thumbnail dims and compare
            try:
                import numpy as np

                with Image.open(io.BytesIO(self._data)) as main_img:
                    main_resized = main_img.convert("RGB").resize(thumb_size, Image.LANCZOS)
                with Image.open(io.BytesIO(thumb_data)) as thumb_img:
                    thumb_rgb = thumb_img.convert("RGB")

                main_arr = np.asarray(main_resized, dtype=np.float64)
                thumb_arr = np.asarray(thumb_rgb, dtype=np.float64)
                mse = float(np.mean((main_arr - thumb_arr) ** 2))
                comparison["content_mse"] = round(mse, 2)
                if mse > 500.0:
                    mismatches.append(
                        f"Content mismatch — MSE={mse:.1f} (threshold 500)"
                    )
            except Exception as e:
                logger.debug("Thumbnail content comparison skipped: %s", e)

            comparison["mismatches"] = mismatches
            comparison["mismatch_detected"] = len(mismatches) > 0

        except Exception as e:
            comparison["comparison_error"] = str(e)

        return comparison

    # ------------------------------------------------------------------
    # Comments
    # ------------------------------------------------------------------
    def extract_comments(self) -> Dict[str, Any]:
        """Extract image comments from metadata fields."""
        comments: Dict[str, Any] = {}
        try:
            with Image.open(io.BytesIO(self._data)) as img:
                for key in (
                    "comment", "Description", "Copyright", "Software",
                    "Author", "Title", "Subject",
                ):
                    if key in img.info:
                        val = img.info[key]
                        if isinstance(val, bytes):
                            val = val.decode("utf-8", errors="ignore")
                        comments[key] = val
        except Exception as e:
            comments["error"] = f"Failed to read image info: {e}"
        return comments

    # ------------------------------------------------------------------
    # EXIF integrity & tampering checks
    # ------------------------------------------------------------------
    def _check_exif_integrity(self, exif: Dict[str, Any]) -> List[str]:
        """Detect signs of EXIF tampering or inconsistency."""
        warnings: List[str] = []
        if not exif:
            return warnings

        # Check for modification software
        software = str(exif.get("Software", "")).lower()
        processing_sw = str(exif.get("ProcessingSoftware", "")).lower()
        for sw in SUSPICIOUS_SOFTWARE:
            if sw in software:
                warnings.append(f"Image processed by '{exif.get('Software')}' (potential editing)")
            if sw in processing_sw:
                warnings.append(
                    f"ProcessingSoftware '{exif.get('ProcessingSoftware')}' detected"
                )

        # Resolution inconsistency
        x_res = exif.get("XResolution")
        y_res = exif.get("YResolution")
        if x_res and y_res:
            try:
                xr = float(x_res) if not isinstance(x_res, tuple) else float(x_res[0]) / float(x_res[1])
                yr = float(y_res) if not isinstance(y_res, tuple) else float(y_res[0]) / float(y_res[1])
                if abs(xr - yr) > 1.0:
                    warnings.append(f"X/Y resolution mismatch: {xr} vs {yr}")
            except Exception:
                pass

        # Orientation value sanity
        orientation = exif.get("Orientation")
        if orientation is not None:
            try:
                if int(orientation) not in range(1, 9):
                    warnings.append(f"Invalid Orientation value: {orientation}")
            except (ValueError, TypeError):
                warnings.append(f"Non-numeric Orientation value: {orientation}")

        # ExifVersion sanity
        exif_version = exif.get("ExifVersion")
        if exif_version:
            ev_str = str(exif_version)
            if not re.match(r"^0[12]\d{2}$", ev_str) and ev_str not in (
                "b'0220'", "b'0230'", "b'0210'", "b'0300'",
            ):
                warnings.append(f"Unusual ExifVersion: {exif_version}")

        # Color space check
        color_space = exif.get("ColorSpace")
        if color_space is not None:
            try:
                cs = int(color_space)
                if cs not in (1, 65535):  # 1=sRGB, 65535=Uncalibrated
                    warnings.append(f"Unusual ColorSpace value: {color_space}")
            except (ValueError, TypeError):
                pass

        return warnings

    # ------------------------------------------------------------------
    # Metadata timeline analysis
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_exif_datetime(value: Any) -> Optional[datetime]:
        """Parse various EXIF date/time formats."""
        if not value:
            return None
        s = str(value).strip().rstrip("\x00")
        for fmt in (
            "%Y:%m:%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%S",
            "%Y:%m:%d",
            "%Y-%m-%d",
        ):
            try:
                return datetime.strptime(s, fmt)
            except ValueError:
                continue
        return None

    def _analyze_timeline(self, exif: Dict[str, Any]) -> Dict[str, Any]:
        """Compare creation, modification, and digitization timestamps."""
        timeline: Dict[str, Any] = {}
        date_fields = {
            "DateTime": exif.get("DateTime"),
            "DateTimeOriginal": exif.get("DateTimeOriginal"),
            "DateTimeDigitized": exif.get("DateTimeDigitized"),
        }

        parsed_dates: Dict[str, datetime] = {}
        for field, raw in date_fields.items():
            if raw:
                timeline[f"{field}_raw"] = str(raw)
                dt = self._parse_exif_datetime(raw)
                if dt:
                    parsed_dates[field] = dt
                    timeline[f"{field}_parsed"] = dt.isoformat()

        anomalies: List[str] = []
        if "DateTimeOriginal" in parsed_dates and "DateTime" in parsed_dates:
            orig = parsed_dates["DateTimeOriginal"]
            mod = parsed_dates["DateTime"]
            if mod < orig:
                anomalies.append(
                    f"Modification date ({mod}) is BEFORE original date ({orig})"
                )
            delta = abs((mod - orig).total_seconds())
            timeline["original_to_modified_seconds"] = delta

        if "DateTimeOriginal" in parsed_dates and "DateTimeDigitized" in parsed_dates:
            orig = parsed_dates["DateTimeOriginal"]
            digi = parsed_dates["DateTimeDigitized"]
            if orig != digi:
                anomalies.append(
                    f"Original ({orig}) and Digitized ({digi}) timestamps differ"
                )

        timeline["anomalies"] = anomalies
        return timeline

    # ------------------------------------------------------------------
    # Entropy analysis of metadata field values
    # ------------------------------------------------------------------
    @staticmethod
    def _entropy_analysis(exif: Dict[str, Any], comments: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Flag metadata fields with unusually high entropy (possible hidden data)."""
        HIGH_ENTROPY_THRESHOLD = 5.5  # bits per byte
        results: List[Dict[str, Any]] = []

        def _check(source_name: str, fields: Dict[str, Any]) -> None:
            for key, val in fields.items():
                if key == "error":
                    continue
                s = str(val)
                if len(s) < 16:
                    continue  # too short for meaningful entropy
                ent = _str_entropy(s)
                if ent > HIGH_ENTROPY_THRESHOLD:
                    results.append({
                        "source": source_name,
                        "field": key,
                        "value_length": len(s),
                        "entropy": round(ent, 4),
                        "note": "High entropy — possible encoded/hidden data",
                    })

        _check("exif", exif)
        _check("comments", comments)
        return results

    # ------------------------------------------------------------------
    # MakerNote detection
    # ------------------------------------------------------------------
    @staticmethod
    def _detect_makernote(exif: Dict[str, Any]) -> Dict[str, Any]:
        """Detect presence of MakerNote (camera-specific proprietary data)."""
        mn = exif.get("MakerNote")
        if mn is None:
            return {"present": False}

        mn_str = str(mn)
        result: Dict[str, Any] = {
            "present": True,
            "size": len(mn_str),
        }

        # Try to identify vendor from known MakerNote signatures
        mn_bytes = mn.encode("latin-1", errors="replace") if isinstance(mn, str) else mn
        if isinstance(mn_bytes, (bytes, bytearray)):
            signatures: Dict[str, bytes] = {
                "Nikon": b"Nikon",
                "Canon": b"\x00\x00",  # Canon has no header text — detected by EXIF Make
                "Fujifilm": b"FUJIFILM",
                "Olympus": b"OLYMP",
                "Panasonic": b"Panasonic",
                "Sony": b"SONY",
                "Samsung": b"SAMSUNG",
            }
            for vendor, sig in signatures.items():
                if mn_bytes[:len(sig)] == sig:
                    result["vendor_hint"] = vendor
                    break

        return result

    # ------------------------------------------------------------------
    # Suspicious metadata / anomaly checks
    # ------------------------------------------------------------------
    def check_suspicious_metadata(
        self,
        exif_res: Dict[str, Any],
        comments_res: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Comprehensive anomaly and steganography indicator checks."""
        warnings: List[str] = []

        # Long comment fields
        for k, v in comments_res.items():
            vlen = len(str(v))
            if vlen > 100:
                warnings.append(
                    f"Extremely long comment field '{k}' ({vlen} chars) — possible hidden payload"
                )

        # Long EXIF fields
        exif = exif_res.get("exif", {})
        for k, v in exif.items():
            vlen = len(str(v))
            if vlen > 150:
                warnings.append(
                    f"EXIF tag '{k}' has unusually long value ({vlen} chars)"
                )

        # Steganography keyword scan
        metadata_str = (str(exif) + str(comments_res)).lower()
        keywords = [
            "steg", "hidden", "secret", "flag", "base64",
            "payload", "cipher", "encrypt", "decode", "ctf",
        ]
        for kw in keywords:
            if kw in metadata_str:
                warnings.append(f"Keyword '{kw}' found in metadata")

        # EXIF integrity checks
        warnings.extend(self._check_exif_integrity(exif))

        # MakerNote detection
        makernote = self._detect_makernote(exif)
        if makernote["present"]:
            warnings.append(
                f"MakerNote present (size={makernote.get('size', '?')} chars"
                + (f", vendor hint={makernote.get('vendor_hint')}" if "vendor_hint" in makernote else "")
                + ")"
            )

        # Entropy analysis
        high_entropy = self._entropy_analysis(exif, comments_res)
        for item in high_entropy:
            warnings.append(
                f"High entropy in {item['source']}.{item['field']} "
                f"(entropy={item['entropy']}, len={item['value_length']})"
            )

        # Timeline analysis
        timeline = self._analyze_timeline(exif)
        for ta in timeline.get("anomalies", []):
            warnings.append(f"Timeline anomaly: {ta}")

        return {
            "suspicious": len(warnings) > 0,
            "warnings": warnings,
            "makernote": makernote,
            "high_entropy_fields": high_entropy,
            "timeline": timeline,
        }

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------
    def analyze(self) -> Dict[str, Any]:
        """Run all metadata analyses and return consolidated results.

        Returns a dict with top-level keys expected by scanner.py:
          exif_analysis, xmp_analysis, iptc_analysis, icc_profile,
          thumbnail, comments, anomalies

        Plus new structured keys:
          suspicious_metadata  (alias of anomalies for new consumers)
        """
        exif_res = self.extract_exif()
        xmp_res = self.extract_xmp()
        iptc_res = self.extract_iptc()
        icc_res = self.extract_icc_profile()
        thumb_res = self.extract_thumbnail()
        comments_res = self.extract_comments()
        suspicious_res = self.check_suspicious_metadata(exif_res, comments_res)

        # Build result dict — backward compatible keys first, then new keys
        result: Dict[str, Any] = {
            # --- backward compatible keys (scanner.py reads these) ---
            "exif_analysis": exif_res,
            "xmp_analysis": xmp_res,
            "iptc_analysis": iptc_res,
            "icc_profile": icc_res,
            "thumbnail": thumb_res,
            "comments": comments_res,
            "anomalies": suspicious_res,
            # --- new structured keys ---
            "exif": exif_res.get("exif", {}),
            "gps": exif_res.get("gps", {}),
            "xmp": xmp_res.get("xmp_parsed", {}),
            "iptc": iptc_res.get("iptc_records", []),
            "suspicious_metadata": suspicious_res,
        }
        return result
