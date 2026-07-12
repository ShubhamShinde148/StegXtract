"""
Metadata Analyzer for StegXtract.
Extracts EXIF, XMP, IPTC, ICC profiles, comments, and checks for anomalies.
"""

import os
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS
from typing import Dict, Any, Optional

class MetadataAnalyzer:
    """Extracts and analyzes image metadata."""

    def __init__(self, filepath: str, output_dir: Optional[str] = None):
        self.filepath = filepath
        self.output_dir = output_dir or "output"
        os.makedirs(self.output_dir, exist_ok=True)

    def extract_exif(self) -> Dict[str, Any]:
        """Extract EXIF metadata and format GPS coordinates if found."""
        try:
            img = Image.open(self.filepath)
            exif_data = img.getexif()
        except Exception as e:
            return {"error": f"Failed to open image for EXIF: {str(e)}"}

        if not exif_data:
            return {"status": "No EXIF data found"}

        exif = {}
        gps_info = {}
        for tag_id in exif_data:
            tag = TAGS.get(tag_id, tag_id)
            data = exif_data.get(tag_id)
            if isinstance(data, bytes):
                # Try to decode bytes
                try:
                    data = data.decode(errors='replace')
                except:
                    data = data.hex()
            exif[str(tag)] = data

        # Check for GPS info separately if not fully resolved
        try:
            # Pillow GPSTAGS lookup requires _getexif() for JPEG
            if hasattr(img, '_getexif'):
                raw_exif = img._getexif()
                if raw_exif:
                    for tag, value in raw_exif.items():
                        decoded = TAGS.get(tag, tag)
                        if decoded == "GPSInfo":
                            gps_raw = value
                            for t in gps_raw:
                                sub_tag = GPSTAGS.get(t, t)
                                gps_info[str(sub_tag)] = gps_raw[t]
        except Exception as e:
            pass

        # Decode GPS coordinates
        formatted_gps = {}
        if gps_info:
            try:
                lat_ref = gps_info.get("GPSLatitudeRef")
                lat = gps_info.get("GPSLatitude")
                lon_ref = gps_info.get("GPSLongitudeRef")
                lon = gps_info.get("GPSLongitude")

                if lat and lon and lat_ref and lon_ref:
                    def to_deg(value):
                        d = float(value[0])
                        m = float(value[1])
                        s = float(value[2])
                        return d + (m / 60.0) + (s / 3600.0)
                    
                    latitude = to_deg(lat)
                    if lat_ref != 'N':
                        latitude = -latitude
                    
                    longitude = to_deg(lon)
                    if lon_ref != 'E':
                        longitude = -longitude
                        
                    formatted_gps = {
                        "latitude": latitude,
                        "longitude": longitude,
                        "google_maps_link": f"https://www.google.com/maps?q={latitude},{longitude}"
                    }
            except Exception as e:
                formatted_gps = {"error": f"Failed to format GPS: {str(e)}"}

        return {"exif": exif, "gps_raw": {str(k): str(v) for k, v in gps_info.items()}, "gps": formatted_gps}

    def extract_xmp(self) -> Dict[str, Any]:
        """Search for Adobe XMP data in the raw bytes."""
        try:
            with open(self.filepath, "rb") as f:
                content = f.read()
        except Exception as e:
            return {"error": f"Failed to read file for XMP: {str(e)}"}

        # Look for XMP tags
        xmp_data = []
        start_idx = 0
        while True:
            idx = content.find(b'<x:xmpmeta', start_idx)
            if idx == -1:
                break
            end_idx = content.find(b'</x:xmpmeta>', idx)
            if end_idx == -1:
                break
            chunk = content[idx:end_idx + len(b'</x:xmpmeta>')]
            try:
                xmp_data.append(chunk.decode('utf-8', errors='replace'))
            except:
                xmp_data.append(chunk.hex())
            start_idx = end_idx + 1

        if not xmp_data:
            return {"status": "No XMP data found"}
        return {"xmp_segments": xmp_data}

    def extract_iptc(self) -> Dict[str, Any]:
        """Check for IPTC metadata."""
        # Simple IPTC marker scan: IPTC starts with 0x1C 0x02
        try:
            with open(self.filepath, "rb") as f:
                content = f.read()
        except Exception as e:
            return {"error": f"Failed to read file for IPTC: {str(e)}"}

        iptc_records = []
        idx = 0
        while True:
            idx = content.find(b'\x1c\x02', idx)
            if idx == -1:
                break
            # Found record, read tag and length
            if idx + 5 < len(content):
                record_type = content[idx+2]
                record_len = int.from_bytes(content[idx+3:idx+5], byteorder='big')
                if idx + 5 + record_len <= len(content):
                    data = content[idx+5:idx+5+record_len]
                    try:
                        decoded_data = data.decode('utf-8', errors='replace')
                    except:
                        decoded_data = data.hex()
                    iptc_records.append({
                        "type": record_type,
                        "length": record_len,
                        "data": decoded_data
                    })
            idx += 2

        if not iptc_records:
            return {"status": "No IPTC data found"}
        return {"iptc_records": iptc_records}

    def extract_icc_profile(self) -> Dict[str, Any]:
        """Extract ICC profile data if present."""
        try:
            img = Image.open(self.filepath)
            icc = img.info.get("icc_profile")
        except Exception as e:
            return {"error": f"Failed to open image for ICC: {str(e)}"}

        if not icc:
            return {"status": "No ICC profile found"}
            
        return {
            "profile_bytes_length": len(icc),
            "profile_preview_hex": icc[:128].hex()
        }

    def extract_thumbnail(self) -> Dict[str, Any]:
        """Extract embedded EXIF thumbnail."""
        try:
            img = Image.open(self.filepath)
            if hasattr(img, '_getexif'):
                exif = img._getexif()
                if exif:
                    # Check for thumbnail offset and size tags
                    # 513: JPEGInterchangeFormat (Offset to JPEG data)
                    # 514: JPEGInterchangeFormatLength (Length of JPEG data)
                    offset = exif.get(513)
                    length = exif.get(514)
                    if offset and length:
                        with open(self.filepath, "rb") as f:
                            f.seek(offset)
                            thumb_data = f.read(length)
                        
                        thumb_name = f"extracted_thumb_{os.path.basename(self.filepath)}"
                        thumb_path = os.path.join(self.output_dir, thumb_name)
                        with open(thumb_path, "wb") as f_out:
                            f_out.write(thumb_data)
                        return {
                            "status": "Thumbnail extracted",
                            "size_bytes": len(thumb_data),
                            "saved_path": thumb_path
                        }
        except Exception as e:
            return {"error": f"Failed to extract thumbnail: {str(e)}"}

        return {"status": "No thumbnail found"}

    def extract_comments(self) -> Dict[str, Any]:
        """Get image comments."""
        comments = {}
        try:
            img = Image.open(self.filepath)
            # PNG comment chunks or GIF comments
            for key in ["comment", "Description", "Copyright", "Software"]:
                if key in img.info:
                    val = img.info[key]
                    if isinstance(val, bytes):
                        val = val.decode('utf-8', errors='ignore')
                    comments[key] = val
        except Exception as e:
            comments["error"] = f"Failed to read image info: {str(e)}"
            
        return comments

    def check_suspicious_metadata(self, exif_res: dict, comments_res: dict) -> Dict[str, Any]:
        """Check metadata for anomalies."""
        warnings = []
        
        # Check long values in comments
        for k, v in comments_res.items():
            if len(str(v)) > 100:
                warnings.append(f"Extremely long comment field '{k}' ({len(str(v))} chars) - possible hidden payload")

        # Check long EXIF fields
        exif = exif_res.get("exif", {})
        for k, v in exif.items():
            if len(str(v)) > 150:
                warnings.append(f"EXIF tag '{k}' has unusually long value ({len(str(v))} chars)")

        # Common indicators of metadata stego: "steg", "hide", "base64", "payload"
        metadata_str = (str(exif) + str(comments_res)).lower()
        keywords = ["steg", "hidden", "secret", "flag", "base64", "payload", "cipher"]
        for kw in keywords:
            if kw in metadata_str:
                warnings.append(f"Keyword '{kw}' found in metadata")

        return {"suspicious": len(warnings) > 0, "warnings": warnings}

    def analyze(self) -> Dict[str, Any]:
        """Run all metadata analyses."""
        exif = self.extract_exif()
        xmp = self.extract_xmp()
        iptc = self.extract_iptc()
        icc = self.extract_icc_profile()
        thumb = self.extract_thumbnail()
        comments = self.extract_comments()
        suspicious = self.check_suspicious_metadata(exif, comments)

        return {
            "exif_analysis": exif,
            "xmp_analysis": xmp,
            "iptc_analysis": iptc,
            "icc_profile": icc,
            "thumbnail": thumb,
            "comments": comments,
            "anomalies": suspicious
        }
