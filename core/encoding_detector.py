"""
Encoding Detector for StegXtract.
Identifies encodings (Base64, Hex, Binary, Morse, ROT13/ROTn, URL encoding) and decodes them.
"""

import re
import string
import base64
from typing import Dict, Any, List

class EncodingDetector:
    """Detects and decodes common CTF encodings and ciphers."""

    def __init__(self):
        pass

    def _is_printable(self, b_data: bytes) -> bool:
        """Check if data contains only printable ASCII characters."""
        if not b_data:
            return False
        return all(chr(b) in string.printable for b in b_data)

    def decode_base64(self, text: str) -> str:
        """Try decoding base64."""
        try:
            decoded = base64.b64decode(text.encode('ascii'), validate=True)
            if self._is_printable(decoded):
                return decoded.decode('utf-8', errors='ignore')
        except:
            pass
        return ""

    def decode_base32(self, text: str) -> str:
        """Try decoding base32."""
        try:
            decoded = base64.b32decode(text.encode('ascii'), casefold=True)
            if self._is_printable(decoded):
                return decoded.decode('utf-8', errors='ignore')
        except:
            pass
        return ""

    def decode_base85(self, text: str) -> str:
        """Try decoding base85."""
        try:
            decoded = base64.b85decode(text.encode('ascii'))
            if self._is_printable(decoded):
                return decoded.decode('utf-8', errors='ignore')
        except:
            pass
        return ""

    def decode_hex(self, text: str) -> str:
        """Try decoding hex strings."""
        t_clean = text.strip()
        if t_clean.startswith("0x") or t_clean.startswith("0X"):
            t_clean = t_clean[2:]
        try:
            decoded = bytes.fromhex(t_clean)
            if self._is_printable(decoded):
                return decoded.decode('utf-8', errors='ignore')
        except:
            pass
        return ""

    def decode_binary(self, text: str) -> str:
        """Try decoding space-separated binary byte values (e.g. 01100110 01101100)."""
        # Split by spaces, verify if all elements are 8 bits of 0/1
        words = text.strip().split()
        if not words:
            return ""
        
        # Verify binary format
        if not all(re.match(r'^[01]{7,8}$', w) for w in words):
            return ""

        try:
            b_vals = [int(w, 2) for w in words]
            decoded = bytes(b_vals)
            if self._is_printable(decoded):
                return decoded.decode('utf-8', errors='ignore')
        except:
            pass
        return ""

    def decode_morse(self, text: str) -> str:
        """Try decoding morse code."""
        morse_code = {
            '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E', '..-.': 'F',
            '--.': 'G', '....': 'H', '..': 'I', '.---': 'J', '-.-': 'K', '.-..': 'L',
            '--': 'M', '-.': 'N', '---': 'O', '.--.': 'P', '--.-': 'Q', '.-.': 'R',
            '...': 'S', '-': 'T', '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X',
            '-.--': 'Y', '--..': 'Z', '-----': '0', '.----': '1', '..---': '2',
            '...--': '3', '....-': '4', '.....': '5', '-....': '6', '--...': '7',
            '---..': '8', '----.': '9', '.-.-.-': '.', '--..--': ',', '..--..': '?',
            '-..-.': '/', '-....-': '-', '-...-': '=', '.-.-.': '+', '---...': ':',
            '-.-.-.': ';', '.----.': "'", '..--.-': '_', '.-..-.': '"', '-.--.': '(',
            '-.--.-': ')', '.--.-.': '@'
        }
        
        # Morse check: must only contain dots, dashes, slashes, spaces
        if not re.match(r'^[.\- /\s]+$', text):
            return ""
            
        words = text.strip().split(" / ")
        if len(words) == 1:
            words = text.strip().split("   ") # Try triple spaces for word boundaries

        decoded_words = []
        for w in words:
            chars = w.strip().split()
            decoded_chars = []
            for c in chars:
                if c in morse_code:
                    decoded_chars.append(morse_code[c])
                else:
                    return "" # If invalid morse character, fail fast
            decoded_words.append("".join(decoded_chars))
        return " ".join(decoded_words)

    def rot13(self, text: str) -> str:
        """Apply ROT13."""
        res = []
        for char in text:
            if 'a' <= char <= 'z':
                res.append(chr((ord(char) - ord('a') + 13) % 26 + ord('a')))
            elif 'A' <= char <= 'Z':
                res.append(chr((ord(char) - ord('A') + 13) % 26 + ord('A')))
            else:
                res.append(char)
        return "".join(res)

    def try_all_rotations(self, text: str) -> List[Dict[str, Any]]:
        """Try ROT1 through ROT25, return ones that resemble English/CTF flag."""
        results = []
        for shift in range(1, 26):
            res = []
            for char in text:
                if 'a' <= char <= 'z':
                    res.append(chr((ord(char) - ord('a') + shift) % 26 + ord('a')))
                elif 'A' <= char <= 'Z':
                    res.append(chr((ord(char) - ord('A') + shift) % 26 + ord('A')))
                else:
                    res.append(char)
            rotated = "".join(res)
            
            # Heuristic: does it contain common words or flag markers?
            if "flag" in rotated.lower() or "ctf" in rotated.lower() or "secret" in rotated.lower():
                results.append({
                    "rot": 26 - shift,
                    "decoded": rotated
                })
        return results

    def auto_decode(self, data_str: str) -> List[Dict[str, str]]:
        """Run all decoder functions on the input string."""
        decodings = []
        
        # Strip string
        s = data_str.strip()
        if len(s) < 4:
            return []

        # Try base64
        res_b64 = self.decode_base64(s)
        if res_b64:
            decodings.append({"type": "Base64", "decoded": res_b64})

        # Try base32
        res_b32 = self.decode_base32(s)
        if res_b32:
            decodings.append({"type": "Base32", "decoded": res_b32})

        # Try base85
        res_b85 = self.decode_base85(s)
        if res_b85:
            decodings.append({"type": "Base85", "decoded": res_b85})

        # Try hex
        res_hex = self.decode_hex(s)
        if res_hex:
            decodings.append({"type": "Hex", "decoded": res_hex})

        # Try binary
        res_bin = self.decode_binary(s)
        if res_bin:
            decodings.append({"type": "Binary", "decoded": res_bin})

        # Try morse
        res_morse = self.decode_morse(s)
        if res_morse:
            decodings.append({"type": "Morse Code", "decoded": res_morse})

        # Try ROT13
        res_rot13 = self.rot13(s)
        if "flag" in res_rot13.lower() or "ctf" in res_rot13.lower():
            decodings.append({"type": "ROT13", "decoded": res_rot13})

        # Try ROT rotations
        res_rot = self.try_all_rotations(s)
        for r in res_rot:
            decodings.append({"type": f"ROT-{r['rot']}", "decoded": r['decoded']})

        # Check reversed
        if len(s) > 8:
            rev = s[::-1]
            if "flag" in rev.lower() or "ctf" in rev.lower():
                decodings.append({"type": "Reversed", "decoded": rev})

        return decodings

    def analyze(self, extracted_strings: List[str]) -> List[Dict[str, Any]]:
        """Decode all strings in the list."""
        all_decoded = []
        for s in extracted_strings:
            decodings = self.auto_decode(s)
            if decodings:
                all_decoded.append({
                    "original": s,
                    "decodings": decodings
                })
        return all_decoded
