"""
Encoding Detector for StegXtract.
Professional-grade encoding detection and decoding module for CTF forensics.

Supports: Base64 (standard + URL-safe), Base32, Base85/ASCII85, Hex, Binary,
Octal, Morse, ROT13/ROTn, URL encoding, Unicode escapes, Reversed strings,
Braille Unicode, Caesar brute-force, Atbash cipher, A1Z26, NATO phonetic.

Auto-detects CTF flag patterns in all decoded outputs.
"""

import re
import string
import base64
import codecs
import urllib.parse
import logging
from typing import Dict, Any, List, Optional, Union

from utils.flags import find_flags

logger = logging.getLogger("stegxtract.encoding_detector")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Top 200 English words for scoring decoded text quality
_ENGLISH_WORDS: frozenset = frozenset({
    "the", "be", "to", "of", "and", "a", "in", "that", "have", "i", "it",
    "for", "not", "on", "with", "he", "as", "you", "do", "at", "this",
    "but", "his", "by", "from", "they", "we", "say", "her", "she", "or",
    "an", "will", "my", "one", "all", "would", "there", "their", "what",
    "so", "up", "out", "if", "about", "who", "get", "which", "go", "me",
    "when", "make", "can", "like", "time", "no", "just", "him", "know",
    "take", "people", "into", "year", "your", "good", "some", "could",
    "them", "see", "other", "than", "then", "now", "look", "only", "come",
    "its", "over", "think", "also", "back", "after", "use", "two", "how",
    "our", "work", "first", "well", "way", "even", "new", "want", "because",
    "any", "these", "give", "day", "most", "us", "is", "was", "are", "been",
    "has", "had", "did", "were", "said", "each", "tell", "does", "set",
    "three", "own", "hand", "high", "keep", "last", "long", "made", "here",
    "find", "thing", "many", "old", "great", "big", "must", "before",
    "through", "line", "right", "too", "mean", "same", "where", "much",
    "help", "put", "still", "between", "never", "start", "might", "show",
    "every", "try", "name", "move", "need", "may", "home", "world", "call",
    "off", "while", "down", "should", "ask", "end", "why", "part", "point",
    "found", "head", "turn", "under", "read", "let", "another", "began",
    # CTF-relevant words
    "flag", "ctf", "key", "secret", "hidden", "password", "admin", "root",
    "token", "hash", "crypto", "steg", "exploit", "shell", "hack", "decode",
    "encrypt", "cipher", "plain", "text", "message", "answer", "correct",
    "submit", "capture", "forensic", "binary", "system", "open", "file",
})

# Morse code lookup table
_MORSE_TO_CHAR: Dict[str, str] = {
    '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E',
    '..-.': 'F', '--.': 'G', '....': 'H', '..': 'I', '.---': 'J',
    '-.-': 'K', '.-..': 'L', '--': 'M', '-.': 'N', '---': 'O',
    '.--.': 'P', '--.-': 'Q', '.-.': 'R', '...': 'S', '-': 'T',
    '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X', '-.--': 'Y',
    '--..': 'Z', '-----': '0', '.----': '1', '..---': '2', '...--': '3',
    '....-': '4', '.....': '5', '-....': '6', '--...': '7', '---..': '8',
    '----.': '9', '.-.-.-': '.', '--..--': ',', '..--..': '?',
    '-..-.': '/', '-....-': '-', '-...-': '=', '.-.-.': '+',
    '---...': ':', '-.-.-.': ';', '.----.': "'", '..--.-': '_',
    '.-..-.': '"', '-.--.': '(', '-.--.-': ')', '.--.-.': '@',
    '-.-.--': '!',
}

# Braille Unicode block: U+2800 .. U+28FF
_BRAILLE_TO_ASCII: Dict[str, str] = {}
# Standard Braille encoding for ASCII (simplified: maps Braille dots to letters)
_BRAILLE_MAP: Dict[int, str] = {
    0x2801: 'a', 0x2803: 'b', 0x2809: 'c', 0x2819: 'd', 0x2811: 'e',
    0x280B: 'f', 0x281B: 'g', 0x2813: 'h', 0x280A: 'i', 0x281A: 'j',
    0x2805: 'k', 0x2807: 'l', 0x280D: 'm', 0x281D: 'n', 0x2815: 'o',
    0x280F: 'p', 0x281F: 'q', 0x2817: 'r', 0x280E: 's', 0x281E: 't',
    0x2825: 'u', 0x2827: 'v', 0x283A: 'w', 0x282D: 'x', 0x283D: 'y',
    0x2835: 'z', 0x2800: ' ',
    0x2834: '1', 0x2836: '2', 0x2832: '3', 0x2832: '4', 0x2830: '5',
    0x2826: '6', 0x2822: '7', 0x2820: '8', 0x2824: '9', 0x2814: '0',
}
for _cp, _ch in _BRAILLE_MAP.items():
    _BRAILLE_TO_ASCII[chr(_cp)] = _ch

# NATO phonetic alphabet
_NATO_TO_CHAR: Dict[str, str] = {
    "alfa": "A", "alpha": "A", "bravo": "B", "charlie": "C", "delta": "D",
    "echo": "E", "foxtrot": "F", "golf": "G", "hotel": "H", "india": "I",
    "juliet": "J", "juliett": "J", "kilo": "K", "lima": "L", "mike": "M",
    "november": "N", "oscar": "O", "papa": "P", "quebec": "Q", "romeo": "R",
    "sierra": "S", "tango": "T", "uniform": "U", "victor": "V",
    "whiskey": "W", "xray": "X", "x-ray": "X", "yankee": "Y", "zulu": "Z",
    "zero": "0", "one": "1", "two": "2", "three": "3", "four": "4",
    "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
    "niner": "9", "dash": "-", "stop": ".", "space": " ",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_printable(data: bytes) -> bool:
    """Return True if *data* consists only of printable ASCII + common whitespace."""
    if not data:
        return False
    allowed = set(string.printable.encode("ascii"))
    return all(b in allowed for b in data)


def _printable_ratio(text: str) -> float:
    """Fraction of characters that are printable ASCII."""
    if not text:
        return 0.0
    printable_count = sum(1 for c in text if c in string.printable)
    return printable_count / len(text)


def _english_word_score(text: str) -> float:
    """Score text 0.0-1.0 by fraction of tokens that are common English words."""
    words = re.findall(r'[a-zA-Z]{2,}', text.lower())
    if not words:
        return 0.0
    hits = sum(1 for w in words if w in _ENGLISH_WORDS)
    return hits / len(words)


def _find_flags(text: str) -> List[str]:
    """Return all CTF flag patterns found in *text* (shared detector)."""
    return find_flags(text)


def _safe_decode(data: bytes, errors: str = "ignore") -> str:
    """Attempt UTF-8 decode with fallback."""
    try:
        return data.decode("utf-8", errors=errors)
    except Exception:
        return data.decode("latin-1", errors=errors)


# ---------------------------------------------------------------------------
# Main class
# ---------------------------------------------------------------------------

class EncodingDetector:
    """Detects and decodes common CTF encodings, ciphers, and obfuscation.

    Can be instantiated with raw bytes or a text string.  The ``analyze()``
    method runs every detection routine and returns a unified result dict.
    """

    def __init__(self, data: bytes = None, text: str = None) -> None:
        """Initialise with either raw *data* bytes or a *text* string.

        If both are provided, *data* takes precedence and *text* is derived
        from it.  If neither is provided, the detector is created empty and
        you must pass strings to ``analyze_strings()`` or individual decode
        methods instead.
        """
        if data is not None:
            self._raw: Optional[bytes] = data
            self._text: Optional[str] = _safe_decode(data)
        elif text is not None:
            self._raw = text.encode("utf-8", errors="surrogateescape")
            self._text = text
        else:
            self._raw = None
            self._text = None

    # ------------------------------------------------------------------
    # Internal result builder
    # ------------------------------------------------------------------

    @staticmethod
    def _result(
        encoding_type: str,
        original_data: str,
        decoded_data: str,
        confidence: float,
    ) -> Dict[str, Any]:
        """Build a single decoded-result dict."""
        return {
            "encoding_type": encoding_type,
            "original_data": original_data[:500],
            "decoded_data": decoded_data[:2000],
            "confidence": round(min(max(confidence, 0.0), 1.0), 3),
        }

    # ------------------------------------------------------------------
    # 1. Base64 (standard + URL-safe)
    # ------------------------------------------------------------------

    def decode_base64(self, text: str) -> List[Dict[str, Any]]:
        """Detect and decode standard Base64 and URL-safe Base64."""
        results: List[Dict[str, Any]] = []
        # Match base64-ish chunks (>=8 chars, optional padding)
        candidates = re.findall(r'[A-Za-z0-9+/=]{8,}', text)
        candidates += re.findall(r'[A-Za-z0-9_\-=]{8,}', text)  # URL-safe
        seen: set = set()
        for cand in candidates:
            if cand in seen:
                continue
            seen.add(cand)
            # Pad if needed
            padded = cand + "=" * (-len(cand) % 4)
            for label, altchars in [("Base64", None), ("Base64-URLsafe", b"-_")]:
                try:
                    decoded = base64.b64decode(padded, altchars=altchars, validate=True)
                    decoded_str = _safe_decode(decoded)
                    pr = _printable_ratio(decoded_str)
                    if pr > 0.85 and len(decoded_str.strip()) >= 2:
                        conf = 0.5 + 0.3 * pr + 0.2 * _english_word_score(decoded_str)
                        results.append(self._result(label, cand, decoded_str.strip(), conf))
                        break  # don't double-report
                except Exception:
                    continue
        return results

    # ------------------------------------------------------------------
    # 2. Base32
    # ------------------------------------------------------------------

    def decode_base32(self, text: str) -> List[Dict[str, Any]]:
        """Detect and decode Base32 encoded strings."""
        results: List[Dict[str, Any]] = []
        candidates = re.findall(r'[A-Z2-7=]{8,}', text, re.IGNORECASE)
        seen: set = set()
        for cand in candidates:
            if cand.upper() in seen:
                continue
            seen.add(cand.upper())
            padded = cand + "=" * (-len(cand) % 8)
            try:
                decoded = base64.b32decode(padded.upper())
                decoded_str = _safe_decode(decoded)
                pr = _printable_ratio(decoded_str)
                if pr > 0.85 and len(decoded_str.strip()) >= 2:
                    conf = 0.45 + 0.35 * pr + 0.2 * _english_word_score(decoded_str)
                    results.append(self._result("Base32", cand, decoded_str.strip(), conf))
            except Exception:
                continue
        return results

    # ------------------------------------------------------------------
    # 3. Base85 / ASCII85
    # ------------------------------------------------------------------

    def decode_base85(self, text: str) -> List[Dict[str, Any]]:
        """Detect and decode Base85 (Python b85) and ASCII85 strings."""
        results: List[Dict[str, Any]] = []

        # Try Python base85
        candidates_b85 = re.findall(r'[A-Za-z0-9!#$%&()*+\-;<=>\?@^_`{|}~]{8,}', text)
        seen: set = set()
        for cand in candidates_b85:
            if cand in seen:
                continue
            seen.add(cand)
            try:
                decoded = base64.b85decode(cand)
                decoded_str = _safe_decode(decoded)
                pr = _printable_ratio(decoded_str)
                if pr > 0.85 and len(decoded_str.strip()) >= 2:
                    conf = 0.4 + 0.3 * pr + 0.3 * _english_word_score(decoded_str)
                    results.append(self._result("Base85", cand, decoded_str.strip(), conf))
            except Exception:
                continue

        # Try ASCII85 (<~ ... ~> delimited)
        for m in re.finditer(r'<~(.+?)~>', text, re.DOTALL):
            body = m.group(1)
            try:
                decoded = base64.a85decode(body)
                decoded_str = _safe_decode(decoded)
                pr = _printable_ratio(decoded_str)
                if pr > 0.8 and len(decoded_str.strip()) >= 1:
                    conf = 0.7 + 0.2 * pr + 0.1 * _english_word_score(decoded_str)
                    results.append(self._result("ASCII85", f"<~{body}~>", decoded_str.strip(), conf))
            except Exception:
                continue
        return results

    # ------------------------------------------------------------------
    # 4. Hex string
    # ------------------------------------------------------------------

    def decode_hex(self, text: str) -> List[Dict[str, Any]]:
        """Detect and decode hexadecimal strings."""
        results: List[Dict[str, Any]] = []
        # With or without 0x prefix, with optional space/colon separators
        patterns = [
            re.compile(r'(?:0[xX])([0-9a-fA-F]{4,})'),           # 0xDEAD…
            re.compile(r'\b([0-9a-fA-F]{8,})\b'),                 # contiguous hex
            re.compile(r'((?:[0-9a-fA-F]{2}[\s:,]){3,}[0-9a-fA-F]{2})'),  # spaced hex
        ]
        seen: set = set()
        for pat in patterns:
            for m in pat.finditer(text):
                raw_hex = re.sub(r'[\s:,]', '', m.group(1) if pat.groups else m.group(0))
                if raw_hex in seen or len(raw_hex) < 4 or len(raw_hex) % 2 != 0:
                    continue
                seen.add(raw_hex)
                try:
                    decoded = bytes.fromhex(raw_hex)
                    decoded_str = _safe_decode(decoded)
                    pr = _printable_ratio(decoded_str)
                    if pr > 0.85 and len(decoded_str.strip()) >= 2:
                        conf = 0.6 + 0.25 * pr + 0.15 * _english_word_score(decoded_str)
                        results.append(self._result("Hex", m.group(0), decoded_str.strip(), conf))
                except Exception:
                    continue
        return results

    # ------------------------------------------------------------------
    # 5. Binary string (8-bit groups)
    # ------------------------------------------------------------------

    def decode_binary(self, text: str) -> List[Dict[str, Any]]:
        """Decode space-separated 8-bit binary strings to ASCII."""
        results: List[Dict[str, Any]] = []
        # Match sequences of 7-8 bit groups separated by spaces
        pattern = re.compile(r'(?:^|\s)((?:[01]{7,8}\s+){2,}[01]{7,8})(?:\s|$)')
        for m in pattern.finditer(text):
            chunk = m.group(1).strip()
            words = chunk.split()
            if not all(re.fullmatch(r'[01]{7,8}', w) for w in words):
                continue
            try:
                decoded_bytes = bytes(int(w, 2) for w in words)
                decoded_str = _safe_decode(decoded_bytes)
                pr = _printable_ratio(decoded_str)
                if pr > 0.85 and len(decoded_str.strip()) >= 2:
                    conf = 0.7 + 0.2 * pr + 0.1 * _english_word_score(decoded_str)
                    results.append(self._result("Binary", chunk, decoded_str.strip(), conf))
            except Exception:
                continue
        return results

    # ------------------------------------------------------------------
    # 6. Octal encoding
    # ------------------------------------------------------------------

    def decode_octal(self, text: str) -> List[Dict[str, Any]]:
        """Decode octal-encoded strings (space/backslash separated)."""
        results: List[Dict[str, Any]] = []
        # \\NNN or space-separated 3-digit octal
        patterns = [
            re.compile(r'((?:\\[0-3][0-7]{2}){3,})'),                          # \101\102
            re.compile(r'(?:^|\s)((?:[0-3]?[0-7]{2}\s+){2,}[0-3]?[0-7]{2})(?:\s|$)'),  # 101 102
        ]
        for pat in patterns:
            for m in pat.finditer(text):
                chunk = m.group(1).strip()
                try:
                    if '\\' in chunk:
                        vals = re.findall(r'\\([0-3][0-7]{2})', chunk)
                    else:
                        vals = chunk.split()
                    decoded_bytes = bytes(int(v, 8) for v in vals)
                    decoded_str = _safe_decode(decoded_bytes)
                    pr = _printable_ratio(decoded_str)
                    if pr > 0.85 and len(decoded_str.strip()) >= 2:
                        conf = 0.6 + 0.25 * pr + 0.15 * _english_word_score(decoded_str)
                        results.append(self._result("Octal", chunk, decoded_str.strip(), conf))
                except Exception:
                    continue
        return results

    # ------------------------------------------------------------------
    # 7. Morse code
    # ------------------------------------------------------------------

    def decode_morse(self, text: str) -> List[Dict[str, Any]]:
        """Detect and decode Morse code (. and - with / or triple-space word sep)."""
        results: List[Dict[str, Any]] = []
        # Must be predominantly dots/dashes/slashes/spaces
        if not re.fullmatch(r'[\.\-\s/]+', text.strip()):
            # Try to find morse substrings
            morse_spans = re.finditer(r'([\.\-]{1,7}(?:\s+[\.\-]{1,7})+(?:\s*/\s*[\.\-]{1,7}(?:\s+[\.\-]{1,7})*)*)', text)
            candidates = [m.group(0) for m in morse_spans]
        else:
            candidates = [text.strip()]

        for candidate in candidates:
            if len(candidate) < 3:
                continue
            # Split into words by / or triple-space
            if '/' in candidate:
                word_groups = candidate.split('/')
            else:
                word_groups = re.split(r'\s{3,}', candidate)

            decoded_words: List[str] = []
            total_chars = 0
            decoded_chars = 0
            for wg in word_groups:
                chars = wg.strip().split()
                word_result: List[str] = []
                for c in chars:
                    total_chars += 1
                    if c in _MORSE_TO_CHAR:
                        word_result.append(_MORSE_TO_CHAR[c])
                        decoded_chars += 1
                    else:
                        word_result.append('?')
                if word_result:
                    decoded_words.append("".join(word_result))

            if total_chars == 0:
                continue

            decode_ratio = decoded_chars / total_chars
            decoded_text = " ".join(decoded_words)
            if decode_ratio > 0.7 and len(decoded_text.strip()) >= 1:
                conf = 0.5 + 0.3 * decode_ratio + 0.2 * _english_word_score(decoded_text)
                results.append(self._result("Morse", candidate, decoded_text.strip(), conf))
        return results

    # ------------------------------------------------------------------
    # 8. ROT13 and ROTn (all 25 rotations with scoring)
    # ------------------------------------------------------------------

    @staticmethod
    def _rotate(text: str, shift: int) -> str:
        """Apply Caesar shift of *shift* positions to alphabetic chars."""
        out: List[str] = []
        for ch in text:
            if 'a' <= ch <= 'z':
                out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
            elif 'A' <= ch <= 'Z':
                out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
            else:
                out.append(ch)
        return "".join(out)

    def decode_rot(self, text: str) -> List[Dict[str, Any]]:
        """Try all 25 Caesar rotations; return those with good English scores or flags."""
        results: List[Dict[str, Any]] = []
        if len(text) < 3:
            return results
        # Only process if the text has a reasonable proportion of alpha chars
        alpha_count = sum(1 for c in text if c.isalpha())
        if alpha_count < 3:
            return results

        best_shift = -1
        best_score = 0.0
        best_decoded = ""

        for shift in range(1, 26):
            rotated = self._rotate(text, shift)
            score = _english_word_score(rotated)
            flags = _find_flags(rotated)

            # Flag found = automatic include
            if flags:
                conf = min(0.95, 0.7 + 0.3 * score)
                results.append(self._result(f"ROT{shift}", text, rotated, conf))
                continue

            if score > best_score:
                best_score = score
                best_shift = shift
                best_decoded = rotated

        # Include the best scoring rotation if it looks like English
        if best_score > 0.3 and best_shift > 0:
            conf = 0.3 + 0.5 * best_score + 0.2 * _printable_ratio(best_decoded)
            results.append(self._result(f"ROT{best_shift}", text, best_decoded, conf))

        return results

    # ------------------------------------------------------------------
    # 9. URL / percent-encoding
    # ------------------------------------------------------------------

    def decode_url_encoding(self, text: str) -> List[Dict[str, Any]]:
        """Detect and decode URL percent-encoded strings."""
        results: List[Dict[str, Any]] = []
        # Must contain at least one %XX sequence
        if '%' not in text:
            return results
        pattern = re.compile(r'((?:%[0-9a-fA-F]{2})+[^\s]*)')
        for m in pattern.finditer(text):
            encoded = m.group(0)
            if encoded.count('%') < 2:
                continue
            try:
                decoded = urllib.parse.unquote(encoded, errors="strict")
                if decoded != encoded and len(decoded.strip()) >= 2:
                    pr = _printable_ratio(decoded)
                    conf = 0.7 + 0.2 * pr + 0.1 * _english_word_score(decoded)
                    results.append(self._result("URL-encoding", encoded, decoded.strip(), conf))
            except Exception:
                continue
        return results

    # ------------------------------------------------------------------
    # 10. Unicode escape sequences (\uXXXX)
    # ------------------------------------------------------------------

    def decode_unicode_escapes(self, text: str) -> List[Dict[str, Any]]:
        """Detect and decode \\uXXXX / \\UXXXXXXXX escape sequences."""
        results: List[Dict[str, Any]] = []
        pattern = re.compile(r'((?:\\u[0-9a-fA-F]{4}){2,})')
        for m in pattern.finditer(text):
            raw = m.group(0)
            try:
                decoded = raw.encode("utf-8").decode("unicode_escape")
                pr = _printable_ratio(decoded)
                if pr > 0.8 and len(decoded.strip()) >= 1:
                    conf = 0.75 + 0.15 * pr + 0.1 * _english_word_score(decoded)
                    results.append(self._result("Unicode-escape", raw, decoded.strip(), conf))
            except Exception:
                continue
        return results

    # ------------------------------------------------------------------
    # 11. Reversed string detection
    # ------------------------------------------------------------------

    def decode_reversed(self, text: str) -> List[Dict[str, Any]]:
        """Check if the reversed text contains common English words or flag patterns."""
        results: List[Dict[str, Any]] = []
        if len(text) < 6:
            return results
        rev = text[::-1]
        flags = _find_flags(rev)
        score = _english_word_score(rev)
        original_score = _english_word_score(text)
        if flags:
            conf = min(0.95, 0.7 + 0.3 * score)
            results.append(self._result("Reversed", text, rev, conf))
        elif score > 0.3 and score > original_score + 0.15:
            conf = 0.3 + 0.5 * score + 0.2 * _printable_ratio(rev)
            results.append(self._result("Reversed", text, rev, conf))
        return results

    # ------------------------------------------------------------------
    # 12. Braille Unicode detection
    # ------------------------------------------------------------------

    def decode_braille(self, text: str) -> List[Dict[str, Any]]:
        """Detect Unicode Braille characters (U+2800-U+28FF) and decode."""
        results: List[Dict[str, Any]] = []
        braille_chars = [c for c in text if '\u2800' <= c <= '\u28FF']
        if len(braille_chars) < 3:
            return results

        decoded_chars: List[str] = []
        mapped = 0
        for c in text:
            if '\u2800' <= c <= '\u28FF':
                decoded_chars.append(_BRAILLE_TO_ASCII.get(c, '?'))
                if c in _BRAILLE_TO_ASCII:
                    mapped += 1
            else:
                decoded_chars.append(c)

        decoded_text = "".join(decoded_chars)
        if len(braille_chars) > 0:
            ratio = mapped / len(braille_chars)
        else:
            ratio = 0.0

        if ratio > 0.5 and len(decoded_text.strip()) >= 1:
            conf = 0.5 + 0.3 * ratio + 0.2 * _english_word_score(decoded_text)
            results.append(self._result("Braille", text[:200], decoded_text.strip(), conf))
        return results

    # ------------------------------------------------------------------
    # 13. Caesar cipher brute-force (alias for ROTn with deeper scoring)
    # ------------------------------------------------------------------

    def decode_caesar(self, text: str) -> List[Dict[str, Any]]:
        """Caesar brute-force — identical to ROTn but returns ALL shifts with scores."""
        results: List[Dict[str, Any]] = []
        if len(text) < 4:
            return results
        alpha_count = sum(1 for c in text if c.isalpha())
        if alpha_count < 3:
            return results

        scored: List[tuple] = []
        for shift in range(1, 26):
            rotated = self._rotate(text, shift)
            score = _english_word_score(rotated)
            flags = _find_flags(rotated)
            if flags or score > 0.25:
                conf = min(0.95, 0.3 + 0.5 * score + 0.2 * _printable_ratio(rotated))
                if flags:
                    conf = max(conf, 0.9)
                scored.append((shift, rotated, conf, score))

        # Return top-3 by score
        scored.sort(key=lambda x: x[3], reverse=True)
        for shift, rotated, conf, _ in scored[:3]:
            results.append(self._result(f"Caesar-{shift}", text, rotated, conf))
        return results

    # ------------------------------------------------------------------
    # 14. Atbash cipher
    # ------------------------------------------------------------------

    @staticmethod
    def _atbash(text: str) -> str:
        """Apply Atbash substitution (A↔Z, B↔Y, ...)."""
        out: List[str] = []
        for ch in text:
            if 'a' <= ch <= 'z':
                out.append(chr(ord('z') - (ord(ch) - ord('a'))))
            elif 'A' <= ch <= 'Z':
                out.append(chr(ord('Z') - (ord(ch) - ord('A'))))
            else:
                out.append(ch)
        return "".join(out)

    def decode_atbash(self, text: str) -> List[Dict[str, Any]]:
        """Apply Atbash cipher and score the output."""
        results: List[Dict[str, Any]] = []
        if len(text) < 4:
            return results
        decoded = self._atbash(text)
        flags = _find_flags(decoded)
        score = _english_word_score(decoded)
        if flags:
            conf = min(0.95, 0.8 + 0.2 * score)
            results.append(self._result("Atbash", text, decoded, conf))
        elif score > 0.3:
            conf = 0.3 + 0.5 * score + 0.2 * _printable_ratio(decoded)
            results.append(self._result("Atbash", text, decoded, conf))
        return results

    # ------------------------------------------------------------------
    # 15. A1Z26 (number-to-letter)
    # ------------------------------------------------------------------

    def decode_a1z26(self, text: str) -> List[Dict[str, Any]]:
        """Decode A1Z26 notation (1=A, 2=B, ... 26=Z) with common separators."""
        results: List[Dict[str, Any]] = []
        # Match sequences of numbers 1-26 separated by - , . or space
        pattern = re.compile(
            r'(?:^|\s)((?:[12]?[0-9][\-\.,\s]){2,}[12]?[0-9])(?:\s|$)'
        )
        for m in pattern.finditer(text):
            chunk = m.group(1).strip()
            nums_str = re.split(r'[\-\.,\s]+', chunk)
            try:
                nums = [int(n) for n in nums_str if n]
            except ValueError:
                continue
            if not all(1 <= n <= 26 for n in nums):
                continue
            if len(nums) < 3:
                continue
            decoded = "".join(chr(n + 64) for n in nums)  # 1->A(65)
            score = _english_word_score(decoded)
            flags = _find_flags(decoded)
            if flags or score > 0.2 or len(decoded) >= 3:
                conf = 0.4 + 0.4 * score + 0.2 * (len(decoded) / max(len(decoded), 20))
                if flags:
                    conf = max(conf, 0.9)
                results.append(self._result("A1Z26", chunk, decoded, conf))
        return results

    # ------------------------------------------------------------------
    # 16. NATO phonetic alphabet
    # ------------------------------------------------------------------

    def decode_nato(self, text: str) -> List[Dict[str, Any]]:
        """Decode NATO phonetic alphabet words to characters."""
        results: List[Dict[str, Any]] = []
        words = re.split(r'[\s,;\-]+', text.strip().lower())
        if len(words) < 3:
            return results

        decoded_chars: List[str] = []
        matched = 0
        for w in words:
            w_clean = w.strip()
            if w_clean in _NATO_TO_CHAR:
                decoded_chars.append(_NATO_TO_CHAR[w_clean])
                matched += 1
            elif w_clean:
                # Not a NATO word — skip silently
                decoded_chars.append('?')

        if matched < 3:
            return results

        ratio = matched / len(words) if words else 0.0
        decoded_text = "".join(decoded_chars)

        if ratio > 0.6:
            conf = 0.5 + 0.3 * ratio + 0.2 * _english_word_score(decoded_text)
            results.append(self._result("NATO-phonetic", text[:200], decoded_text, conf))
        return results

    # ------------------------------------------------------------------
    # 17. Auto-flag detection wrapper
    # ------------------------------------------------------------------

    # Letter-substitution decoders turn any existing "word{...}" into 25
    # look-alikes, so their output only counts with a known flag prefix.
    _SUBSTITUTION_PREFIXES = ("caesar", "rot", "atbash", "reversed", "a1z26", "nato", "morse", "braille")

    def _scan_for_flags(self, decoded_results: List[Dict[str, Any]],
                        source_texts: Optional[List[str]] = None) -> List[str]:
        """Scan decoded results for flags that were not already in the input."""
        source = "\n".join(source_texts or ([self._text] if self._text else []))
        already = set(find_flags(source))
        all_flags: List[str] = []
        for r in decoded_results:
            kind = str(r.get("encoding_type", "")).lower()
            generic = not kind.startswith(self._SUBSTITUTION_PREFIXES)
            for f in find_flags(r["decoded_data"], generic=generic):
                if f not in already and f not in all_flags:
                    all_flags.append(f)
        return all_flags

    # ------------------------------------------------------------------
    # Public API: analyze()
    # ------------------------------------------------------------------

    def analyze(self, extracted_strings: Optional[List[str]] = None) -> Dict[str, Any]:
        """Run all encoding detection routines and return aggregated results.

        Parameters
        ----------
        extracted_strings : list[str], optional
            If provided, each string is tested individually (batch mode).
            If *None*, uses the text/data provided at construction time.

        Returns
        -------
        dict with keys:
            detected_encodings : list[str]
                Names of encodings found.
            decoded_results : list[dict]
                Each with encoding_type, original_data, decoded_data, confidence.
            flags_found : list[str]
                CTF flag patterns discovered in any decoded output.
            summary : str
                Human-readable summary.
        """
        all_results: List[Dict[str, Any]] = []

        if extracted_strings is not None:
            # Batch mode: run every detector on each string
            for s in extracted_strings:
                if len(s.strip()) < 3:
                    continue
                all_results.extend(self._analyze_single(s))
        elif self._text is not None:
            all_results.extend(self._analyze_single(self._text))
        else:
            logger.warning("EncodingDetector.analyze() called with no data.")

        # Deduplicate by (encoding_type, decoded_data)
        seen: set = set()
        unique_results: List[Dict[str, Any]] = []
        for r in all_results:
            key = (r["encoding_type"], r["decoded_data"])
            if key not in seen:
                seen.add(key)
                unique_results.append(r)

        # Sort by confidence descending
        unique_results.sort(key=lambda x: x["confidence"], reverse=True)

        # Collect encoding names
        detected_encodings = list(dict.fromkeys(
            r["encoding_type"] for r in unique_results
        ))

        # Scan all decoded outputs for flags
        flags_found = self._scan_for_flags(unique_results, extracted_strings)

        # Build summary
        summary_parts: List[str] = []
        if unique_results:
            summary_parts.append(
                f"Detected {len(unique_results)} encoded string(s) "
                f"across {len(detected_encodings)} encoding type(s)."
            )
            top = unique_results[0]
            summary_parts.append(
                f"Highest confidence: {top['encoding_type']} "
                f"({top['confidence']:.1%})."
            )
        else:
            summary_parts.append("No encoded strings detected.")

        if flags_found:
            summary_parts.append(
                f"🚩 {len(flags_found)} CTF flag(s) found: "
                + ", ".join(flags_found[:5])
            )

        return {
            "detected_encodings": detected_encodings,
            "decoded_results": unique_results,
            "flags_found": flags_found,
            "summary": " ".join(summary_parts),
        }

    def _analyze_single(self, text: str) -> List[Dict[str, Any]]:
        """Run every detector on a single string."""
        results: List[Dict[str, Any]] = []
        detectors = [
            self.decode_base64,
            self.decode_base32,
            self.decode_base85,
            self.decode_hex,
            self.decode_binary,
            self.decode_octal,
            self.decode_morse,
            self.decode_rot,
            self.decode_url_encoding,
            self.decode_unicode_escapes,
            self.decode_reversed,
            self.decode_braille,
            self.decode_caesar,
            self.decode_atbash,
            self.decode_a1z26,
            self.decode_nato,
        ]
        for detector in detectors:
            try:
                hits = detector(text)
                results.extend(hits)
            except Exception as e:
                logger.debug("Detector %s failed on input: %s", detector.__name__, e)
        return results

    # ------------------------------------------------------------------
    # Convenience: analyze_strings (backward compat alias)
    # ------------------------------------------------------------------

    def analyze_strings(self, strings: List[str]) -> List[Dict[str, Any]]:
        """Legacy API: decode all strings, return list of {original, decodings}.

        This preserves backward compatibility with the old interface while
        internally routing through the new ``analyze()`` pipeline.
        """
        legacy_results: List[Dict[str, Any]] = []
        for s in strings:
            hits = self._analyze_single(s)
            if hits:
                legacy_results.append({
                    "original": s,
                    "decodings": [
                        {"type": h["encoding_type"], "decoded": h["decoded_data"]}
                        for h in hits
                    ],
                })
        return legacy_results
