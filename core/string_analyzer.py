"""
String Analyzer for StegXtract.
Extracts ASCII/Unicode strings and scans for flags, ciphers, URLs, emails, and interesting keywords.
"""

import re
import string
import base64
from typing import Dict, Any, List

class StringAnalyzer:
    """Extracts strings and searches for patterns of interest."""

    KEYWORDS = [
        "password", "secret", "hidden", "key", "flag", "admin", "root", "token",
        "credential", "private", "ssh", "BEGIN", "END", "API_KEY", "steg"
    ]

    FLAG_REGEXES = [
        re.compile(r'[A-Za-z0-9_]{2,20}\{[A-Za-z0-9_@#$%\^&*()\-+=\[\]|\\:;\'",.?/~`]{1,200}\}', re.ASCII),
        re.compile(r'flag\{.*?\}', re.IGNORECASE),
        re.compile(r'ctf\{.*?\}', re.IGNORECASE),
        re.compile(r'picoctf\{.*?\}', re.IGNORECASE),
        re.compile(r'htb\{.*?\}', re.IGNORECASE),
        re.compile(r'thm\{.*?\}', re.IGNORECASE),
        re.compile(r'flag_\d+'),
    ]

    def __init__(self, filepath: str):
        self.filepath = filepath

    def extract_ascii_strings(self, min_length: int = 4) -> List[str]:
        """Extract printable ASCII strings from the file."""
        try:
            with open(self.filepath, "rb") as f:
                data = f.read()
        except Exception as e:
            return [f"Error reading file: {str(e)}"]

        pattern = f'[^{re.escape(string.printable)}]'
        # Split by non-printable characters
        split_data = re.split(pattern.encode('ascii'), data)
        strings = []
        for s in split_data:
            if len(s) >= min_length:
                try:
                    strings.append(s.decode('ascii'))
                except:
                    pass
        return strings

    def extract_unicode_strings(self, min_length: int = 4) -> List[str]:
        """Extract UTF-16LE and UTF-16BE strings from the file."""
        try:
            with open(self.filepath, "rb") as f:
                data = f.read()
        except Exception as e:
            return [f"Error reading file: {str(e)}"]

        strings = []
        # Check UTF-16LE and UTF-16BE patterns
        # Standard unicode strings contain printable characters separated by null bytes
        # UTF-16LE: char + 0x00
        # UTF-16BE: 0x00 + char
        
        # Simple extraction via regex
        le_pattern = re.compile(rb'(?:[\x20-\x7e]\x00){' + str(min_length).encode() + rb',}')
        be_pattern = re.compile(rb'(?:\x00[\x20-\x7e]){' + str(min_length).encode() + rb',}')

        for match in le_pattern.finditer(data):
            try:
                strings.append(match.group().decode('utf-16-le'))
            except:
                pass

        for match in be_pattern.finditer(data):
            try:
                strings.append(match.group().decode('utf-16-be'))
            except:
                pass

        return strings

    def find_flag_patterns(self, text_list: List[str]) -> List[str]:
        """Check all extracted strings for CTF flags."""
        flags = []
        for s in text_list:
            for regex in self.FLAG_REGEXES:
                for match in regex.finditer(s):
                    flags.append(match.group())
        return list(set(flags))

    def find_urls(self, text_list: List[str]) -> List[str]:
        """Search for URLs."""
        urls = []
        url_regex = re.compile(r'https?://[^\s<>"]+|ftp://[^\s<>"]+', re.IGNORECASE)
        for s in text_list:
            for match in url_regex.finditer(s):
                urls.append(match.group())
        return list(set(urls))

    def find_emails(self, text_list: List[str]) -> List[str]:
        """Search for email addresses."""
        emails = []
        email_regex = re.compile(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+')
        for s in text_list:
            for match in email_regex.finditer(s):
                emails.append(match.group())
        return list(set(emails))

    def find_base64_strings(self, text_list: List[str]) -> List[Dict[str, str]]:
        """Look for potential Base64 strings, decode and report if readable."""
        b64_regex = re.compile(r'^[a-zA-Z0-9+/=]{8,1024}$')
        results = []
        
        # Split sentences into words to check individual words for base64
        all_words = []
        for s in text_list:
            all_words.extend(s.split())
        all_words = list(set(all_words))

        for w in all_words:
            # Strip common trailing punctuation in flags/texts
            w_clean = w.strip('.,:;()[]{} "\'')
            if b64_regex.match(w_clean) and len(w_clean) % 4 == 0:
                try:
                    decoded = base64.b64decode(w_clean.encode('ascii'), validate=True)
                    # Check if decoded is mostly printable
                    if all(chr(c) in string.printable for c in decoded):
                        results.append({
                            "encoded": w_clean,
                            "decoded": decoded.decode('utf-8', errors='ignore')
                        })
                except Exception:
                    pass
        return results

    def find_hex_strings(self, text_list: List[str]) -> List[Dict[str, str]]:
        """Find hex-encoded strings and attempt decoding."""
        hex_regex = re.compile(r'^(?:0x)?([a-fA-F0-9]{8,2048})$')
        results = []
        
        all_words = []
        for s in text_list:
            all_words.extend(s.split())
        all_words = list(set(all_words))

        for w in all_words:
            w_clean = w.strip('.,:;()[]{} "\'')
            match = hex_regex.match(w_clean)
            if match:
                hex_body = match.group(1)
                if len(hex_body) % 2 == 0:
                    try:
                        decoded = bytes.fromhex(hex_body)
                        if all(chr(c) in string.printable for c in decoded):
                            results.append({
                                "encoded": w_clean,
                                "decoded": decoded.decode('utf-8', errors='ignore')
                            })
                    except:
                        pass
        return results

    def find_interesting_keywords(self, text_list: List[str]) -> List[Dict[str, str]]:
        """Scan strings for interesting words and report occurrences."""
        results = []
        for s in text_list:
            for kw in self.KEYWORDS:
                if kw.lower() in s.lower():
                    results.append({
                        "keyword": kw,
                        "context": s.strip()
                    })
        return results

    def analyze(self) -> Dict[str, Any]:
        """Perform full string analysis."""
        ascii_strs = self.extract_ascii_strings()
        unicode_strs = self.extract_unicode_strings()
        
        all_strs = list(set(ascii_strs + unicode_strs))
        
        flags = self.find_flag_patterns(all_strs)
        urls = self.find_urls(all_strs)
        emails = self.find_emails(all_strs)
        b64 = self.find_base64_strings(all_strs)
        hex_decoded = self.find_hex_strings(all_strs)
        keywords = self.find_interesting_keywords(all_strs)

        return {
            "ascii_strings_count": len(ascii_strs),
            "unicode_strings_count": len(unicode_strs),
            "flags_found": flags,
            "urls_found": urls,
            "emails_found": emails,
            "base64_strings": b64,
            "hex_strings": hex_decoded,
            "keyword_contexts": keywords
        }
