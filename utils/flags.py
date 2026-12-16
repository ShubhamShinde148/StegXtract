"""
Shared CTF flag detection for every StegXtract analyzer.

Two tiers of patterns are used:

1. Known prefixes (``flag{``, ``picoCTF{``, ``HTB{`` ...) plus any prefix the
   user registers with :func:`register_prefixes` (``--flag-format``).
   These are matched anywhere, so ``secret.txtflag{x}`` yields ``flag{x}``.
2. A generic ``word{...}`` pattern, accepted only when the content looks
   like a real flag (mostly letters/digits/underscores, few symbols).
   This keeps random bytes from LSB planes or compressed data from
   producing hundreds of fake "flags".
"""

import re
from typing import Iterable, List, Union

# Prefixes seen in common CTF platforms and events.
_DEFAULT_PREFIXES = [
    "flag", "ctf", "key", "secret",
    "picoCTF", "HTB", "THM", "DUCTF", "corctf", "lactf", "uiuctf",
    "CSAW", "CSCTF", "TJCTF", "UMDCTF", "ACSC", "SEKAI", "hxp", "rgbCTF",
    "DawgCTF", "NahamCon",
]

_user_prefixes: List[str] = []

# Flag body: printable ASCII except braces and newlines, 1-200 chars.
_BODY = r"[\x20-\x7a\x7c\x7e]{1,200}?"
_GENERIC_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z][A-Za-z0-9_]{1,24})\{([\x20-\x7a\x7c\x7e]{3,120}?)\}"
)
_CTF_SUFFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z0-9_]{1,20}ctf)\{(" + _BODY + r")\}", re.IGNORECASE
)
_known_re = None


def _build_known_re():
    prefixes = sorted({p for p in _DEFAULT_PREFIXES + _user_prefixes if p}, key=len, reverse=True)
    alt = "|".join(re.escape(p) for p in prefixes)
    return re.compile(r"(?:" + alt + r")\{" + _BODY + r"\}", re.IGNORECASE)


def register_prefixes(prefixes: Iterable[str]) -> None:
    """Add custom flag prefixes (e.g. ``MYCTF`` for ``MYCTF{...}``)."""
    global _known_re
    for p in prefixes or []:
        p = str(p).strip().rstrip("{")
        if p and p not in _user_prefixes:
            _user_prefixes.append(p)
    _known_re = None


def _plausible_body(body: str) -> bool:
    """Return True when a generic ``word{body}`` match looks like a real flag."""
    if len(body) < 3:
        return False
    core = sum(1 for c in body if c.isalnum() or c in "_-")
    if core / len(body) < 0.8:
        return False
    # Characters like < > ^ ` | ~ \ / ; " ( ) [ ] almost never appear in flags
    # but are common in random printable noise.
    if any(not (c.isalnum() or c in "_- !?.@#$%&*+=:,'") for c in body):
        return False
    # Real flags usually contain letters; pure-digit bodies are rare noise.
    return any(c.isalpha() for c in body)


def find_flags(data: Union[str, bytes], generic: bool = True) -> List[str]:
    """Return unique flag-like strings found in *data*, in order of appearance.

    Bytes are decoded as latin-1, so non-printable bytes stay in place and
    break matches instead of being stripped and glued together.
    """
    global _known_re
    if not data:
        return []
    text = data.decode("latin-1") if isinstance(data, (bytes, bytearray)) else str(data)
    if _known_re is None:
        _known_re = _build_known_re()

    found: List[tuple] = []
    spans = []

    def overlaps(a: int, b: int) -> bool:
        return any(s < b and a < e for s, e in spans)

    # 1) "<Event>CTF{...}" first, so "BSidesCTF{x}" is not cut down to "CTF{x}".
    for m in _CTF_SUFFIX_RE.finditer(text):
        if _plausible_body(m.group(2)):
            found.append((m.start(), m.group(0)))
            spans.append(m.span())
    # 2) Known/user prefixes, matched anywhere ("secret.txtflag{x}" -> "flag{x}").
    for m in _known_re.finditer(text):
        if not overlaps(*m.span()):
            found.append((m.start(), m.group(0)))
            spans.append(m.span())
    if generic:
        for m in _GENERIC_RE.finditer(text):
            # Skip matches that overlap a known-prefix match (e.g. "txtflag{...}").
            if overlaps(*m.span()):
                continue
            if _plausible_body(m.group(2)) and m.group(1).lower() not in _NOT_FLAG_WORDS:
                found.append((m.start(), m.group(0)))
                spans.append(m.span())

    out: List[str] = []
    for _pos, f in sorted(found, key=lambda x: x[0]):
        if f not in out:
            out.append(f)
    return out


# Words that commonly precede braces in code/markup and are not flags.
_NOT_FLAG_WORDS = {
    "function", "if", "else", "for", "while", "switch", "return", "class",
    "struct", "union", "enum", "do", "try", "catch", "finally", "body",
    "html", "div", "span", "style", "media", "keyframes", "font", "rgb",
    "rgba", "url", "var", "let", "const", "import", "export", "default",
    "begin", "end", "xmp", "rdf", "xmlns", "adobe", "photoshop",
}


def printable_ratio(data: bytes) -> float:
    """Fraction of bytes that are printable ASCII or common whitespace."""
    if not data:
        return 0.0
    ok = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
    return ok / len(data)


def leading_text(data: bytes, min_len: int = 12) -> str:
    """Return the printable run at the start of *data* if it looks like text.

    The run must be at least *min_len* characters, use at least 5 distinct
    characters, and consist mostly of letters, digits and spaces. This
    rejects runs like ``UUUUUUUU`` that smooth image regions produce.
    """
    run = bytearray()
    for b in data:
        if 32 <= b <= 126 or b in (9, 10, 13):
            run.append(b)
        else:
            break
    if len(run) < min_len:
        return ""
    text = run.decode("ascii")
    if len(set(text)) < 5:
        return ""
    most_common = max(text.count(c) for c in set(text))
    if most_common / len(text) > 0.4:
        return ""
    wordish = sum(1 for c in text if c.isalnum() or c in " _-.,:;!?'\"/(){}")
    if wordish / len(text) < 0.85:
        return ""
    return text
