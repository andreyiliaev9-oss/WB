"""
Text normalization and small helpers used by the filters and AI.
Goal: defeat common spam-evasion tricks such as inserted spaces,
punctuation, zero-width characters, leetspeak and repeated letters.
"""
import re
import unicodedata

# Cyrillic <-> Latin look-alike substitutions commonly abused by spammers.
LEET_MAP = {
    "а": "a", "А": "a",
    "е": "e", "Е": "e",
    "о": "o", "О": "o",
    "с": "c", "С": "c",
    "р": "p", "Р": "p",
    "х": "x", "Х": "x",
    "у": "y", "У": "y",
    "к": "k", "К": "k",
    "м": "m", "М": "m",
    "н": "h", "Н": "h",
    "в": "b", "В": "b",
    "т": "t", "Т": "t",
    "з": "3", "З": "3",
    "і": "i", "І": "i",
    "ш": "w", "Ш": "w",
    "щ": "w", "Щ": "w",
}

# Invisible / zero-width characters that spammers insert between letters.
INVISIBLE_RE = re.compile(
    "[\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u00ad\u034f\u061c]",
    re.UNICODE,
)

# Keep only alphanumerics (any language) for the "condensed" form.
_NON_ALNUM = re.compile(r"[^\w\u0400-\u04ff]+", re.UNICODE)

_REPEAT_RE = re.compile(r"(.)\1{2,}")  # 3+ identical consecutive chars


def strip_invisible(text: str) -> str:
    return INVISIBLE_RE.sub("", text)


def apply_leet(text: str) -> str:
    return "".join(LEET_MAP.get(ch, ch) for ch in text)


def remove_diacritics(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def condense(text: str) -> str:
    """
    Produce a compact, obfuscation-resistant form of `text`:
    lower-cased, invisible chars removed, diacritics stripped,
    leetspeak normalized, all non-alphanumerics removed.
    Use this to match a pattern against an evaded message.
    """
    text = strip_invisible(text)
    text = text.lower()
    text = remove_diacritics(text)
    text = apply_leet(text)
    return _NON_ALNUM.sub("", text)


def condense_pattern(pattern: str) -> str:
    """Same compaction for a rule pattern so both sides compare fairly."""
    return condense(pattern)


def collapse_repeats(text: str, max_run: int = 2) -> str:
    """Reduce long repeated-character runs, e.g. 'каааазино' -> 'каазино'."""
    def repl(m):
        return m.group(1) * max_run
    return _REPEAT_RE.sub(repl, text)


def extract_urls(text: str):
    """Return list of (url, domain) tuples found in `text`."""
    from urllib.parse import urlparse
    matches = re.findall(r"https?://[^\s)\]<>]+", text, re.IGNORECASE)
    results = []
    for m in matches:
        # strip trailing punctuation
        m = m.rstrip(".,;:!?")
        domain = urlparse(m).netloc.lower()
        if domain.startswith("www."):
            domain = domain[4:]
        results.append((m, domain))
    return results


def looks_like_tg_link(text: str):
    """Detect telegram invites / usernames."""
    return re.findall(r"(?:t\.me|telegram\.me|@)[A-Za-z0-9_]{4,}", text, re.IGNORECASE)
