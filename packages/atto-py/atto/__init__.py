"""Atto for Python.

    from atto import AttoClient, scan_text, sanitize_text, wrap_untrusted

    atto = AttoClient()                       # ATTO_API_URL / ATTO_API_KEY, or a self-hosted atto-server
    d = atto.verdict(url="https://example.com/install", action="install")
    if d["decision"] == "block": ...

    hits = scan_text(page_text)               # local, offline: same patterns as the JS engine
"""

from .client import AttoClient, AttoError
from .local import scan_text, injection_score, strip_invisible, sanitize_text, wrap_untrusted, invisible_stats, decode_tag_chars, PATTERNS

__version__ = "0.1.0"
__all__ = [
    "AttoClient", "AttoError", "scan_text", "injection_score", "strip_invisible", "sanitize_text",
    "wrap_untrusted", "invisible_stats", "decode_tag_chars", "PATTERNS", "__version__",
]
