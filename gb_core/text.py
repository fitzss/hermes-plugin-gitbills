"""Text helpers shared by every command (gitbills src/text.js): display text, Markdown code spans, ASCII JSON, SHA-256.

JavaScript measures and slices strings in UTF-16 code units and trims a fixed whitespace set; the js_* helpers do the
same here, so both implementations give the same answer byte for byte.
"""
from __future__ import annotations

import hashlib
import json
import re

_HIDDEN_RANGES = (
    (0x00, 0x1F), (0x7F, 0x9F), (0xAD, 0xAD), (0x34F, 0x34F), (0x61C, 0x61C), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180E, 0x180E), (0x200B, 0x200F), (0x2028, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164), (0xD800, 0xDFFF),
    (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF9, 0xFFFB), (0xE0000, 0xE007F),
)
_SPACE_LIKE = {0x09, 0x0A, 0x0B, 0x0C, 0x0D}
# What JavaScript's String.prototype.trim removes.
JS_WS = ''.join(chr(c) for c in (0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028,
                                 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF))


class GitBillsError(Exception):
    """An error with a stable code (invalid_repo, diff_too_large, not_found, ...)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def fail(code: str, message: str):
    raise GitBillsError(code, message)


def is_hidden_code_point(cp: int) -> bool:
    return any(a <= cp <= b for a, b in _HIDDEN_RANGES)


def js_trim(s: str) -> str:
    return s.strip(JS_WS)


def js_len(s: str) -> int:
    """Length in UTF-16 code units (JavaScript's .length)."""
    return len(s.encode('utf-16-le', 'surrogatepass')) // 2


def js_slice(s: str, n: int) -> str:
    """The first n UTF-16 code units (JavaScript's s.slice(0, n)); may end in half a surrogate pair, as there."""
    if len(s) <= n // 2 or js_len(s) <= n:
        return s
    return s.encode('utf-16-le', 'surrogatepass')[:2 * n].decode('utf-16-le', 'surrogatepass')


def utf16_key(s: str) -> bytes:
    """Sort key in UTF-16 code-unit order (JavaScript's default string sort)."""
    return s.encode('utf-16-be', 'surrogatepass')


def display_text(value, max_len: int = 200) -> str:
    """One line of untrusted text: tabs and line breaks as spaces, hidden characters as [U+XXXX], max_len code points."""
    out = []
    for n, ch in enumerate('' if value is None else str(value)):
        if n == max_len:
            out.append('...')
            break
        cp = ord(ch)
        out.append(' ' if cp in _SPACE_LIKE else '[U+%04X]' % cp if is_hidden_code_point(cp) else ch)
    return js_trim(''.join(out))


def md_code(value, max_len: int = 120) -> str:
    """Untrusted text as one Markdown code span: nothing in it can render, link or mention."""
    s = display_text(value, max_len).replace('`', "'").replace('|', '/')
    return '`%s`' % (s or '?')


def ascii_json(value) -> str:
    return json.dumps(value, indent=2, ensure_ascii=True)


def sha256_hex(data) -> str:
    return hashlib.sha256(data.encode('utf-8') if isinstance(data, str) else data).hexdigest()


_SURROGATE_RE = re.compile('[\ud800-\udfff]')


def has_lone_surrogate(s: str) -> bool:
    return _SURROGATE_RE.search(s) is not None


def decode_utf8(data: bytes) -> str:
    """Bytes as text: UTF-8, invalid sequences replaced, a leading byte-order mark kept."""
    return data.decode('utf-8', 'replace')


def js_num(x) -> str:
    """A number as JavaScript prints it (20, not 20.0)."""
    if isinstance(x, float) and x.is_integer():
        return str(int(x))
    return str(x)
