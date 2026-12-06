"""Unified diff parsing shared by the security scan, the slop heuristics and the AGENTS.md policy check (gitbills
src/diff.js).

Hunks are read by their declared line counts, so a changed line that looks like a header is still a changed line.
"""
from __future__ import annotations

import re

from .text import decode_utf8, js_len, utf16_key

MAX_DIFF_BYTES = 1_048_576
_A = re.ASCII
_HUNK_RE = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@', _A)
_HEADER_PAIR_RE = re.compile(r'^("(?:\\[^\n]|[^"\\])*"|a/[^\n]*?) ("(?:\\[^\n]|[^"\\])*"|b/[^\n]*)$', _A)
_QUOTED_RE = re.compile(r'^"((?:\\[^\n]|[^"\\])*)"(?:\t[^\n]*)?$', _A)
_RAW_BREAK_RE = re.compile('[\r\u2028\u2029]')
_META_RE = re.compile(r'^(?:index |similarity index |dissimilarity index |old mode |new mode |new file mode |'
                      r'deleted file mode |copy from |copy to |rename from |rename to )', _A)
_MODE_RE = re.compile(r'^(new file mode|deleted file mode|old mode|new mode) ([0-7]{6})$', _A)
_INDEX_MODE_RE = re.compile(r' ([0-7]{6})$', _A)
_BINARY_RE = re.compile(r'^Binary files [^\n]{1,4096} differ$', _A)
_OCT_RE = re.compile(r'^[0-7]{1,3}', _A)
_GIT_ESCAPES = {'a': 7, 'b': 8, 't': 9, 'n': 10, 'v': 11, 'f': 12, 'r': 13, '"': 34, '\\': 92}
_MAX_PROBLEMS = 16
_UNDEFINED = object()


def unquote_path(raw: str, strip: bool = True):
    """A path from a diff header: git's C-quoting undone (octal bytes read as UTF-8), a/ or b/ dropped.

    None for /dev/null; the _UNDEFINED sentinel for a malformed path.
    """
    s = raw
    if s.startswith('"'):
        m = _QUOTED_RE.match(s)
        if not m:
            return _UNDEFINED
        out = bytearray()
        c = m.group(1)
        i = 0
        while i < len(c):
            if c[i] != '\\':
                out += c[i].encode('utf-8', 'surrogatepass')
                i += 1
                continue
            oct_m = _OCT_RE.match(c[i + 1:i + 4])
            if oct_m:
                out.append(int(oct_m.group(0), 8) & 0xFF)
                i += 1 + len(oct_m.group(0))
                continue
            e = c[i + 1] if i + 1 < len(c) else ''
            if e not in _GIT_ESCAPES:
                return _UNDEFINED
            out.append(_GIT_ESCAPES[e])
            i += 2
        s = decode_utf8(bytes(out))
    else:
        tab = s.find('\t')
        if tab >= 0:
            s = s[:tab]
    if s == '/dev/null':
        return None
    if strip and (s.startswith('a/') or s.startswith('b/')):
        s = s[2:]
    return s if s else _UNDEFINED


def _new_file(old_path=None, new_path=None):
    return {'oldPath': old_path, 'newPath': new_path, 'path': None, 'isNew': False, 'isDeleted': False,
            'isBinary': False, 'renamedFrom': None, 'oldMode': None, 'newMode': None, 'sawOld': False,
            'sawNew': False, 'hunks': 0, 'added': [], 'removed': [], 'context': []}


def parse_diff(text) -> dict:
    """Parse a unified diff (git diff or diff -u). Never raises."""
    lines = ('' if text is None else str(text)).split('\n')
    files: list = []
    problems: list = []
    st = {'file': None, 'hunk': None, 'binary': False, 'added': 0, 'removed': 0}

    def problem(kind, line):
        if len(problems) < _MAX_PROBLEMS:
            problems.append({'kind': kind, 'line': line})

    def start():
        f = _new_file()
        files.append(f)
        st['file'], st['hunk'], st['binary'] = f, None, False
        return f

    def set_path(side, raw, line, strip=True):
        p = unquote_path(raw, strip)
        if p is _UNDEFINED:
            problem('malformed_path', line)
        else:
            st['file'][side] = p
        return p

    def add_line(text_line, new_line, diff_line):
        st['added'] += 1
        st['file']['added'].append({'text': text_line, 'line': new_line, 'diffLine': diff_line})

    n_lines = len(lines)
    for i, raw in enumerate(lines):
        line = raw[:-1] if raw.endswith('\r') else raw
        dl = i + 1
        hunk, file = st['hunk'], st['file']
        if hunk and (hunk['oldRem'] > 0 or hunk['newRem'] > 0):
            c = line[:1]
            if c == '+':
                add_line(line[1:], hunk['next'], dl)
                hunk['next'] += 1
                hunk['newRem'] -= 1
                continue
            if c == '-':
                st['removed'] += 1
                file['removed'].append(line[1:])
                hunk['oldRem'] -= 1
                continue
            if c == ' ' or (line == '' and i < n_lines - 1):
                file['context'].append({'text': line[1:], 'line': hunk['next']})
                hunk['oldRem'] -= 1
                hunk['newRem'] -= 1
                hunk['next'] += 1
                continue
            if line.startswith('\\'):
                continue
            problem('hunk_count_mismatch', dl)
            st['hunk'] = None
        if line.startswith('\\'):
            continue
        if line.startswith('diff --git '):
            header = line[11:]
            pair = _HEADER_PAIR_RE.match(header) if js_len(header) <= 4096 and not _RAW_BREAK_RE.search(header) else None
            start()
            if pair:
                set_path('oldPath', pair.group(1), dl)
                set_path('newPath', pair.group(2), dl)
            else:
                problem('malformed_header', dl)
            continue
        if st['binary']:
            continue
        file = st['file']
        if line.startswith('@@'):
            m = _HUNK_RE.match(line)
            if not m:
                problem('malformed_hunk', dl)
                st['hunk'] = None
                continue
            if not file:
                file = start()
                problem('missing_file_header', dl)
            file['hunks'] += 1
            st['hunk'] = {'oldRem': 1 if m.group(2) is None else int(m.group(2)),
                          'newRem': 1 if m.group(4) is None else int(m.group(4)), 'next': int(m.group(3))}
            continue
        if line.startswith('--- ') and (lines[i + 1] if i + 1 < n_lines else '').startswith('+++ '):
            if not file or file['sawOld'] or file['hunks'] > 0:
                file = start()
            p = set_path('oldPath', line[4:], dl)
            file['sawOld'] = True
            if p is None:
                file['isNew'] = True
            continue
        if line.startswith('+++ ') and file and file['sawOld'] and not file['sawNew'] and file['hunks'] == 0:
            p = set_path('newPath', line[4:], dl)
            file['sawNew'] = True
            if p is None:
                file['isDeleted'] = True
            continue
        if file and file['hunks'] == 0 and _META_RE.match(line):
            mode = _MODE_RE.match(line)
            if mode:
                kind, value = mode.group(1), mode.group(2)
                if kind == 'new file mode':
                    file['isNew'], file['newMode'] = True, value
                elif kind == 'deleted file mode':
                    file['isDeleted'], file['oldMode'] = True, value
                elif kind == 'old mode':
                    file['oldMode'] = value
                else:
                    file['newMode'] = value
            elif line.startswith('index '):
                idx = _INDEX_MODE_RE.search(line)
                if idx and file['newMode'] is None:
                    file['newMode'] = idx.group(1)
            elif line.startswith('rename from ') or line.startswith('copy from '):
                p = set_path('oldPath', re.sub(r'^(?:rename|copy) from ', '', line, count=1), dl, False)
                if line.startswith('rename') and isinstance(p, str):
                    file['renamedFrom'] = p
            elif line.startswith('rename to ') or line.startswith('copy to '):
                set_path('newPath', re.sub(r'^(?:rename|copy) to ', '', line, count=1), dl, False)
            continue
        if file and (line == 'GIT binary patch' or _BINARY_RE.match(line)):
            file['isBinary'] = True
            st['binary'] = line == 'GIT binary patch'
            continue
        if line.startswith('Submodule '):
            continue
        if line == '' and i == n_lines - 1:
            continue
        if line.startswith('+') and file:
            problem('change_outside_hunk', dl)
            add_line(line[1:], None, dl)
            continue
        if line.startswith('-') and file:
            problem('change_outside_hunk', dl)
            st['removed'] += 1
            file['removed'].append(line[1:])
            continue
        if line and file:
            problem('malformed_line', dl)
    hunk = st['hunk']
    if hunk and (hunk['oldRem'] > 0 or hunk['newRem'] > 0):
        problem('hunk_count_mismatch', n_lines)
    for f in files:
        f['path'] = f['newPath'] if f['newPath'] is not None else f['oldPath']
    paths = sorted({f['path'] for f in files if isinstance(f['path'], str)}, key=utf16_key)
    return {'files': files, 'paths': paths, 'linesAdded': st['added'], 'linesRemoved': st['removed'], 'problems': problems}


_TEST_PATH_RE = re.compile(r'(?:^|/)(?:tests?|__tests__|specs?|e2e|fixtures?|testdata)/|'
                           r'(?:\.test\.|\.spec\.|_test\.|(?:^|/)test_)[^/]*\Z', re.I | _A)
_DOC_PATH_RE = re.compile(r'\.(?:md|mdx|markdown|rst|txt|adoc)$|(?:^|/)docs?/', re.I | _A)
_WORKFLOW_PATH_RE = re.compile(r'(?:^|/)\.github/workflows/[^/]+\.ya?ml\Z|(?:^|/)action\.ya?ml\Z', re.I | _A)
_PACKAGE_RE = re.compile(r'(?:^|/)package\.json\Z', _A)
_PY_RE = re.compile(r'\.py\Z', re.I | _A)
_JS_RE = re.compile(r'\.[cm]?[jt]sx?\Z', re.I | _A)


def is_test_path(p) -> bool:
    return bool(_TEST_PATH_RE.search(p or ''))


def is_doc_path(p) -> bool:
    return bool(_DOC_PATH_RE.search(p or ''))


def is_workflow_path(p) -> bool:
    return bool(_WORKFLOW_PATH_RE.search(p or ''))


def is_package_json_path(p) -> bool:
    return bool(_PACKAGE_RE.search(p or ''))


def is_python_path(p) -> bool:
    return bool(_PY_RE.search(p or ''))


def is_js_path(p) -> bool:
    return bool(_JS_RE.search(p or ''))


_DRIVE_RE = re.compile(r'^[A-Za-z]:', _A)
_CTRL_RE = re.compile(r'[\x00-\x1f\x7f]', _A)
_DOTGIT_RE = re.compile(r'^\.git[. ]*\Z', re.I | _A)
_GIT8_RE = re.compile(r'^git~1(?:\.|$)', re.I | _A)


def is_unsafe_path(p) -> bool:
    """A path that escapes the repository or writes into .git."""
    if not isinstance(p, str) or not p:
        return True
    if p.startswith('/') or '\\' in p or _DRIVE_RE.search(p) or _CTRL_RE.search(p):
        return True
    return any(not seg or seg in ('.', '..') or _DOTGIT_RE.search(seg) or _GIT8_RE.search(seg) for seg in p.split('/'))
