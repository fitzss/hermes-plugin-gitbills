"""Standing inputs (gitbills src/vouch.js): VOUCHED.td trust lists, commit-pinned `/gitbills vouch <sha>` commands,
and the owner/repo#N, login and SHA syntax every command checks."""
from __future__ import annotations

import re

from .slop import fold
from .text import fail, is_hidden_code_point, js_trim, utf16_key

VOUCH_FILES = ('.github/VOUCHED.td', 'VOUCHED.td')
VOUCH_MAX_BYTES = 262_144
_A = re.ASCII
# \Z, never $: Python's $ also matches before a final newline, which JavaScript's does not.
_OWNER_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\Z', _A)
_NAME_RE = re.compile(r'^[A-Za-z0-9_.-]{1,100}\Z', _A)
_LOGIN_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}\Z', _A)
# A VOUCHED.td entry: a login, or an app's bot account (dependabot[bot]), listed (or denounced) like anyone else.
_ENTRY_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}(?:\[bot\])?\Z', _A)
_SHA_RE = re.compile(r'^[0-9a-fA-F]{40}\Z', _A)
_SHORT_SHA_RE = re.compile(r'^[0-9a-fA-F]{4,39}\Z', _A)
_PR_URL_RE = re.compile(r'^https://(?:www\.)?(?:github|gitbills)\.com/([^/?#\x00-\x20\x7f]+)/([^/?#\x00-\x20\x7f]+)/pulls?/([0-9]{1,9})(?:[/?#][^\x00-\x20\x7f]*)?\Z', re.I | _A)
_REPO_URL_RE = re.compile(r'^https://(?:www\.)?(?:github|gitbills)\.com/([^/?#\x00-\x20\x7f]+)/([^/?#\x00-\x20\x7f]+?)(?:\.git)?/?\Z', re.I | _A)
_PR_REF_RE = re.compile(r'^([^#\x00-\x20\x7f]+)#([0-9]{1,9})\Z', _A)
# `/gitbills vouch <sha>` (optionally `--scout`), as gitbills, the GitBills Action and the GitBills App read it.
_VOUCH_COMMENT_RE = re.compile(r'^/gitbills[ \t]+vouch[ \t]+([0-9a-fA-F]{40})(?:[ \t]+(--scout))?[ \t]*\Z', _A)
_REPO_HELP = 'Use OWNER/REPO (or https://github.com/OWNER/REPO): letters, digits, ., _ and -.'


def clean_repo(value) -> str:
    """owner/repo, lowercased, from OWNER/REPO or a github.com / gitbills.com URL. Raises invalid_repo."""
    s = js_trim(value) if isinstance(value, str) else ''
    url = _REPO_URL_RE.search(s)
    if url:
        s = '%s/%s' % (url.group(1), url.group(2))
    parts = s.split('/')
    if (len(parts) != 2 or not _OWNER_RE.search(parts[0]) or not _NAME_RE.search(parts[1]) or parts[1] in ('.', '..')
            or parts[1].endswith('.git')):
        fail('invalid_repo', 'Not a repository: ' + _REPO_HELP)
    return s.lower()


def parse_pr_ref(value) -> tuple:
    """(repo, number) from owner/repo#N or a pull request URL on github.com or gitbills.com. Raises invalid_pr."""
    s = js_trim(value) if isinstance(value, str) else ''
    url = _PR_URL_RE.search(s)
    if url:
        repo, num = '%s/%s' % (url.group(1), url.group(2)), url.group(3)
    else:
        m = _PR_REF_RE.search(s)
        if not m:
            fail('invalid_pr', 'Name the pull request as OWNER/REPO#N or https://github.com/OWNER/REPO/pull/N.')
        repo, num = m.group(1), m.group(2)
    number = int(num)
    if number < 1:
        fail('invalid_pr', 'The pull request number must be 1 or more.')
    return clean_repo(repo), number


def clean_login(value) -> str:
    s = js_trim(value) if isinstance(value, str) else ''
    if s.startswith('@'):
        s = s[1:]
    if not _LOGIN_RE.search(s):
        fail('invalid_login', 'A GitHub login is 1 to 39 letters, digits or single hyphens, not starting or ending with a hyphen.')
    return s


def clean_sha(value) -> str:
    """A full 40-hex commit SHA, lowercased; short prefixes are refused. Raises invalid_sha."""
    s = js_trim(value) if isinstance(value, str) else ''
    if not _SHA_RE.search(s):
        if _SHORT_SHA_RE.search(s):
            fail('invalid_sha', '"%s" is a short SHA: a vouch pins one exact commit, so pass all 40 hex characters (git rev-parse HEAD).' % s)
        fail('invalid_sha', 'Pass the full 40-hex commit SHA of the pull request head (git rev-parse HEAD, or gitbills receipt OWNER/REPO#N).')
    return s.lower()


def vouch_command(sha, scout: bool = False) -> str:
    return '/gitbills vouch %s%s' % (clean_sha(sha), ' --scout' if scout else '')


def parse_vouch_comment(body):
    """{'sha', 'scout'} when the comment's first non-blank line is a `/gitbills vouch` command; else None."""
    for raw in ('' if body is None else str(body)).split('\n'):
        line = js_trim(re.sub(r'\r$', '', raw))
        if line:
            m = _VOUCH_COMMENT_RE.search(line)
            return {'sha': m.group(1).lower(), 'scout': m.group(2) is not None} if m else None
    return None


_DASHES_RE = re.compile('[\u2010-\u2015\u2212\ufe58\ufe63\uff0d]')
_LINE_SPLIT_RE = re.compile('\r\n|[\n\r\v\f\u0085\u2028\u2029]')
_DENOUNCE_RE = re.compile(r'^-[ \t]*@?([A-Za-z0-9-]{1,39})(?:[ \t]|$)', _A)
_EDGE_WS_RE = re.compile(r'^[ \t]+|[ \t]+$', _A)


def _unsafe_line(line):
    return any(ord(ch) != 0x09 and is_hidden_code_point(ord(ch)) for ch in line)


def _read_entry(token):
    t = token[1:] if token.startswith('@') else token
    platform = 'github'
    colon = t.find(':')
    if colon >= 0:
        platform = t[:colon].lower()
        t = t[colon + 1:]
        if t.startswith('@'):
            t = t[1:]
    if platform != 'github':
        return {'other': True}
    return {'login': t.lower()} if _ENTRY_RE.search(t) else None


def parse_vouched_td(text) -> dict:
    """A VOUCHED.td list: `login` (or `app[bot]`) vouches, `-login` denounces (a denouncement anywhere wins)."""
    vouched, denounced = set(), set()
    ignored = other = unsafe = 0
    lines = _LINE_SPLIT_RE.split('' if text is None else str(text))[:10_000]
    if lines and lines[0].startswith('\ufeff'):
        lines[0] = lines[0][1:]
    for raw in lines:
        line = _EDGE_WS_RE.sub('', raw)
        if not line or line.startswith('#'):
            continue
        if _unsafe_line(line):
            unsafe += 1
        else:
            deny = line.startswith('-')
            entry = _read_entry(re.split(r'[ \t]', line[1:] if deny else line, maxsplit=1)[0])
            if entry and entry.get('login'):
                (denounced if deny else vouched).add(entry['login'])
                continue
            if entry and entry.get('other'):
                other += 1
                continue
        folded = _DASHES_RE.sub('-', fold(line))
        m = _DENOUNCE_RE.search(folded)
        if m and _LOGIN_RE.search(m.group(1)):
            denounced.add(m.group(1).lower())
        else:
            ignored += 1
    d = sorted(denounced, key=utf16_key)
    v = sorted((x for x in vouched if x not in denounced), key=utf16_key)
    return {'vouched': v, 'denounced': d, 'ignored_lines': ignored, 'other_platform_lines': other, 'unsafe_lines': unsafe}


def lookup_vouched_td(lst, login) -> str:
    """'denounced', 'vouched' or 'unlisted' for a login in a VOUCHED.td text or parse_vouched_td result."""
    parsed = parse_vouched_td(lst) if isinstance(lst, str) else lst
    who = js_trim(login) if isinstance(login, str) else ''
    if who.startswith('@'):
        who = who[1:]
    who = who.lower()
    if not _ENTRY_RE.search(who):
        return 'unlisted'
    if who in parsed['denounced']:
        return 'denounced'
    return 'vouched' if who in parsed['vouched'] else 'unlisted'
