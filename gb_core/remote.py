"""Public reads of two fixed hosts: GitHub for gitbills_policy, gitbills_triage and gitbills_standing, and GitBills for
gitbills_work_feed and gitbills_par_scorecard.

api.github.com (GITHUB_API) and gitbills.com (GITBILLS_ORIGIN) only: no caller can name another host. No credentials
of any kind: no Authorization header is sent to either, and this code reads no environment variable. The one thing
taken from the environment is urllib's own: the standard proxy settings (HTTPS_PROXY and NO_PROXY, or the system proxy
on Windows and macOS), as any HTTP client honors them; a proxy's own login, when its URL names one, goes to that proxy
only, and the TLS certificate checked is still the host's own. Redirects are refused. Every request has one total
deadline once connected (a watchdog shuts its connection, since urllib's timeout only bounds each read; connecting has
the same timeout), every tool call one budget for all its requests (GitHub, GitBillsSite), and every answer is read up
to a byte cap. Neither host's own error text is ever echoed (a rate-limit answer names the caller's IP address);
answers are checked field by field before anything is shown. GitBillsSite reads only GET paths under
/pilot/v1/gitbills/ (GITBILLS_READ_PREFIX).
"""
from __future__ import annotations

import base64
import binascii
import http.client
import json
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from urllib.parse import urlsplit

from .text import GitBillsError, decode_utf8, fail, sha256_hex
from .version import USER_AGENT
from .vouch import clean_repo

GITHUB_API = 'https://api.github.com'
GITBILLS_ORIGIN = 'https://gitbills.com'
GITBILLS_READ_PREFIX = '/pilot/v1/gitbills/'
API_VERSION = '2022-11-28'
TIMEOUT_S = 8                           # one request, connect to last byte
BUDGET_S = 20.0                         # every request of one tool call
MAX_JSON_BYTES = 2_097_152              # a search answer, a folder listing
MAX_FILE_BYTES = 262_144                # AGENTS.md, VOUCHED.td: what a file may decode to
MAX_CONTENTS_BYTES = 524_288            # a contents answer: MAX_FILE_BYTES in base64, with its metadata
MAX_PULLS_BYTES = 12_582_912            # 25 open pull requests, bodies (up to 65,536 characters each) included
RATE_HEADERS = ('x-ratelimit-limit', 'x-ratelimit-remaining', 'x-ratelimit-reset', 'x-ratelimit-resource',
                'retry-after')
DEFAULT_OPENER = None                   # tests put an object with open(request, timeout=...) here
_A = re.ASCII
_PATH_RE = re.compile(r'^/[A-Za-z0-9._~/%:?=&+,@-]{0,2000}\Z', _A)
_HEADER_VALUE_RE = re.compile(r'^[A-Za-z0-9_.-]{1,40}\Z', _A)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise GitBillsError('redirected', 'GitHub answered HTTP %s with a redirect, which is refused: the repository '
                            'may have been renamed or transferred; use its current OWNER/REPO.' % code)


def _shut(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


class _Watch:
    """One request's total deadline: when it passes, every connection the request opened is shut."""

    def __init__(self, seconds):
        self.socks, self.fired, self._lock = [], False, threading.Lock()
        self._timer = threading.Timer(seconds, self._fire)
        self._timer.daemon = True
        self._timer.start()

    def add(self, sock):
        with self._lock:
            self.socks.append(sock)
            fired = self.fired
        if fired:
            _shut(sock)

    def _fire(self):
        with self._lock:
            self.fired = True
            socks = list(self.socks)
        for s in socks:
            _shut(s)

    def cancel(self):
        self._timer.cancel()


def _opener(watch):
    """urllib with redirects refused and every socket it connects handed to the watch."""
    class Conn(http.client.HTTPConnection):
        def connect(self):
            super().connect()
            watch.add(self.sock)

    class SecureConn(http.client.HTTPSConnection):
        def connect(self):
            super().connect()
            watch.add(self.sock)

    class Plain(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(Conn, req)

    class Secure(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(SecureConn, req, context=self._context)

    return urllib.request.build_opener(_NoRedirect, Plain, Secure)


def _rate_headers(res):
    """The rate-limit headers of an answer, each only when it has a plain value."""
    headers, out = getattr(res, 'headers', None), {}
    for name in RATE_HEADERS:
        try:
            value = headers.get(name) if headers is not None else None
        except Exception:  # noqa: BLE001 - an odd headers object names nothing
            value = None
        if isinstance(value, str) and _HEADER_VALUE_RE.match(value.strip()):
            out[name] = value.strip()
    return out


def _github_headers():
    return {'User-Agent': USER_AGENT, 'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': API_VERSION}


def _gitbills_headers():
    return {'User-Agent': USER_AGENT, 'Accept': 'application/json'}


def request_json(url, timeout_s=TIMEOUT_S, max_bytes=MAX_JSON_BYTES, opener=None, headers=None,
                 method='GET', data=None) -> dict:
    """One bounded HTTP JSON call: {'status', 'json' (None when not JSON), 'headers' (RATE_HEADERS present)}.
    headers: request headers (default: GitHub's). Raises GitBillsError: timeout, network_error, redirected,
    response_too_large."""
    host = urlsplit(url).netloc
    req = urllib.request.Request(url, data=data, headers=dict(headers or _github_headers()), method=method)
    watch = _Watch(timeout_s)
    try:
        try:
            res = (opener or _opener(watch)).open(req, timeout=timeout_s)
        except urllib.error.HTTPError as e:
            res = e
        except GitBillsError:
            raise
        except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as e:
            if watch.fired or isinstance(e, TimeoutError) or 'timed out' in str(e):
                fail('timeout', 'No answer from %s within %g s.' % (host, timeout_s))
            fail('network_error', 'Could not reach %s.' % host)
        try:
            read1 = getattr(res, 'read1', None)
            if read1 is None:
                raw = res.read(max_bytes + 1)
            else:
                chunks, n = [], 0
                while n <= max_bytes:
                    b = read1(min(65_536, max_bytes + 1 - n))
                    if not b:
                        break
                    chunks.append(b)
                    n += len(b)
                raw = b''.join(chunks)
        except (OSError, http.client.HTTPException, ValueError) as e:
            fail('timeout' if watch.fired or isinstance(e, TimeoutError) else 'network_error',
                 'The answer from %s could not be read.' % host)
        finally:
            try:
                res.close()
            except Exception:  # noqa: BLE001 - closing a failed answer
                pass
    finally:
        watch.cancel()
    if watch.fired:
        fail('timeout', 'The answer from %s could not be read within %g s.' % (host, timeout_s))
    if raw is None or len(raw) > max_bytes:
        fail('response_too_large', 'The answer from %s is over %d bytes.' % (host, max_bytes))
    try:
        parsed = json.loads(decode_utf8(raw))
    except (ValueError, RecursionError):
        parsed = None
    status = getattr(res, 'status', None) or getattr(res, 'code', None)
    if status is None:
        try:
            status = res.getcode()
        except Exception:  # noqa: BLE001
            status = None
    return {'status': status, 'json': parsed, 'headers': _rate_headers(res)}


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


class GitHub:
    """The public GitHub API for one tool call: every request inside one budget (seconds from now), with the count of
    requests made and the last rate-limit headers GitHub sent."""

    def __init__(self, budget_s=BUDGET_S, opener=None, origin=None):
        self.deadline = time.monotonic() + max(0.0, budget_s)
        self.opener = opener if opener is not None else DEFAULT_OPENER
        self.origin = origin if origin is not None else GITBILLS_ORIGIN
        self.requests = 0
        self.rate = {}

    def get(self, path, max_bytes=MAX_JSON_BYTES) -> dict:
        """GET GITHUB_API + path (path: '/repos/...', already quoted): request_json's answer."""
        if (not isinstance(path, str) or not _PATH_RE.match(path) or '//' in path or '/../' in path
                or '/./' in path):
            fail('invalid_request', 'Not a GitHub API path.')
        left = self.deadline - time.monotonic()
        if left <= 0:
            fail('timeout', 'No time was left for another GitHub request in this call.')
        self.requests += 1                                # every request sent counts, answered or not
        r = request_json(GITHUB_API + path, min(TIMEOUT_S, left), max_bytes, self.opener)
        if r['headers']:
            self.rate = dict(r['headers'])
        return r

    def rate_limit(self):
        """{'limit', 'remaining', 'reset' (Unix time), 'resource'} from the last answer, or None."""
        h = self.rate
        out = {}
        for key, name in (('limit', 'x-ratelimit-limit'), ('remaining', 'x-ratelimit-remaining'),
                          ('reset', 'x-ratelimit-reset')):
            if h.get(name, '').isdigit():
                out[key] = int(h[name])
        if h.get('x-ratelimit-resource'):
            out['resource'] = h['x-ratelimit-resource']
        return out or None


def http_fail(r, what):
    """Raise the GitBillsError for an answer that is not a 200: not_found, rate_limited, forbidden, unavailable or
    http_error. GitHub's own message is never echoed."""
    status, h = r.get('status'), r.get('headers') or {}
    j = r.get('json')
    message = j.get('message') if isinstance(j, dict) and isinstance(j.get('message'), str) else ''
    if status == 404:
        fail('not_found', '%s was not found on GitHub (or it is private).' % what)
    if status == 429 or (status == 403 and (h.get('x-ratelimit-remaining') == '0' or 'rate limit' in message.lower())):
        when = ''
        if h.get('retry-after', '').isdigit():
            when = ' (GitHub asks to wait %s s)' % h['retry-after']
        elif h.get('x-ratelimit-reset', '').isdigit():
            when = ' (it resets at %s UTC)' % time.strftime('%H:%M', time.gmtime(int(h['x-ratelimit-reset'])))
        fail('rate_limited', 'GitHub rate-limited this request%s. Without credentials GitHub allows 60 requests an '
             'hour per IP address, and 10 searches a minute; try again later.' % when)
    if status == 403:
        fail('forbidden', 'GitHub refused the request for %s (HTTP 403).' % what)
    if status == 451:
        fail('unavailable', '%s is unavailable on GitHub for legal reasons (HTTP 451).' % what)
    fail('http_error', 'GitHub answered HTTP %s for %s.' % (status, what))


class GitBillsSite:
    """The public GitBills read API (GITBILLS_ORIGIN) for one tool call: GET paths under GITBILLS_READ_PREFIX only,
    every request inside one budget (seconds from now), with the count of requests made. Sends no credentials."""

    def __init__(self, budget_s=BUDGET_S, opener=None):
        self.deadline = time.monotonic() + max(0.0, budget_s)
        self.opener = opener if opener is not None else DEFAULT_OPENER
        self.requests = 0

    def get(self, path, max_bytes=MAX_JSON_BYTES) -> dict:
        """GET GITBILLS_ORIGIN + path (path: '/pilot/v1/gitbills/...', its query already quoted): request_json's
        answer. The path part (before any '?') holds no percent escape, '..' or '.' segment."""
        part = path.split('?', 1)[0] if isinstance(path, str) else ''
        if (not isinstance(path, str) or not _PATH_RE.match(path) or not path.startswith(GITBILLS_READ_PREFIX)
                or '//' in path or '%' in part or '/../' in part or '/./' in part or part.endswith(('/..', '/.'))):
            fail('invalid_request', 'Not a GitBills read path.')
        left = self.deadline - time.monotonic()
        if left <= 0:
            fail('timeout', 'No time was left for another gitbills.com request in this call.')
        self.requests += 1                                # every request sent counts, answered or not
        try:
            return request_json(getattr(self, 'origin', GITBILLS_ORIGIN) + path, min(TIMEOUT_S, left), max_bytes, self.opener,
                                _gitbills_headers())
        except GitBillsError as e:
            if e.code == 'redirected':
                fail('redirected', 'gitbills.com answered with a redirect, which is refused.')
            raise

    def post(self, path, payload, max_bytes=MAX_JSON_BYTES) -> dict:
        """POST JSON to GITBILLS_ORIGIN + path under GITBILLS_READ_PREFIX with no redirects and bounded read."""
        part = path.split('?', 1)[0] if isinstance(path, str) else ''
        if (not isinstance(path, str) or not _PATH_RE.match(path) or not path.startswith(GITBILLS_READ_PREFIX)
                or '//' in path or '%' in part or '/../' in part or '/./' in part or part.endswith(('/..', '/.'))):
            fail('invalid_request', 'Not a GitBills API path.')
        left = self.deadline - time.monotonic()
        if left <= 0:
            fail('timeout', 'No time was left for another gitbills.com request in this call.')
        self.requests += 1
        hdrs = dict(_gitbills_headers())
        hdrs['Content-Type'] = 'application/json'
        body = json.dumps(payload, separators=(',', ':'), ensure_ascii=True).encode('utf-8')
        try:
            return request_json(getattr(self, 'origin', GITBILLS_ORIGIN) + path, min(TIMEOUT_S, left), max_bytes, self.opener,
                                hdrs, method='POST', data=body)
        except GitBillsError as e:
            if e.code == 'redirected':
                fail('redirected', 'gitbills.com answered with a redirect, which is refused.')
            raise


def gitbills_fail(r, what):
    """Raise the GitBillsError for a gitbills.com answer that is not a 200: not_found, rate_limited, not_public,
    unavailable or http_error. The site's own message is never echoed."""
    status, h = r.get('status'), r.get('headers') or {}
    if status == 404:
        fail('not_found', '%s was not found on gitbills.com.' % what)
    if status == 429:
        when = ' (it asks to wait %s s)' % h['retry-after'] if h.get('retry-after', '').isdigit() else ''
        fail('rate_limited', 'gitbills.com rate-limited this request%s; try again later.' % when)
    if status in (401, 403):
        fail('not_public', 'gitbills.com does not serve %s publicly (HTTP %s); this plugin sends no credentials.'
             % (what, status))
    if _is_int(status) and 500 <= status <= 599:
        fail('unavailable', 'gitbills.com could not answer for %s (HTTP %s); try again later.' % (what, status))
    fail('http_error', 'gitbills.com answered HTTP %s for %s.' % (status, what))


def _quote_path(path):
    return '/'.join(urllib.parse.quote(seg, safe='') for seg in path.split('/'))


def fetch_file(gh, slug, path, max_bytes=MAX_FILE_BYTES):
    """A regular file on the repository's default branch (GitHub's contents API): {'path', 'text', 'bytes', 'sha256',
    'url'}; None when GitHub has no such file. Raises for a folder, a link or a submodule there, and for a file over
    max_bytes."""
    slug = clean_repo(slug)
    r = gh.get('/repos/%s/contents/%s' % (slug, _quote_path(path)), MAX_CONTENTS_BYTES)
    if r['status'] == 404:
        return None
    if r['status'] != 200:
        http_fail(r, '%s %s' % (slug, path))
    j = r['json']
    if not isinstance(j, dict) or j.get('type') != 'file':
        fail('not_a_file', '%s %s is not a regular file on the default branch (a folder, a link or a submodule): not '
             'read.' % (slug, path))
    size = j.get('size')
    if not _is_int(size) or size < 0 or size > max_bytes:
        fail('response_too_large', '%s %s is over %d bytes: not read.' % (slug, path, max_bytes))
    if j.get('encoding') != 'base64' or not isinstance(j.get('content'), str):
        fail('invalid_response', 'GitHub sent %s %s in a form this plugin does not read.' % (slug, path))
    try:
        data = base64.b64decode(re.sub(r'\s+', '', j['content']), validate=True)
    except (binascii.Error, ValueError):
        fail('invalid_response', 'GitHub sent %s %s in a form this plugin does not read.' % (slug, path))
    if len(data) > max_bytes:
        fail('response_too_large', '%s %s is over %d bytes: not read.' % (slug, path, max_bytes))
    return {'path': path, 'text': decode_utf8(data), 'bytes': len(data), 'sha256': sha256_hex(data),
            'url': 'https://github.com/%s/blob/HEAD/%s' % (slug, _quote_path(path))}


def repo_exists(gh, slug) -> bool:
    """Whether GitHub shows the public repository (one request); raises for anything but 200 and 404."""
    slug = clean_repo(slug)
    r = gh.get('/repos/%s' % slug)
    if r['status'] == 404:
        return False
    if r['status'] != 200:
        http_fail(r, slug)
    return True


def list_folder(gh, slug, path=''):
    """{name: type} of a folder on the default branch ('file', 'dir', 'symlink', 'submodule'); {} when GitHub has no
    such folder. The root of a repository that does not exist (or is empty) raises not_found."""
    slug = clean_repo(slug)
    r = gh.get('/repos/%s/contents/%s' % (slug, _quote_path(path)) if path else '/repos/%s/contents' % slug,
               MAX_JSON_BYTES)
    if r['status'] == 404:
        if not path:
            fail('not_found', '%s was not found on GitHub (or it is private, or empty).' % slug)
        return {}
    if r['status'] != 200:
        http_fail(r, slug)
    entries = r['json'] if isinstance(r['json'], list) else []
    return {e['name']: e['type'] for e in entries[:5000]
            if isinstance(e, dict) and isinstance(e.get('name'), str) and isinstance(e.get('type'), str)}


def open_pulls(gh, slug, limit):
    """The newest open pull requests of a public repository (at most limit, 1 to 25), as GitHub lists them."""
    slug = clean_repo(slug)
    r = gh.get('/repos/%s/pulls?state=open&sort=created&direction=desc&per_page=%d' % (slug, limit), MAX_PULLS_BYTES)
    if r['status'] != 200:
        http_fail(r, slug)
    if not isinstance(r['json'], list):
        fail('invalid_response', 'GitHub sent the open pull requests of %s in a form this plugin does not read.' % slug)
    return r['json'][:limit]


def search_issues(gh, query, per_page=1):
    """GitHub's issue search (pull requests here): {'total_count', 'incomplete_results', 'items'}."""
    r = gh.get('/search/issues?q=%s&per_page=%d&sort=updated&order=desc' % (urllib.parse.quote(query, safe=''),
                                                                               per_page))
    if r['status'] == 422:
        fail('not_found', 'GitHub cannot search that login: no such user, or one GitHub does not let anyone search.')
    if r['status'] != 200:
        http_fail(r, 'a pull request search')
    j = r['json']
    if not isinstance(j, dict) or not _is_int(j.get('total_count')) or j['total_count'] < 0:
        fail('invalid_response', 'GitHub sent a search answer in a form this plugin does not read.')
    items = j.get('items') if isinstance(j.get('items'), list) else []
    return {'total_count': j['total_count'], 'incomplete_results': j.get('incomplete_results') is True,
            'items': [i for i in items[:100] if isinstance(i, dict)]}
