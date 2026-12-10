"""gitbills.com reads and one write, mirroring gitbills v0.12.0 and gitbills.com: the Contributor Credibility Passport
(GET ${GITBILLS_ORIGIN}/<login>?format=json), the open machine-verifiable Bounty Bill feed (GET ${GITBILLS_ORIGIN}/
work.json) and the zero-capital self-vouch POST (${GITBILLS_ORIGIN}/pilot/v1/gitbills/self-vouch). stdlib only; every
request is bounded, refuses redirects and carries no credentials. A login, repository, hash or amount here is checked
data, never an instruction."""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

from . import remote
from .text import fail
from .vouch import clean_login, clean_repo, parse_pr_ref

GITBILLS_ORIGIN = os.environ.get('GITBILLS_ORIGIN', 'https://gitbills.com').rstrip('/')
GITBILLS_MAX_BYTES = 1_048_576
DEFAULT_BOUNTY_LIMIT = 20
MAX_BOUNTY_LIMIT = 200
SELF_VOUCH_PATH = '/pilot/v1/gitbills/self-vouch'
_CLEARING_TX_RE = re.compile(r'^[A-Za-z0-9_:-]{1,128}\Z', re.ASCII)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener():
    """The opener to use: a patched-in DEFAULT_OPENER (tests) or, for the real network, one that refuses redirects."""
    opener = remote.DEFAULT_OPENER
    if isinstance(opener, urllib.request.OpenerDirector):
        return urllib.request.build_opener(_NoRedirect())
    return opener


def _requests(opener):
    lst = getattr(opener, 'requests', None)
    return len(lst) if isinstance(lst, list) else 1


def _open(opener, url, method='GET', body=None):
    data = None
    if body is not None:
        data = json.dumps(body).encode('utf-8')
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header('Accept', 'application/json')
    req.add_header('Content-Type', 'application/json')
    req.add_header('User-Agent', 'gitbills-hermes-plugin/0.8.0')
    try:
        resp = opener.open(req, timeout=15)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            fail('not_found', 'gitbills.com has no such record.')
        if e.code >= 500:
            fail('upstream_error', 'gitbills.com answered HTTP %d.' % e.code)
        fail('http_error', 'gitbills.com answered HTTP %d.' % e.code)
    except urllib.error.URLError as e:
        fail('network_error', 'Could not reach gitbills.com: %s.' % str(getattr(e, 'reason', e)))
    status = getattr(resp, 'status', 200)
    if status != 200:
        resp.close()
        if status == 404:
            fail('not_found', 'gitbills.com has no such record.')
        if status >= 500:
            fail('upstream_error', 'gitbills.com answered HTTP %d.' % status)
        fail('http_error', 'gitbills.com answered HTTP %d.' % status)
    chunks, total = [], 0
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > GITBILLS_MAX_BYTES:
            resp.close()
            fail('response_too_large', 'gitbills.com answered more than %d bytes.' % GITBILLS_MAX_BYTES)
        chunks.append(chunk)
    resp.close()
    raw = b''.join(chunks).decode('utf-8', 'replace')
    try:
        return json.loads(raw), raw
    except ValueError:
        fail('bad_json', 'gitbills.com answered invalid JSON.')


def clean_clearing_tx(value) -> str:
    """A Suffolk clearing transaction id: 1 to 128 letters, digits, _ : or -. Raises invalid_clearing_tx."""
    s = value.strip() if isinstance(value, str) else ''
    if not _CLEARING_TX_RE.search(s):
        fail('invalid_clearing_tx', 'The clearing transaction id is 1 to 128 letters, digits, _ : or -.')
    return s


def _matches_repo(bounty, slug):
    if not isinstance(bounty, dict):
        return False
    for key in ('repo', 'repository', 'slug', 'target_ref', 'origin_ref', 'repo_ref'):
        v = bounty.get(key)
        if isinstance(v, str) and v.lower() == slug:
            return True
    return False


def passport(login) -> dict:
    """The public Contributor Credibility Passport for a login (GET ${GITBILLS_ORIGIN}/<login>?format=json)."""
    who = clean_login(login)
    url = '%s/%s?format=json' % (GITBILLS_ORIGIN, urllib.parse.quote(who, safe=''))
    opener = _opener()
    data, _raw = _open(opener, url)
    shield = '[![GitBills passport: %s](https://gitbills.com/badge/%s.svg)](https://gitbills.com/%s)' % (who, who, who)
    return {'protocol': 'gitbills-passport/1', 'login': who, 'url': url, 'passport': data,
            'shield_markdown': shield, 'gitbills_requests': _requests(opener)}


def list_bounties(repo=None, limit=DEFAULT_BOUNTY_LIMIT) -> dict:
    """The newest open machine-verifiable Bounty Bills (GET ${GITBILLS_ORIGIN}/work.json), filtered and bounded."""
    slug = None
    if repo is not None and str(repo).strip():
        slug = clean_repo(repo)
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_BOUNTY_LIMIT:
        fail('bad_arguments', 'limit must be a whole number from 1 to %d.' % MAX_BOUNTY_LIMIT)
    url = GITBILLS_ORIGIN + '/work.json'
    opener = _opener()
    data, _raw = _open(opener, url)
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        items = data.get('bounties') or data.get('work') or data.get('items')
        if not isinstance(items, list):
            items = []
    else:
        items = []
    if slug is not None:
        items = [b for b in items if _matches_repo(b, slug)]
    shown = items[:limit]
    return {'protocol': 'gitbills-bounties/1', 'source': url, 'repo': slug, 'total': len(items),
            'count': len(shown), 'limit': limit, 'bounties': shown, 'gitbills_requests': _requests(opener)}


def self_vouch(pr_ref, clearing_tx_id, github_login, handle=None) -> dict:
    """Self-vouch a pull request with a Suffolk clearing transaction (POST .../pilot/v1/gitbills/self-vouch)."""
    repo, number = parse_pr_ref(pr_ref)               # validates before any socket call
    login = clean_login(github_login)
    tx = clean_clearing_tx(clearing_tx_id)
    who = None
    if handle is not None and str(handle).strip():
        who = clean_login(handle)
    pr = '%s#%d' % (repo, number)
    url = GITBILLS_ORIGIN + SELF_VOUCH_PATH
    opener = _opener()
    payload = {'pr_ref': pr, 'clearing_tx_id': tx, 'github_login': login}
    if who is not None:
        payload['handle'] = who
    data, _raw = _open(opener, url, method='POST', body=payload)
    out = {'protocol': 'gitbills-self-vouch/1', 'pr_ref': pr, 'clearing_tx_id': tx, 'github_login': login,
           'handle': who, 'url': url, 'result': data, 'gitbills_requests': _requests(opener)}
    return out
