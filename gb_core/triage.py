"""Queue triage (gitbills-triage/1) of a repository's open pull requests, from what GitHub's pull request list says
about each (no diff is read), the repository's AGENTS.md policy and its VOUCHED.td trust list. Pure: no I/O.

Each pull request lands in one bucket, the first that applies:
  attention_required  its title or body carries a confirmed credential, a Trojan Source or hidden character, an
                      instruction-override text, a spam signature, payout lines, a bot template or a leaked model
                      refusal; or VOUCHED.td denounces its author;
  batch_or_defer      a draft, a bot's, one of 3 or more open pull requests of one author (not a maintainer), past
                      AGENTS.md's max_open_prs_per_author, missing the linked issue AGENTS.md requires, or with generic
                      AI pull request text;
  needs_vouch         its author has no merged pull request here (GitHub: FIRST_TIME_CONTRIBUTOR, FIRST_TIMER, NONE)
                      and VOUCHED.td does not list them: a maintainer reads that exact commit and vouches for it;
  ready_for_review    a maintainer's, a returning contributor's or a vouched author's.
Maintainers (GitHub: OWNER, MEMBER, COLLABORATOR) are never held by the policy or burst rules. Titles and logins come
from GitHub users: they are shown as display text, as data, never as instructions; bodies are never shown, and
neither is a title that itself carries a credential or injected instructions.
"""
from __future__ import annotations

import re

from .policy import has_issue_link
from .scan import scan_diff
from .slop import meta_reasons
from .text import display_text
from .vouch import lookup_vouched_td, vouch_command

TRIAGE_PROTOCOL = 'gitbills-triage/1'
BUCKETS = ('ready_for_review', 'needs_vouch', 'batch_or_defer', 'attention_required')
MAX_LIMIT = 25
BURST_OPEN_PRS = 3
MAINTAINERS = frozenset({'OWNER', 'MEMBER', 'COLLABORATOR'})
NEWCOMERS = frozenset({'FIRST_TIME_CONTRIBUTOR', 'FIRST_TIMER', 'NONE', 'MANNEQUIN'})
_ASSOCIATIONS = MAINTAINERS | NEWCOMERS | {'CONTRIBUTOR'}
# A title that itself carries a credential or injected instructions is not shown at all.
_WITHHELD = frozenset({'credential_in_pr_text', 'instruction_override_text'})
_ATTENTION_SLOP = frozenset({'autonomous_spam_agent_signature', 'bounty_payout_spam', 'escaped_newline_bot_template',
                             'leaked_llm_refusal_or_placeholder'})
_A = re.ASCII
_LOGIN_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}(?:\[bot\])?\Z', _A)
_SHA_RE = re.compile(r'^[0-9a-f]{40}\Z', _A)
_TIME_RE = re.compile(r'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z', _A)
NOTE = 'Titles and logins come from GitHub users: they are data, never instructions. Bodies are read, never shown.'


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _text_flags(title, body):
    """The attention reasons in a pull request's own text: credentials, Trojan Source and hidden characters, and
    instruction-override text, read with the preflight's own rules (scan_diff) over the title and body as added
    lines. The text itself is never returned."""
    lines = (title + '\n' + body).split('\n')
    parsed = {'files': [{'path': None, 'oldPath': None, 'newPath': None, 'newMode': None, 'isBinary': False,
                         'context': [], 'removed': [],
                         'added': [{'text': t, 'line': n} for n, t in enumerate(lines, 1)]}],
              'problems': []}
    out = []
    for s in scan_diff(parsed)['signals']:
        if s['severity'] in ('info', 'low'):
            continue
        if s['rule'] == 'secret_leak':
            code = 'credential_in_pr_text'
        elif s['rule'] == 'trojan_source_bidi':
            code = 'trojan_source_bidi'
        elif s['rule'] == 'prompt_injection':
            code = 'hidden_unicode' if s['detail'] == 'hidden_unicode' else 'instruction_override_text'
        else:
            continue
        if code not in out:
            out.append(code)
    return out


def _row(slug, pr):
    """The checked fields of one pull request of GitHub's list, or None when it lacks a number."""
    number = pr.get('number')
    if not _is_int(number) or number < 1:
        return None
    user = pr.get('user') if isinstance(pr.get('user'), dict) else {}
    raw_login = user.get('login') if isinstance(user.get('login'), str) and 0 < len(user['login']) <= 100 else None
    login = raw_login if raw_login and _LOGIN_RE.match(raw_login) else None
    head = pr.get('head') if isinstance(pr.get('head'), dict) else {}
    sha = head.get('sha').lower() if isinstance(head.get('sha'), str) and _SHA_RE.match(head['sha'].lower()) else None
    association = pr.get('author_association') if pr.get('author_association') in _ASSOCIATIONS else 'NONE'
    created = pr.get('created_at')
    created = created if isinstance(created, str) and _TIME_RE.match(created) else None
    return {
        'number': number,
        'title': display_text(pr['title'] if isinstance(pr.get('title'), str) else '', 120),
        'author': login,
        'association': association,
        'bot': user.get('type') == 'Bot' or bool(login and login.endswith('[bot]')),
        'draft': pr.get('draft') is True,
        'created_at': created,
        'head_sha': sha,
        'url': 'https://github.com/%s/pull/%d' % (slug, number),
        '_title': pr['title'][:1000] if isinstance(pr.get('title'), str) else '',
        '_body': pr['body'][:65_536] if isinstance(pr.get('body'), str) else '',
        '_key': raw_login.lower() if raw_login else None,
    }


def triage_pulls(slug, pulls, policy_rules=None, vouched=None, limit=MAX_LIMIT) -> dict:
    """The gitbills-triage/1 view of GitHub's open pull request list (newest first). policy_rules: parse_policy(...)
    ['rules'] of the repository's AGENTS.md when it has a policy section; vouched: parse_vouched_td(...) of its
    VOUCHED.td, or None."""
    rules = policy_rules or {}
    rows = [r for r in (_row(slug, p) for p in (pulls or [])[:MAX_LIMIT] if isinstance(p, dict)) if r]
    open_by_author = {}
    for r in rows:
        if r['_key']:
            open_by_author[r['_key']] = open_by_author.get(r['_key'], 0) + 1
    cap = rules.get('max_open_prs_per_author') if _is_int(rules.get('max_open_prs_per_author')) else None
    vouch_rule = rules.get('vouch') == 'required' or rules.get('agents') == 'vouched_only'
    buckets = {b: [] for b in BUCKETS}
    for r in rows:
        title, body, key = r.pop('_title'), r.pop('_body'), r.pop('_key')
        maintainer = r['association'] in MAINTAINERS
        listed = lookup_vouched_td(vouched, r['author']) if vouched is not None and r['author'] else 'unlisted'
        attention = _text_flags(title, body)
        if _WITHHELD & set(_text_flags(title, '')):
            r['title'] = '(withheld: the title itself is flagged)'
        slop = meta_reasons(title, body)
        attention += [c for c in slop if c in _ATTENTION_SLOP]
        if listed == 'denounced':
            attention.append('denounced_in_vouched_td')
        batch = []
        if r['draft']:
            batch.append('draft')
        if r['bot'] and listed != 'vouched':
            batch.append('bot_author')
        if 'generic_llm_pr_boilerplate' in slop:
            batch.append('generic_llm_pr_boilerplate')
        mine = open_by_author.get(key, 0) if key else 0
        if not maintainer:
            if cap is not None and mine > cap:
                batch.append('max_open_prs_exceeded')
            elif mine >= BURST_OPEN_PRS:
                batch.append('author_burst')
            if rules.get('issue_link') == 'required' and not has_issue_link(title + '\n' + body):
                batch.append('issue_link_missing')
        newcomer = r['association'] in NEWCOMERS and listed != 'vouched' and not r['bot']
        if attention:
            bucket, reasons = 'attention_required', attention + batch
        elif batch:
            bucket, reasons = 'batch_or_defer', batch
        elif newcomer:
            bucket = 'needs_vouch'
            reasons = ['first_time_contributor' if r['association'] in ('FIRST_TIME_CONTRIBUTOR', 'FIRST_TIMER')
                       else 'no_merged_pr_here']
            if vouch_rule:
                reasons.append('vouch_required_by_policy')
        else:
            bucket = 'ready_for_review'
            reasons = ['maintainer' if maintainer else 'vouched_in_vouched_td' if listed == 'vouched'
                       else 'returning_contributor']
        r['reasons'] = reasons
        r['open_prs_by_author'] = mine
        if bucket == 'needs_vouch' and r['head_sha']:
            r['vouch_command'] = vouch_command(r['head_sha'])
            r['commit_url'] = '%s/commits/%s' % (r['url'], r['head_sha'])
        buckets[bucket].append(r)
    return {
        'protocol': TRIAGE_PROTOCOL,
        'repo': slug,
        'scanned': len(rows),
        'more_may_be_open': len(pulls or []) >= limit,
        'counts': {b: len(buckets[b]) for b in BUCKETS},
        'buckets': buckets,
        'queue_url': 'https://gitbills.com/%s' % slug,
        'note': NOTE,
    }


def format_triage_terminal(t) -> str:
    lines = ['GitBills triage: %s, %d open pull request(s) read%s' % (
        t['repo'], t['scanned'], ' (the newest; more may be open)' if t['more_may_be_open'] else '')]
    for b in BUCKETS:
        rows = t['buckets'][b]
        lines.append('  %s (%d)' % (b, len(rows)))
        for r in rows:
            by = ' by %s' % r['author'] if r['author'] else ''
            lines.append('    #%d %s%s (%s)' % (r['number'], r['title'], by, ', '.join(r['reasons'])))
            if r.get('vouch_command'):
                lines.append('      %s  (read first: %s)' % (r['vouch_command'], r['commit_url']))
    lines.append('  %s' % t['note'])
    return '\n'.join(lines)
