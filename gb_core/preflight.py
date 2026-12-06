"""The preflight report (gitbills-preflight/1, gitbills src/preflight.js): one diff through the 14-rule security X-Ray,
the slop heuristics and the repository's AGENTS.md policy, offline, with a verdict, a grade and a two-line receipt
whose second line names this plugin as what checked it."""
from __future__ import annotations

import re
import time

from .diff import MAX_DIFF_BYTES, parse_diff
from .policy import POLICY_REMEDIATIONS, evaluate_policy, parse_policy
from .scan import RULE_IDS, SEVERITY_POINTS, SEVERITY_RANK, risk_grade, scan_diff
from .slop import SLOP_POINTS, SLOP_REMEDIATIONS, evaluate_slop
from .text import display_text, fail, has_lone_surrogate, js_len, js_trim, md_code, sha256_hex
from .version import VERSION
from .vouch import clean_repo

PREFLIGHT_PROTOCOL = 'gitbills-preflight/1'
DEFAULT_ORIGIN = 'https://gitbills.com'
VERDICTS = ('ready', 'review_recommended', 'blocked_policy', 'blocked_slop', 'blocked_security', 'empty_diff')
MAX_SIGNALS = 64
MAX_TITLE_CHARS = 1000
MAX_BODY_CHARS = 65_536
_SOURCE_RANK = {'security': 0, 'policy': 1, 'slop': 2, 'diff': 3}
_ORIGIN_RE = re.compile(r'^https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}(?::[1-9][0-9]{0,4})?\Z'
                        r'|^http://(?:localhost|127\.0\.0\.1|\[::1\])(?::[1-9][0-9]{0,4})?\Z', re.ASCII)
_PUNY_RE = re.compile(r'(?:^|[./])xn--', re.ASCII)


def _slop_severity(points):
    return 'critical' if points >= 90 else 'high' if points >= 50 else 'medium' if points >= 30 else 'low'


def clean_origin(value, fallback: str = DEFAULT_ORIGIN) -> str:
    """A clean origin for receipt links and API calls (https, or http on loopback, no path); else the fallback."""
    if not isinstance(value, str):
        return fallback
    s = re.sub(r'/+$', '', js_trim(value).lower())
    return s if len(s) <= 253 and _ORIGIN_RE.search(s) and not _PUNY_RE.search(s) else fallback


def _text(name, value, max_len):
    s = '' if value is None else value
    if not isinstance(s, str) or js_len(s) > max_len:
        fail('invalid_field', '%s must be a string of at most %d characters.' % (name, max_len))
    if has_lone_surrogate(s):
        fail('invalid_field', '%s is not valid Unicode (a lone surrogate).' % name)
    return s


def _compact_rules(rules):
    return {k: v for k, v in rules.items() if v is not None and not (isinstance(v, list) and not v)}


def evaluate_preflight(diff=None, title='', body='', repo=None, pr_number=None, policy=None, policy_source=None,
                       known_ai_config_roots=(), origin=None, allow_empty: bool = False, policy_path=None) -> dict:
    """The preflight report of one unified diff (see src/preflight.js evaluatePreflight for the fields)."""
    started = time.perf_counter()
    if diff is None:
        diff = '' if allow_empty else None
    if not isinstance(diff, str):
        fail('invalid_diff', 'Provide the unified diff as a string.')
    if len(diff.encode('utf-8', 'surrogatepass')) > MAX_DIFF_BYTES:
        fail('diff_too_large', 'The diff is over %d bytes (UTF-8): check it in smaller parts.' % MAX_DIFF_BYTES)
    if has_lone_surrogate(diff):
        fail('invalid_diff', 'The diff is not valid Unicode (a lone surrogate).')
    title = _text('title', title, MAX_TITLE_CHARS)
    body = _text('body', body, MAX_BODY_CHARS)
    policy_text = None if policy is None else _text('policy', policy, 262_144)
    source = display_text(policy_source, 200) if isinstance(policy_source, str) else (None if policy_text is None else 'AGENTS.md')
    policy_path = policy_path if isinstance(policy_path, str) and js_len(policy_path) <= 4096 else None
    slug = None if repo is None else clean_repo(repo)
    if pr_number is not None and (not isinstance(pr_number, int) or isinstance(pr_number, bool)
                                  or pr_number < 1 or pr_number > 999_999_999):
        fail('invalid_pr', 'prNumber must be a whole number from 1.')
    roots = [r for r in (known_ai_config_roots or ()) if isinstance(r, str)][:256]
    base = clean_origin(origin)
    receipt_url = None if slug is None else ('%s/%s' % (base, slug) if pr_number is None else '%s/%s/pull/%d' % (base, slug, pr_number))
    pol = None if policy_text is None else parse_policy(policy_text)
    policy_info = {'source': source, 'found': bool(pol and pol['found']),
                   'rules': _compact_rules(pol['rules']) if pol and pol['found'] else {}, 'violations': []}

    if js_trim(diff) == '':
        return _finish({'protocol': PREFLIGHT_PROTOCOL, 'verdict': 'empty_diff', 'ok': True, 'exit_code': 0,
                        'risk_grade': 'A', 'risk_score': 0, 'slop_score': 0, 'rules_checked': len(RULE_IDS),
                        'files_changed': 0, 'lines_added': 0, 'lines_removed': 0, 'signal_count': 0, 'signals': [],
                        'slop_reasons': [], 'policy': policy_info, 'diff_sha256': '', 'repo': slug,
                        'pr_number': pr_number, 'receipt_url': receipt_url}, started)
    parsed = parse_diff(diff)
    scan = scan_diff(parsed)
    slop = evaluate_slop(parsed, title=title, body=body, known_ai_config_roots=roots)
    findings = evaluate_policy(parsed, pol['rules'], title=title, body=body, policy_path=policy_path) if pol and pol['found'] else []
    policy_info['violations'] = [f['rule'] for f in findings if f['severity'] != 'info']

    found = list(scan['signals'])
    for f in findings:
        found.append({'source': 'policy', 'rule': f['rule'], 'detail': f['detail'], 'severity': f['severity'],
                      'path': f['path'], 'line': None, 'remediation': POLICY_REMEDIATIONS[f['rule']]})
    for code in slop['reasons']:
        found.append({'source': 'slop', 'rule': code, 'detail': code, 'severity': _slop_severity(SLOP_POINTS.get(code, 50)),
                      'path': None, 'line': None, 'remediation': SLOP_REMEDIATIONS[code]})
    ranked = [s for _, s in sorted(enumerate(found), key=lambda e: (SEVERITY_RANK[e[1]['severity']], _SOURCE_RANK[e[1]['source']], e[0]))]
    # A high diff signal is code nobody can read (binary, or padded past the scan cap): it blocks like a security finding.
    security_blocked = any(s['source'] in ('security', 'diff') and s['severity'] in ('critical', 'high') for s in found)
    if security_blocked:
        verdict = 'blocked_security'
    elif slop['slop_detected']:
        verdict = 'blocked_slop'
    elif policy_info['violations']:
        verdict = 'blocked_policy'
    elif any(s['severity'] != 'info' for s in found):
        verdict = 'review_recommended'
    else:
        verdict = 'ready'
    ok = not verdict.startswith('blocked_')
    score = min(100, sum(SEVERITY_POINTS[s['severity']] for s in found if s['source'] in ('security', 'diff')))
    return _finish({
        'protocol': PREFLIGHT_PROTOCOL,
        'verdict': verdict,
        'ok': ok,
        'exit_code': 0 if ok else 1,
        'risk_grade': risk_grade(score),
        'risk_score': score,
        'slop_score': slop['score'],
        'rules_checked': len(RULE_IDS),
        'files_changed': len(parsed['paths']),
        'lines_added': parsed['linesAdded'],
        'lines_removed': parsed['linesRemoved'],
        'signal_count': len(ranked),
        'signals': ranked[:MAX_SIGNALS],
        'slop_reasons': slop['reasons'],
        'policy': policy_info,
        'diff_sha256': sha256_hex(diff.replace('\r\n', '\n')),
        'repo': slug,
        'pr_number': pr_number,
        'receipt_url': receipt_url,
    }, started)


def _finish(report, started):
    report['markdown_receipt'] = receipt_markdown(report)
    report['elapsed_ms'] = round((time.perf_counter() - started) * 1000, 2)
    return report


def _policy_phrase(r):
    if not r['policy']['found']:
        return 'no AGENTS.md policy'
    n = len(r['policy']['violations'])
    return 'AGENTS.md policy: %d violation(s)' % n if n else 'AGENTS.md policy met'


def receipt_markdown(r) -> str:
    """The two Markdown lines for a pull request description."""
    if r['verdict'] == 'empty_diff':
        first = '**GitBills preflight:** `empty_diff`: no changes to check.'
    else:
        first = ('**GitBills preflight:** %s, grade %s (security risk %d/100), slop %d/100, %s, %d signal(s), diff %s'
                 % (md_code(r['verdict']), md_code(r['risk_grade']), r['risk_score'], r['slop_score'], _policy_phrase(r),
                    r['signal_count'], md_code(r['diff_sha256'][:12])))
    url = r['receipt_url']
    link = '' if url is None else ' Receipt: [%s](%s)' % (re.sub(r'^https?://', '', url), url)
    return '%s\nChecked offline with the GitBills plugin %s for Hermes Agent (%s, %d security rules, nothing sent).%s' % (
        first, VERSION, PREFLIGHT_PROTOCOL, r['rules_checked'], link)


ADVICE = {
    'blocked_security': 'Blocked: fix every critical and high security finding, then check again.',
    'blocked_slop': 'Blocked: fix the slop findings, then check again.',
    'blocked_policy': "Blocked: the change breaks this repository's AGENTS.md policy; fix it, then check again.",
    'review_recommended': 'Review recommended: fix each finding, or explain it in the pull request description.',
    'ready': 'Ready: paste markdown_receipt into the pull request description.',
    'empty_diff': 'No changes to check: commit your work, or pass a base (such as origin/main) or a diff.',
}
_SHOWN = 20


def _num(v):
    return str(v) if isinstance(v, int) and not isinstance(v, bool) else '?'


def format_preflight_terminal(r) -> str:
    def t(v, max_len=200):
        return display_text('' if v is None else v, max_len)

    ms = '%.2f' % r['elapsed_ms'] if isinstance(r.get('elapsed_ms'), (int, float)) else '?'
    lines = ['GitBills preflight: %s (%s, %s ms, nothing sent)' % (t(r['verdict'], 40), PREFLIGHT_PROTOCOL, ms)]
    if r['verdict'] != 'empty_diff':
        lines.append('  Grade %s: security risk %s/100 from %s rules; slop %s/100; %s' % (
            t(r['risk_grade'], 2), _num(r['risk_score']), _num(r['rules_checked']), _num(r['slop_score']), _policy_phrase(r)))
        lines.append('  %s file(s), +%s -%s, diff sha256 %s' % (
            _num(r['files_changed']), _num(r['lines_added']), _num(r['lines_removed']), t(r['diff_sha256'], 64)))
    for s in r['signals'][:_SHOWN]:
        where = (' in %s' % t(s['path']) if s['path'] else '') + (' line %d' % s['line'] if isinstance(s['line'], int) else '')
        if not s['detail'] or s['detail'] == s['rule']:
            detail = ''
        elif s['source'] == 'policy':
            detail = ' (%s)' % t(s['detail'], 120)
        else:
            detail = '/%s' % t(s['detail'], 60)
        lines.append('  - %s %s %s%s%s: %s' % (s['severity'], s['source'], t(s['rule'], 60), detail, where, t(s['remediation'], 300)))
    if r['signal_count'] > _SHOWN:
        lines.append('  - %d more signal(s): --json lists them' % (r['signal_count'] - _SHOWN))
    lines.append('  %s' % ADVICE.get(r['verdict'], ''))
    if r['receipt_url']:
        lines.append('  Receipt: %s' % r['receipt_url'])
    return '\n'.join(lines)
