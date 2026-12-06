"""Cross-repository pull request standing of a GitHub login (gitbills-github-standing/1), from three public GitHub
searches of pull requests to repositories the login does not own:

  merged          is:pr is:merged author:LOGIN -user:LOGIN
  closed_unmerged is:pr is:closed is:unmerged author:LOGIN -user:LOGIN
  recent          is:pr author:LOGIN -user:LOGIN created:>=DATE (DATE: 7 days before today, UTC)

external_merge_rate is merged / (merged + closed_unmerged), rounded half up to 4 places (None with none resolved);
burst_warning is 15 or more recent pull requests with a merge rate under 0.25 (or none resolved); standing_tier is, the
first that applies: proven_contributor (5 or more merged at a rate of 0.7 or more), emerging_contributor (1 or more
merged, no burst), high_volume_low_merge (a burst, or 5 or more resolved at a rate under 0.25), else newcomer. The same
definitions as gitbills 0.2.0's `gitbills standing`. Counts of public pull requests, no judgment of a person.
Pure: no I/O (the searches are gb_core.remote's).
"""
from __future__ import annotations

import datetime
import math
import re

from .text import display_text

STANDING_PROTOCOL = 'gitbills-github-standing/1'
BURST_MIN_RECENT = 15
BURST_MAX_RATE = 0.25
PROVEN_MIN_MERGED = 5
PROVEN_MIN_RATE = 0.7
LOW_MERGE_MIN_RESOLVED = 5
WINDOW_DAYS = 7
MAX_RECENT = 10
MAX_TOP_REPOS = 5
_A = re.ASCII
_REPO_URL_RE = re.compile(r'^https://api\.github\.com/repos/'
                          r'([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9_.-]{1,100})\Z', _A)
_TIME_RE = re.compile(r'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z', _A)
NOTE = ('Counts of public pull requests to repositories the login does not own, from GitHub search: context for a '
        'reviewer, never a verdict on a person.')


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def window_start(now=None) -> str:
    """The first day (UTC, YYYY-MM-DD) of the recent window."""
    return ((now or _now()) - datetime.timedelta(days=WINDOW_DAYS)).strftime('%Y-%m-%d')


def queries(login, now=None) -> dict:
    """The three GitHub searches of a login, by name."""
    return {'merged': 'is:pr is:merged author:%s -user:%s' % (login, login),
            'closed_unmerged': 'is:pr is:closed is:unmerged author:%s -user:%s' % (login, login),
            'recent': 'is:pr author:%s -user:%s created:>=%s' % (login, login, window_start(now))}


def merge_rate(merged, closed_unmerged):
    """merged / (merged + closed_unmerged) rounded half up to 4 places, in integers (exact: 57/800 is 0.0713), or
    None with nothing resolved."""
    resolved = merged + closed_unmerged
    if resolved <= 0:
        return None
    return (20_000 * merged + resolved) // (2 * resolved) / 10_000


def is_burst(recent, rate) -> bool:
    return recent >= BURST_MIN_RECENT and (rate is None or rate < BURST_MAX_RATE)


def tier(merged, closed_unmerged, recent) -> str:
    rate = merge_rate(merged, closed_unmerged)
    burst = is_burst(recent, rate)
    resolved = merged + closed_unmerged
    if merged >= PROVEN_MIN_MERGED and rate is not None and rate >= PROVEN_MIN_RATE and not burst:
        return 'proven_contributor'
    if merged >= 1 and not burst:
        return 'emerging_contributor'
    if burst or (resolved >= LOW_MERGE_MIN_RESOLVED and rate is not None and rate < BURST_MAX_RATE):
        return 'high_volume_low_merge'
    return 'newcomer'


def _merged_samples(login, items):
    """The merged pull requests a search answer lists, checked: in a repository the login does not own."""
    out = []
    for item in items:
        url = item.get('repository_url')
        m = _REPO_URL_RE.match(url) if isinstance(url, str) else None
        number = item.get('number')
        if not m or not isinstance(number, int) or isinstance(number, bool) or number < 1:
            continue
        if m.group(1).lower() == login.lower():
            continue
        pr = item.get('pull_request') if isinstance(item.get('pull_request'), dict) else {}
        when = pr.get('merged_at') if isinstance(pr.get('merged_at'), str) else item.get('closed_at')
        repo = '%s/%s' % (m.group(1), m.group(2))
        out.append({'repo': repo, 'pr_number': number,
                    'merged_at': when if isinstance(when, str) and _TIME_RE.match(when) else None,
                    'url': 'https://github.com/%s/pull/%d' % (repo, number)})
    return out


def compute_standing(login, merged, closed_unmerged, recent, now=None, incomplete=False) -> dict:
    """The gitbills-github-standing/1 view from the three searches' answers ({'total_count', 'items', ...})."""
    m, c, r = merged['total_count'], closed_unmerged['total_count'], recent['total_count']
    rate = merge_rate(m, c)
    burst = is_burst(r, rate)
    samples = _merged_samples(login, merged.get('items') or [])
    top = {}
    for s in samples:
        top[s['repo']] = top.get(s['repo'], 0) + 1
    standing_tier = tier(m, c, r)
    return {
        'protocol': STANDING_PROTOCOL,
        'login': login,
        'external_merged_prs': m,
        'external_closed_unmerged_prs': c,
        'external_resolved_prs': m + c,
        'external_merge_rate': rate,
        'recent_7d_prs': r,
        'burst_warning': burst,
        'standing_tier': standing_tier,
        'window_start': window_start(now),
        'top_external_repos': [{'repo': k, 'merged_prs_in_sample': v}
                               for k, v in sorted(top.items(), key=lambda kv: (-kv[1], kv[0].lower()))][:MAX_TOP_REPOS],
        'recent_external_merges': samples[:MAX_RECENT],
        'incomplete_results': bool(incomplete or merged.get('incomplete_results')
                                   or closed_unmerged.get('incomplete_results') or recent.get('incomplete_results')),
        'profile_url': 'https://github.com/%s' % login,
        'gitbills_url': 'https://gitbills.com/contributors/%s' % login,
        'markdown': passport_markdown(login, m, rate, r, standing_tier),
        'note': NOTE,
    }


def _pct(rate):
    if rate is None:
        return 'no resolved external PR yet'
    pct = math.floor(rate * 1000 + 0.5) / 10
    return 'merge rate %s%%' % (int(pct) if pct == int(pct) else pct)


def passport_markdown(login, merged, rate, recent, standing_tier) -> str:
    """Two Markdown lines a contributor can paste into a pull request (the login as code, never an @mention)."""
    who = display_text(login, 40)
    return ('**GitBills standing:** `%s` is `%s`: %d external pull request(s) merged (%s), %d opened in the last %d '
            'days.\nCounted from public GitHub search (pull requests to repositories `%s` does not own). Profile: '
            '[gitbills.com/contributors/%s](https://gitbills.com/contributors/%s)'
            % (who, standing_tier, merged, _pct(rate), recent, WINDOW_DAYS, who, who, who))


def format_standing_terminal(s) -> str:
    rate = 'n/a' if s['external_merge_rate'] is None else '%.4f' % s['external_merge_rate']
    lines = ['GitBills standing: %s (%s)%s' % (s['login'], s['standing_tier'],
                                               ', BURST WARNING' if s['burst_warning'] else ''),
             '  External pull requests: %d merged, %d closed unmerged (merge rate %s); %d opened since %s' % (
                 s['external_merged_prs'], s['external_closed_unmerged_prs'], rate, s['recent_7d_prs'],
                 s['window_start'])]
    if s['top_external_repos']:
        lines.append('  Recent merges into: %s' % ', '.join('%s (%d)' % (t['repo'], t['merged_prs_in_sample'])
                                                          for t in s['top_external_repos']))
    if s['incomplete_results']:
        lines.append('  GitHub said its search results are incomplete: the counts may be low.')
    lines.append('  %s' % s['note'])
    return '\n'.join(lines)
