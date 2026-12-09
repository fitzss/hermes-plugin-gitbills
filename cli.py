"""`hermes gitbills ...`: the plugin's tools at a terminal, plus what the pre-PR guardrail would do with a command.

Every subcommand only reads: none writes a file, changes git state or a setting, or sends anything but the public
GitHub reads of policy OWNER/REPO, triage and standing (no credentials), so running one from inside an agent session
is as safe as the tool it mirrors. Exit codes: 0 ready, allowed or done; 1 blocked, or a failure; 2 bad input.
"""
import json
import os
import sys

from . import checkout, gitbills_guard, tools
from .gb_core.bill import format_endorse_verify_terminal
from .gb_core.feed import DEFAULT_FEED_LIMIT, format_par_scorecard_terminal, format_work_feed_terminal
from .gb_core.houses import DEFAULT_HOUSES_LIMIT, format_houses_terminal
from .gb_core.observatory import DEFAULT_OBS_LIMIT, format_observatory_terminal
from .gb_core.policy import format_policy_terminal, parse_policy
from .gb_core.preflight import MAX_BODY_CHARS, format_preflight_terminal
from .gb_core.reviews import DEFAULT_REVIEWS_LIMIT, format_peer_reviews_terminal
from .gb_core.diff import MAX_DIFF_BYTES
from .gb_core.policy import POLICY_MAX_BYTES
from .gb_core.standing import format_standing_terminal
from .gb_core.text import display_text
from .gb_core.triage import MAX_LIMIT, format_triage_terminal
from .gb_core.version import ENGINE_SOURCE, PREFLIGHT_COMMAND, VERSION

SETTING_KEY = 'plugins.entries.gitbills.settings.preflight_guard'


def setup(parser):
    subs = parser.add_subparsers(dest='gitbills_command')
    subs.add_parser('status', help='the plugin, its guardrail setting and the git it would run (read-only)')
    p = subs.add_parser('preflight', help='check a change offline before opening a pull request')
    p.add_argument('--cwd', dest='gb_cwd', help='a folder of the git checkout (default: this folder)')
    p.add_argument('--base', dest='gb_base', help='the pull request base, such as origin/main')
    p.add_argument('--diff', dest='gb_diff', metavar='FILE', help='a unified diff file (or - for standard input)')
    p.add_argument('--title', dest='gb_title', default='', help='the pull request title')
    body = p.add_mutually_exclusive_group()
    body.add_argument('--body', dest='gb_body', default=None, help='the pull request body')
    body.add_argument('--body-file', dest='gb_body_file', metavar='FILE', help='read the body from FILE (- for stdin)')
    p.add_argument('--policy', dest='gb_policy', metavar='FILE', help='AGENTS.md text for --diff')
    p.add_argument('--repo', dest='gb_repo', help='OWNER/REPO, for the receipt link')
    p.add_argument('--pr', dest='gb_pr', type=int, help='the pull request number, with --repo')
    _formats(p, markdown=True)
    p = subs.add_parser('policy', help="read an AGENTS.md policy: a local file or folder, or a public OWNER/REPO's")
    p.add_argument('gb_target', nargs='?', metavar='PATH|OWNER/REPO', help='default: this folder')
    _formats(p)
    p = subs.add_parser('triage', help="sort a public repository's open pull requests (GitHub, no credentials)")
    p.add_argument('gb_repo', metavar='OWNER/REPO')
    p.add_argument('--limit', dest='gb_limit', type=int, default=MAX_LIMIT, help='1-25 (default 25)')
    p.add_argument('--no-policy', dest='gb_no_policy', action='store_true', help='skip AGENTS.md and VOUCHED.td')
    _formats(p)
    p = subs.add_parser('standing', help="a login's public cross-repository pull request standing (GitHub)")
    p.add_argument('gb_login', metavar='LOGIN')
    _formats(p, markdown=True)
    p = subs.add_parser('verify-bill', help='verify a signed bill, endorsement chain or attestation offline')
    p.add_argument('gb_bill', metavar='FILE|-', help='JSON or commit trailer file (or - for standard input)')
    p.add_argument('--now-ms', dest='gb_now_ms', type=int, help='UTC epoch ms for deterministic expiry checks')
    _formats(p)
    p = subs.add_parser('clear', help='solve or verify a multilateral cycle-canceling set-off batch offline')
    p.add_argument('gb_clear', metavar='FILE|-', help='JSON obligations list or clearing batch file (- for stdin)')
    _formats(p)
    p = subs.add_parser('work-feed', help='read open residuals, scout bills and challenges from gitbills.com')
    p.add_argument('--viewer', dest='gb_viewer', help='optional GitBills handle')
    p.add_argument('--repo', dest='gb_repo', help='optional OWNER/REPO filter')
    p.add_argument('--limit', dest='gb_limit', type=int, default=DEFAULT_FEED_LIMIT, help='1-50 (default 20)')
    _formats(p)
    p = subs.add_parser('par-scorecard', help='read Suffolk par clearing rates and challenge integrity (gitbills.com)')
    p.add_argument('gb_handle', nargs='?', metavar='HANDLE', help='optional GitBills handle')
    _formats(p)
    p = subs.add_parser('observatory', help='read live sandboxed PR execution observations (gitbills.com)')
    p.add_argument('--repo', dest='gb_repo', help='optional OWNER/REPO filter')
    p.add_argument('--verdict', dest='gb_verdict', help='proven, tautological_test or fix_failed')
    p.add_argument('--agent', dest='gb_agent', help='optional agent attribution slug')
    p.add_argument('--ecosystem', dest='gb_ecosystem', help='python, javascript, typescript, rust, go or other')
    p.add_argument('--house', dest='gb_house', help='optional house handle filter')
    p.add_argument('--limit', dest='gb_limit', type=int, default=DEFAULT_OBS_LIMIT, help='1-50 (default 20)')
    _formats(p)
    p = subs.add_parser('houses', help='list federated acceptance houses or verify a house record offline')
    p.add_argument('gb_action', nargs='?', choices=('list', 'verify'), default='list', help='list (default) or verify')
    p.add_argument('gb_house_file', nargs='?', metavar='FILE|-', help='signed house JSON file or - (verify)')
    p.add_argument('--ecosystem', dest='gb_ecosystem', help='python, javascript, typescript, rust, go or other')
    p.add_argument('--handle', dest='gb_handle', help='optional house handle filter')
    p.add_argument('--limit', dest='gb_limit', type=int, default=DEFAULT_HOUSES_LIMIT, help='1-50 (default 20)')
    _formats(p)
    p = subs.add_parser('peer-reviews', help='list peer review requests/reviews or verify one offline')
    p.add_argument('gb_action', nargs='?',
                   choices=('list-requests', 'list-reviews', 'list_requests', 'list_reviews', 'verify'),
                   default='list-requests', help='list-requests (default), list-reviews or verify')
    p.add_argument('gb_review_file', nargs='?', metavar='FILE|-', help='signed peer review JSON file or - (verify)')
    p.add_argument('--status', dest='gb_status', help='open or fulfilled (list-requests)')
    p.add_argument('--repo', dest='gb_repo', help='optional OWNER/REPO filter (list-requests)')
    p.add_argument('--requester', dest='gb_requester', help='optional requester handle filter (list-requests)')
    p.add_argument('--review-request-id', dest='gb_review_request_id', help='gbrv_<16hex> filter (list-reviews)')
    p.add_argument('--reviewer', dest='gb_reviewer', help='optional reviewer handle filter (list-reviews)')
    p.add_argument('--verdict', dest='gb_verdict', help='approve, changes_requested or block (list-reviews)')
    p.add_argument('--limit', dest='gb_limit', type=int, default=DEFAULT_REVIEWS_LIMIT, help='1-50 (default 20)')
    p.add_argument('--now-ms', dest='gb_now_ms', type=int, help='UTC epoch ms for expiry checks (verify)')
    _formats(p)
    p = subs.add_parser('guard', help='what the pre-PR guardrail would do with a shell command (read-only)')
    p.add_argument('--cwd', dest='gb_cwd', help='the folder the command would run in (default: this folder)')
    p.add_argument('gb_command', metavar='COMMAND', help="the shell command, quoted: 'gh pr create --fill'")


def _formats(p, markdown=False):
    g = p.add_mutually_exclusive_group()
    g.add_argument('--json', dest='gb_json', action='store_true', help='the whole result as JSON')
    if markdown:
        g.add_argument('--markdown', dest='gb_markdown', action='store_true', help='only the Markdown lines')


def _write(stream, text):
    """text on stream in its own encoding: a character it cannot show (a title in another script, on a Windows console
    or pipe) is written as an escape instead of failing."""
    encoding = getattr(stream, 'encoding', None) or 'utf-8'
    try:
        stream.write((text + '\n').encode(encoding, 'backslashreplace').decode(encoding, 'replace'))
    except LookupError:
        stream.write((text + '\n').encode('ascii', 'backslashreplace').decode('ascii'))


def _out(text):
    _write(sys.stdout, text)


def _err(text):
    _write(sys.stderr, text)


def _read(path, max_bytes, what):
    """The text of a regular file (never through a link), or of standard input for '-'; None after an error message."""
    if path == '-':
        data = sys.stdin.buffer.read(max_bytes + 1)
    else:
        data = gitbills_guard._read_regular(os.path.abspath(path), max_bytes)
        if data is None:
            _err('gitbills: %s %s: missing, a link, not a regular file or over %d bytes'
                 % (what, display_text(path, 200), max_bytes))
            return None
    if len(data) > max_bytes:
        _err('gitbills: %s from standard input is over %d bytes' % (what, max_bytes))
        return None
    return data.decode('utf-8', 'replace')


def _code(result):
    if result.get('error'):
        return 2 if result['error'].get('code') in ('bad_arguments', 'invalid_repo', 'invalid_login', 'invalid_handle',
                                                   'invalid_base', 'invalid_field', 'invalid_diff',
                                                   'diff_too_large') else 1
    return 0


def _show(result, args, text_fn, markdown_key=None):
    if result.get('error'):
        _err('gitbills: %s (%s)' % (result['error']['message'], result['error']['code']))
    elif getattr(args, 'gb_json', False):
        _out(json.dumps(result, indent=2, ensure_ascii=True))
    elif markdown_key and getattr(args, 'gb_markdown', False):
        _out(result[markdown_key])
    else:
        _out(text_fn(result))
    return _code(result)


def _status(ctx):
    try:
        setting = ctx.get_config('preflight_guard', default=True)
    except Exception:  # noqa: BLE001 - unreadable settings keep the guard on
        setting = True
    here = os.getcwd()
    git = gitbills_guard.find_trusted_git([here, gitbills_guard._repo_root(here) or here])
    _out('GitBills for Hermes %s (engine from %s; outside Hermes: %s)' % (VERSION, ENGINE_SOURCE, PREFLIGHT_COMMAND))
    _out('  pre-PR guardrail: %s (%s; `hermes config set %s false` turns it off)'
         % ('off' if setting is False else 'on', SETTING_KEY, SETTING_KEY))
    _out('  git it runs: %s' % (git or 'none found outside this folder (checks of the change are skipped)'))
    _out('  tools: %s (read-only)' % ', '.join(tools.TOOL_NAMES))
    _out('  network: api.github.com and gitbills.com only, without credentials, for public reads')
    return 0


def _preflight(args):
    call = {'title': args.gb_title or ''}
    body = args.gb_body
    if args.gb_body_file:
        body = _read(args.gb_body_file, MAX_BODY_CHARS * 4, 'body file')
        if body is None:
            return 2
    if body is not None:
        call['body'] = body
    if args.gb_diff:
        if args.gb_base:
            _err('gitbills: --diff and --base cannot be combined')
            return 2
        call['diff'] = _read(args.gb_diff, MAX_DIFF_BYTES, 'diff')
        if call['diff'] is None:
            return 2
        if args.gb_policy:
            call['policy'] = _read(args.gb_policy, POLICY_MAX_BYTES, 'policy')
            if call['policy'] is None:
                return 2
    elif args.gb_policy:
        _err('gitbills: --policy goes with --diff (a checkout uses the AGENTS.md of its base commit)')
        return 2
    for key, value in (('cwd', args.gb_cwd), ('base', args.gb_base), ('repo', args.gb_repo), ('pr_number', args.gb_pr)):
        if value is not None:
            call[key] = value
    result = tools.run('gitbills_preflight', call, os.getcwd, confine=False)
    code = _show(result, args, lambda r: format_preflight_terminal(dict(r, signals=r['findings'])), 'markdown_receipt')
    if code == 0 and result.get('ok') is False:
        return 1
    return code


def _policy(args):
    target = args.gb_target
    if target and os.path.isfile(target):
        text = _read(target, POLICY_MAX_BYTES, 'policy file')
        if text is None:
            return 2
        result = tools.run('gitbills_policy', {'text': text})
        result['source'] = target
    elif target and not os.path.exists(target):
        result = tools.run('gitbills_policy', {'repo': target})
    else:
        result = tools.run('gitbills_policy', {'cwd': target} if target else {}, os.getcwd, confine=False)
    if result.get('error'):
        return _show(result, args, None)

    def text(r):
        parsed = {'found': r['found'], 'heading_line': r.get('heading_line'), 'unrecognized': r.get('unrecognized', []),
                  'rules': dict(parse_policy('')['rules'], **r.get('rules', {}))}
        return format_policy_terminal(parsed, r.get('source') or 'AGENTS.md') + (
            '\n  %s' % r['note'] if r.get('note') else '')
    code = _show(result, args, text)
    return code if code else (0 if result.get('found') else 1)


def _triage(args):
    call = {'repo': args.gb_repo, 'limit': args.gb_limit, 'policy': not args.gb_no_policy}
    return _show(tools.run('gitbills_triage', call), args, format_triage_terminal)


def _standing(args):
    return _show(tools.run('gitbills_standing', {'login': args.gb_login}), args, format_standing_terminal, 'markdown')


def _format_verify_bill_terminal(res):
    if 'hop_count' in res or not res.get('ok'):
        return format_endorse_verify_terminal(res)
    proto = res.get('protocol') or res.get('kind') or 'gitbills'
    if proto == 'gitbills-residual-settle/1':
        return ('GitBills bill verification: valid (%s, %s, @%s -> @%s, %d units)'
                % (proto, res['residual_id'], res['debtor_handle'], res['creditor_handle'], res['amount_units']))
    if proto == 'gitbills-challenge/1':
        return ('GitBills bill verification: valid (%s, %s, %s by @%s)'
                % (proto, res['challenge_id'], res['outcome'], res['challenger_handle']))
    if proto == 'gitbills-attestation/1':
        return ('GitBills bill verification: valid (%s, %s, %s#%d by @%s)'
                % (proto, res['attestation_id'], res['repo'], res['pr_number'], res['attester_handle']))
    if proto == 'gitbills-observation/1':
        return ('GitBills bill verification: valid (%s, %s, %s, %s#%d by @%s)'
                % (proto, res['observation_id'], res['verdict'], res.get('repo') or '-', res['pr_number'],
                   res['observer_handle']))
    if proto == 'gitbills-verify-request/1':
        return ('GitBills bill verification: valid (%s, %s, %s#%d, %d units by @%s)'
                % (proto, res['request_id'], res['repo'], res['pr_number'], res['reward_units'],
                   res['requester_handle']))
    if proto == 'gitbills-house/1':
        return ('GitBills bill verification: valid (%s, %s, @%s, quorum=%d)'
                % (proto, res['house_id'], res['house_handle'], res['min_quorum']))
    if res.get('kind') == 'peer_review_bundle':
        return ('GitBills bill verification: valid (peer_review_bundle, %s -> %s, %s, @%s reviewed @%s)'
                % (res['review_request_id'], res['review_id'], res['verdict'], res['reviewer_handle'],
                   res['requester_handle']))
    if proto == 'gitbills-review-request/1':
        return ('GitBills bill verification: valid (%s, %s, %s#%d, %d units by @%s)'
                % (proto, res['review_request_id'], res['repo'], res['pr_number'], res['reward_units'],
                   res['requester_handle']))
    if proto == 'gitbills-review/1':
        return ('GitBills bill verification: valid (%s, %s, %s, %d finding(s) by @%s)'
                % (proto, res['review_id'], res['verdict'], res['finding_count'], res['reviewer_handle']))
    return 'GitBills bill verification: valid (%s)' % proto


def _verify_bill(args):
    raw = _read(args.gb_bill, tools.MAX_TEXT_ARG, 'bill file')
    if raw is None:
        return 2
    call = {'bill': raw}
    if args.gb_now_ms is not None:
        call['now_ms'] = args.gb_now_ms
    result = tools.run('gitbills_verify_bill', call)
    code = _show(result, args, _format_verify_bill_terminal)
    if code == 0 and result.get('ok') is False:
        return 1
    return code


def _clear(args):
    raw = _read(args.gb_clear, tools.MAX_TEXT_ARG, 'clearing file')
    if raw is None:
        return 2
    result = tools.run('gitbills_clear', {'input': raw})
    code = _show(result, args, lambda r: json.dumps(r, indent=2))
    if code == 0 and result.get('ok') is False:
        return 1
    return code


def _work_feed(args):
    call = {'limit': args.gb_limit}
    if args.gb_viewer is not None:
        call['viewer'] = args.gb_viewer
    if args.gb_repo is not None:
        call['repo'] = args.gb_repo
    return _show(tools.run('gitbills_work_feed', call), args, format_work_feed_terminal)


def _par_scorecard(args):
    call = {'handle': args.gb_handle} if args.gb_handle is not None else {}
    return _show(tools.run('gitbills_par_scorecard', call), args, format_par_scorecard_terminal)


def _observatory(args):
    call = {'limit': args.gb_limit}
    if args.gb_repo is not None:
        call['repo'] = args.gb_repo
    if args.gb_verdict is not None:
        call['verdict'] = args.gb_verdict
    if args.gb_agent is not None:
        call['agent'] = args.gb_agent
    if args.gb_ecosystem is not None:
        call['ecosystem'] = args.gb_ecosystem
    if args.gb_house is not None:
        call['house'] = args.gb_house
    return _show(tools.run('gitbills_observatory', call), args, format_observatory_terminal)


def _houses(args):
    action = getattr(args, 'gb_action', 'list') or 'list'
    if action == 'verify':
        if not args.gb_house_file:
            _err('gitbills: houses verify requires FILE or - for standard input')
            return 2
        raw = _read(args.gb_house_file, tools.MAX_TEXT_ARG, 'house file')
        if raw is None:
            return 2
        result = tools.run('gitbills_houses', {'action': 'verify', 'house': raw})
        code = _show(result, args, format_houses_terminal)
        if code == 0 and result.get('ok') is False:
            return 1
        return code
    call = {'action': 'list', 'limit': args.gb_limit}
    if args.gb_ecosystem is not None:
        call['ecosystem'] = args.gb_ecosystem
    if args.gb_handle is not None:
        call['handle'] = args.gb_handle
    return _show(tools.run('gitbills_houses', call), args, format_houses_terminal)


def _peer_reviews(args):
    action = (getattr(args, 'gb_action', 'list-requests') or 'list-requests').replace('-', '_')
    if action == 'verify':
        if not args.gb_review_file:
            _err('gitbills: peer-reviews verify requires FILE or - for standard input')
            return 2
        raw = _read(args.gb_review_file, tools.MAX_TEXT_ARG, 'peer review file')
        if raw is None:
            return 2
        call = {'action': 'verify', 'payload': raw}
        if args.gb_now_ms is not None:
            call['now_ms'] = args.gb_now_ms
        result = tools.run('gitbills_peer_reviews', call)
        code = _show(result, args, format_peer_reviews_terminal)
        if code == 0 and result.get('ok') is False:
            return 1
        return code
    call = {'action': action, 'limit': args.gb_limit}
    if action == 'list_requests':
        if args.gb_status is not None:
            call['status'] = args.gb_status
        if args.gb_repo is not None:
            call['repo'] = args.gb_repo
        if args.gb_requester is not None:
            call['requester'] = args.gb_requester
    else:
        if args.gb_review_request_id is not None:
            call['review_request_id'] = args.gb_review_request_id
        if args.gb_reviewer is not None:
            call['reviewer'] = args.gb_reviewer
        if args.gb_verdict is not None:
            call['verdict'] = args.gb_verdict
    return _show(tools.run('gitbills_peer_reviews', call), args, format_peer_reviews_terminal)


def _guard(args):
    cwd = gitbills_guard.call_cwd({'workdir': args.gb_cwd} if args.gb_cwd else {}, os.getcwd())
    parsed = gitbills_guard.parse_command(args.gb_command)
    if not parsed.calls:
        _out('allowed: the command runs no `gh pr create` (the guardrail leaves it alone)')
        return 0
    answer = gitbills_guard.inspect_pre_pr_command(args.gb_command, cwd=cwd, parsed=parsed)
    if answer is None:
        _out('allowed: %d `gh pr create` call(s), no problem found' % len(parsed.calls))
        return 0
    _out('blocked: %s' % answer['message'])
    return 1


def run(args, ctx):
    cmd = getattr(args, 'gitbills_command', None)
    if cmd == 'status':
        return _status(ctx)
    if cmd == 'preflight':
        return _preflight(args)
    if cmd == 'policy':
        return _policy(args)
    if cmd == 'triage':
        return _triage(args)
    if cmd == 'standing':
        return _standing(args)
    if cmd == 'verify-bill':
        return _verify_bill(args)
    if cmd == 'clear':
        return _clear(args)
    if cmd == 'work-feed':
        return _work_feed(args)
    if cmd == 'par-scorecard':
        return _par_scorecard(args)
    if cmd == 'observatory':
        return _observatory(args)
    if cmd == 'houses':
        return _houses(args)
    if cmd == 'peer-reviews':
        return _peer_reviews(args)
    if cmd == 'guard':
        return _guard(args)
    _out('usage: hermes gitbills status | preflight [--base REF] [--title T] [--body B] [--json|--markdown] | '
         'policy [PATH|OWNER/REPO] | triage OWNER/REPO [--limit N] | standing LOGIN | verify-bill FILE|- | '
         'clear FILE|- | work-feed [--viewer H] [--repo R] [--limit N] | par-scorecard [HANDLE] | '
         'observatory [--repo R] [--verdict V] [--agent A] [--ecosystem E] [--house H] [--limit N] | '
         'houses [list [--ecosystem E] [--handle H] [--limit N] | verify FILE|-] | '
         'peer-reviews [list-requests|list-reviews|verify FILE|-] | guard COMMAND')
    return 2
