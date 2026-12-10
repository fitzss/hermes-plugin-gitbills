"""`hermes gitbills ...`: the argparse tree the plugin registers, and each read-only subcommand's output and exit code
(0 ready, allowed or done; 1 blocked or a failure; 2 bad input)."""
import argparse
import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from helpers import (GIT, GITHUB_TOKEN, Ctx, FakeGitHub, RepoCase, added_diff, bill, cli, contents_file, plugin, pr,
                     remote, rmtree, routes, search_answer, standing, write)


def parse(*argv):
    parser = argparse.ArgumentParser(prog='hermes gitbills')
    cli.setup(parser)
    return parser.parse_args(list(argv))


def run(*argv, ctx=None, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        if stdin is not None:
            with mock.patch.object(cli.sys, 'stdin', stdin):
                code = cli.run(parse(*argv), ctx or Ctx())
        else:
            code = cli.run(parse(*argv), ctx or Ctx())
    return code, out.getvalue(), err.getvalue()


class Wiring(unittest.TestCase):
    def test_the_command_is_registered_with_its_handler(self):
        ctx = Ctx()
        plugin.register(ctx)
        help_text, setup_fn, handler_fn = ctx.cli['gitbills']
        self.assertIn('read-only', help_text)
        parser = argparse.ArgumentParser()
        setup_fn(parser)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(handler_fn(parser.parse_args(['status'])), 0)
        self.assertIn('GitBills for Hermes 0.9.0', out.getvalue())

    def test_no_subcommand_prints_usage(self):
        code, out, _ = run()
        self.assertEqual(code, 2)
        self.assertIn('usage: hermes gitbills status', out)

    def test_every_subcommand_parses(self):
        for argv in (['status'], ['preflight', '--base', 'origin/main', '--json'], ['policy', 'o/r'],
                     ['triage', 'o/r', '--limit', '3', '--no-policy'], ['standing', 'octocat', '--markdown'],
                     ['verify-bill', 'bill.json', '--now-ms', '1765000000000'], ['clear', 'obs.json'],
                     ['work-feed', '--viewer', 'alice', '--repo', 'o/r', '--limit', '5'],
                     ['par-scorecard', 'alice', '--json'],
                     ['observatory', '--repo', 'o/r', '--verdict', 'proven', '--agent', 'claude', '--ecosystem',
                      'python', '--house', 'py-guild'],
                     ['houses', 'list', '--ecosystem', 'python', '--handle', 'py-guild', '--limit', '5'],
                     ['houses', 'verify', 'house.json'],
                     ['peer-reviews', 'list-requests', '--status', 'open', '--repo', 'o/r', '--requester', 'alice'],
                     ['peer-reviews', 'list-reviews', '--review-request-id', 'gbrv_0123456789abcdef', '--reviewer',
                      'bob', '--verdict', 'approve'],
                     ['peer-reviews', 'verify', 'review.json', '--now-ms', '1765000000000'],
                     ['guard', 'gh pr create --fill', '--cwd', '.']):
            self.assertEqual(parse(*argv).gitbills_command, argv[0])


class Output(unittest.TestCase):
    def test_text_a_console_cannot_show_is_escaped_never_a_crash(self):
        stream = io.TextIOWrapper(io.BytesIO(), encoding='cp1252', newline='')
        title = 'Fix ' + chr(0x4FEE) + chr(0x590D) + ' parser'
        cli._write(stream, title)
        stream.flush()
        written = stream.buffer.getvalue().decode('cp1252')
        self.assertEqual(written, 'Fix \\u4fee\\u590d parser\n')


class Status(unittest.TestCase):
    def test_status_names_the_setting_git_tools_and_network(self):
        code, out, _ = run('status', ctx=Ctx(preflight_guard=False))
        self.assertEqual(code, 0)
        self.assertIn('pre-PR guardrail: off', out)
        self.assertIn('plugins.entries.gitbills.settings.preflight_guard', out)
        self.assertIn('uvx --from gitbills==0.7.0 gitbills preflight --base origin/main', out)
        self.assertIn('gitbills_preflight, gitbills_policy, gitbills_triage, gitbills_standing, gitbills_verify_bill, '
                      'gitbills_clear, gitbills_work_feed, gitbills_par_scorecard, gitbills_observatory, '
                      'gitbills_houses, gitbills_peer_reviews, gitbills_post_bounty, gitbills_verify_observation', out)
        self.assertIn('api.github.com and gitbills.com only', out)
        self.assertIn('pre-PR guardrail: on', run('status')[1])
        self.assertIn('pre-PR guardrail: on', run('status', ctx=Ctx(raises=True))[1])


class Preflight(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='gbc')
        self.addCleanup(rmtree, self.tmp)

    def write(self, name, content):
        path = os.path.join(self.tmp, name)
        write(path, content)
        return path

    def test_a_diff_file_text_json_and_markdown(self):
        clean = self.write('clean.diff', added_diff('src/a.py', ['a = 1']))
        code, out, _ = run('preflight', '--diff', clean)
        self.assertEqual(code, 0)
        self.assertIn('GitBills preflight: ready', out)
        code, out, _ = run('preflight', '--diff', clean, '--json')
        self.assertEqual(json.loads(out)['verdict'], 'ready')
        code, out, _ = run('preflight', '--diff', clean, '--markdown')
        self.assertTrue(out.startswith('**GitBills preflight:** `ready`'))
        self.assertEqual(len(out.strip().split('\n')), 2)

    def test_a_blocked_change_exits_1_without_echoing_the_credential(self):
        bad = self.write('bad.diff', added_diff('src/a.py', [f'K = "{GITHUB_TOKEN}"']))
        code, out, _ = run('preflight', '--diff', bad)
        self.assertEqual(code, 1)
        self.assertIn('blocked_security', out)
        self.assertIn('secret_leak/github_token in src/a.py line 1', out)
        self.assertNotIn(GITHUB_TOKEN, out)

    def test_policy_body_file_and_stdin(self):
        diff = self.write('x.diff', added_diff('src/a.py', ['a = 1']))
        policy = self.write('policy.md', '## GitBills\n- Issue link: required\n')
        body = self.write('body.md', 'Fixes #3\n')
        self.assertEqual(run('preflight', '--diff', diff, '--policy', policy, '--title', 'Add a')[0], 1)
        self.assertEqual(run('preflight', '--diff', diff, '--policy', policy, '--body-file', body)[0], 0)
        stdin = io.TextIOWrapper(io.BytesIO(added_diff('src/b.py', ['b = 1']).encode()))
        code, out, _ = run('preflight', '--diff', '-', stdin=stdin)
        self.assertEqual(code, 0, out)

    def test_bad_input_exits_2(self):
        diff = self.write('x.diff', added_diff('src/a.py', ['a = 1']))
        self.assertEqual(run('preflight', '--diff', diff, '--base', 'origin/main')[0], 2)
        self.assertEqual(run('preflight', '--policy', diff)[0], 2)
        code, _, err = run('preflight', '--diff', os.path.join(self.tmp, 'missing.diff'))
        self.assertEqual(code, 2)
        self.assertIn('missing, a link, not a regular file', err)
        self.assertEqual(run('preflight', '--diff', diff, '--repo', 'not a repo')[0], 2)


@unittest.skipUnless(GIT, 'needs git on PATH')
class PreflightCheckout(RepoCase):
    def test_a_checkout_and_its_base(self):
        self.write('src/a.py', 'a = 1\n')
        self.commit('a')
        code, out, _ = run('preflight', '--cwd', self.repo, '--base', 'origin/main')
        self.assertEqual(code, 0, out)
        self.assertIn('ready', out)
        code, _, err = run('preflight', '--cwd', self.repo, '--base', 'origin/nope')
        self.assertEqual(code, 1)
        self.assertIn('fetch it first', err)


class Guard(unittest.TestCase):
    def test_what_the_guardrail_would_do(self):
        tmp = tempfile.mkdtemp(prefix='gbg')
        self.addCleanup(rmtree, tmp)
        code, out, _ = run('guard', 'ls -la', '--cwd', tmp)
        self.assertEqual((code, out.strip()), (0, 'allowed: the command runs no `gh pr create` (the guardrail leaves '
                                                  'it alone)'))
        code, out, _ = run('guard', 'gh pr create -t T -b ok', '--cwd', tmp)
        self.assertEqual(code, 0)
        self.assertIn('allowed: 1 `gh pr create` call(s), no problem found', out)
        code, out, _ = run('guard', f'gh pr create -t T -b "{GITHUB_TOKEN}"', '--cwd', tmp)
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith('blocked: GitBills Pre-PR Guardrail blocked `gh pr create`'))
        self.assertNotIn(GITHUB_TOKEN, out)


class Remote(unittest.TestCase):
    def with_github(self, table, *argv):
        with mock.patch.object(remote, 'DEFAULT_OPENER', FakeGitHub(routes(table))):
            return run(*argv)

    def test_policy_of_a_public_repository_and_of_a_local_file(self):
        table = {'/repos/o/r/contents/AGENTS.md': (200, contents_file('## GitBills\n- agents: none\n'))}
        code, out, _ = self.with_github(table, 'policy', 'o/r')
        self.assertEqual(code, 0)
        self.assertIn('agents: maintainers_only', out)
        code, out, _ = self.with_github(table, 'policy', 'o/r', '--json')
        self.assertTrue(json.loads(out)['guard_enforces']['agents_maintainers_only'])
        tmp = tempfile.mkdtemp(prefix='gbp')
        self.addCleanup(rmtree, tmp)
        path = os.path.join(tmp, 'AGENTS.md')
        write(path, '# Nothing for agents\n')
        code, out, _ = run('policy', path)
        self.assertEqual(code, 1, 'no policy section: exit 1')
        self.assertIn('No "## Pull requests from agents" section', out)

    def test_triage_and_standing(self):
        table = {'/repos/o/r/pulls': (200, [pr(1, 'maint', 'OWNER'), pr(2, 'new', 'NONE', sha='d' * 40)])}
        code, out, _ = self.with_github(table, 'triage', 'o/r', '--no-policy')
        self.assertEqual(code, 0)
        self.assertIn('ready_for_review (1)', out)
        self.assertIn('/gitbills vouch ' + 'd' * 40, out)
        q = standing.queries('octocat')
        table = {('search', q['merged']): (200, search_answer(3)),
                 ('search', q['closed_unmerged']): (200, search_answer(1)),
                 ('search', q['recent']): (200, search_answer(0))}
        code, out, _ = self.with_github(table, 'standing', 'octocat')
        self.assertEqual(code, 0)
        self.assertIn('octocat (emerging_contributor)', out)
        code, out, _ = self.with_github(table, 'standing', 'octocat', '--markdown')
        self.assertTrue(out.startswith('**GitBills standing:** `octocat`'))

    def test_failures_exit_1_and_bad_input_2(self):
        code, _, err = self.with_github({}, 'triage', 'o/r')
        self.assertEqual(code, 1)
        self.assertIn('not_found', err)
        self.assertEqual(self.with_github({}, 'standing', 'not a login')[0], 2)
        self.assertEqual(self.with_github({}, 'triage', 'o/r', '--limit', '99')[0], 2)


class VerifyBill(unittest.TestCase):
    def test_verify_bill_file_and_stdin(self):
        import hashlib
        tmp = tempfile.mkdtemp(prefix='gbv')
        self.addCleanup(rmtree, tmp)
        sk = hashlib.sha256(b'cli-alice').hexdigest()
        hop = bill.sign_endorsement_hop({
            'chain_id': 'vend_0123456789abcdef',
            'origin_ref': 'octo/widgets#1',
            'endorser_handle': 'alice',
            'endorsee_handle': 'bob',
            'amount_micro_credits': 100_000,
            'purpose': 'pay_peer',
            'target_ref': 'octo/widgets#2',
            'expires_at': '2026-12-30T00:00:00Z',
        }, sk, deterministic=True)
        now_ms = str(bill.parse_expiry_ms('2026-12-10T00:00:00Z'))
        p = os.path.join(tmp, 'hop.json')
        write(p, json.dumps(hop))
        code, out, _ = run('verify-bill', p, '--now-ms', now_ms)
        self.assertEqual(code, 0, out)
        self.assertIn('GitBills bill verification: valid', out)
        bad = dict(hop, amount_micro_credits=999_999)
        p_bad = os.path.join(tmp, 'bad.json')
        write(p_bad, json.dumps(bad))
        code, out, _ = run('verify-bill', p_bad, '--now-ms', now_ms)
        self.assertEqual(code, 1)
        self.assertIn('invalid', out)
        p_junk = os.path.join(tmp, 'junk.json')
        write(p_junk, '{not json')
        self.assertEqual(run('verify-bill', p_junk)[0], 2)


if __name__ == '__main__':
    unittest.main()
