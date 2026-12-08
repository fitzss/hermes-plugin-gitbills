"""The hook's fast path: every tool call that does not open a pull request returns None with no subprocess, no file
read and no settings read; comments, quoted text, heredoc bodies and `echo gh pr create` open none; every real spelling
of `gh pr create` gets past it (red-team F4)."""
import tempfile
import time
import unittest
from unittest import mock

from helpers import GITHUB_TOKEN, SHELL_TOOLS, Ctx, guard, plugin, rmtree

ORDINARY = ['ls', 'ls -la', 'pytest -q tests/', 'python -m pytest', 'git status', 'git push -u origin HEAD',
            'git commit -m "fix: pr create flow"', 'gh pr list', 'gh pr view 12', 'gh pr checks', 'gh issue create',
            'npm test', 'cat README.md', 'make build']
NOT_A_PR = ['echo gh pr create', '# gh pr create', 'ls # gh pr create --fill', "printf 'gh pr create'",
            'git commit -m "gh pr create"', 'cat <<EOF\ngh pr create --fill\nEOF\n', 'command -v gh pr create',
            'echo "run: gh pr create"', "grep -r 'gh pr create' docs"]


class FastPath(unittest.TestCase):
    def no_io(self):
        return [mock.patch.object(guard.subprocess, 'Popen'), mock.patch.object(guard, '_read_regular'),
                mock.patch.object(guard, '_usable_dir'), mock.patch.object(guard, '_repo_root'),
                mock.patch.object(guard, 'find_trusted_git'), mock.patch.object(guard, '_run_git'),
                mock.patch.object(guard.os, 'getcwd')]

    def test_ordinary_shell_commands_never_touch_git_files_or_settings(self):
        patches = self.no_io()
        mocks = [p.start() for p in patches]
        try:
            for tool in SHELL_TOOLS:
                for command in ORDINARY + NOT_A_PR:
                    ctx = Ctx()
                    with self.subTest(tool=tool, command=command):
                        self.assertIsNone(plugin._gate(ctx, tool, {'command': command}))
                        self.assertNotIn('preflight_guard', ctx.asked)
        finally:
            for p in patches:
                p.stop()
        for m in mocks:
            m.assert_not_called()

    def test_echo_comments_and_quotes_are_not_pull_requests_but_a_real_one_is(self):
        for command in NOT_A_PR:
            self.assertIsNone(guard.parse_tool_call('terminal', {'command': command}), command)
        for command in ('gh pr create --fill', 'echo start && gh pr create --fill', 'gh pr new --fill'):
            parsed = guard.parse_tool_call('terminal', {'command': command})
            self.assertIsNotNone(parsed, command)
            self.assertEqual(len(parsed.calls), 1, command)

    def test_other_tools_and_argument_shapes_are_left_alone(self):
        for tool in ('web_search', 'read_file', 'write_file', 'gitbills_preflight', 'execute_code', None, 7):
            self.assertIsNone(guard.parse_tool_call(tool, {'command': 'gh pr create --fill'}), tool)
        for args in ('gh pr create', ['gh pr create'], None, {}, {'command': None}, {'command': 42}):
            self.assertIsNone(guard.parse_tool_call('terminal', args), args)
        for key in ('command', 'cmd', 'script'):
            self.assertIsNotNone(guard.parse_tool_call('execute_command', {key: 'gh pr create --fill'}), key)

    def test_the_plugins_own_tools_never_reach_the_guard(self):
        with mock.patch.object(guard, 'inspect_pre_pr_command') as inspect:
            for name in ('gitbills_preflight', 'gitbills_policy', 'gitbills_triage', 'gitbills_standing',
                         'gitbills_verify_bill'):
                ctx = Ctx()
                self.assertIsNone(plugin._gate(ctx, name, {'command': 'gh pr create --fill'}))
                self.assertEqual(ctx.asked, [])
        inspect.assert_not_called()

    def test_the_fast_path_takes_under_50_microseconds(self):
        ctx, args = Ctx(), {'command': 'python -m pytest -q tests/ && git status --short'}
        best = None
        for _ in range(5):
            t0 = time.perf_counter()
            for _ in range(2000):
                plugin._gate(ctx, 'terminal', args)
            per_call = (time.perf_counter() - t0) / 2000
            best = per_call if best is None else min(best, per_call)
        self.assertLess(best, 50e-6, f'{best * 1e6:.1f} microseconds a call')


class F4FastPath(unittest.TestCase):
    """F4: every real spelling of gh pr create gets past the fast path, through the hook's entry point."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='gbp')
        self.addCleanup(rmtree, self.tmp)

    def test_every_spelling_is_guarded_through_the_hook(self):
        for command in (f'gh pr -R owner/repo create -t T -b "{GITHUB_TOKEN}"',
                        f'gh pr --repo=owner/repo create -t T -b "{GITHUB_TOKEN}"',
                        f'gh pr "create" -t T -b "{GITHUB_TOKEN}"', f"gh 'pr' create -t T -b {GITHUB_TOKEN}",
                        f'gh.EXE pr create -t T -b {GITHUB_TOKEN}', f'gh pr cr""eate -t T -b {GITHUB_TOKEN}',
                        f'gh pr new -t T -b {GITHUB_TOKEN}'):
            with self.subTest(command=command.replace(GITHUB_TOKEN, 'KEY')):
                self.assertIsNotNone(guard.parse_tool_call('terminal', {'command': command}))
                out = plugin._gate(Ctx(), 'terminal', {'command': command, 'workdir': self.tmp})
                self.assertEqual(out['action'], 'block')

    def test_the_hint_is_loose_but_ordinary_commands_stay_on_the_fast_path(self):
        for command in ('gh pr -R o/r create', 'GH.exe pr new', 'gh pr "create"', 'gh pr cr""eate', '"g"h pr create'):
            self.assertTrue(guard.mentions_pr_create(command), command)
        for command in ('ls', 'git status', 'pytest -q', 'git commit -m "fix: pr create flow"', 'gh pr list',
                        'cd ~/github', 'echo ghost create', None, 7):
            self.assertFalse(guard.mentions_pr_create(command), command)


if __name__ == '__main__':
    unittest.main()
