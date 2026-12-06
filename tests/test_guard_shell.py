"""parse_command reads a command as a shell would: through wrappers, subshells and continuations; gh pr create's options
follow pflag; a cd carries over only where the shell keeps it (red-team F7); hostile text costs linear time."""
import os
import tempfile
import time
import unittest

from helpers import RLO, guard

WRAPPED = ('cd /tmp && gh pr create --fill', 'GH_TOKEN=x gh pr create --fill', 'sudo -E gh pr create --fill',
           'env -u X FOO=1 gh pr create --fill', 'bash -lc "gh pr create --fill"', "sh -c 'gh pr new --fill'",
           'eval "gh pr create --fill"', 'url=$(gh pr create --fill)', 'echo "$(gh pr create --fill)"',
           'if true; then gh pr create --fill; fi', '"C:/Program Files/GitHub CLI/gh.exe" pr create --fill',
           'gh pr -R owner/repo create --fill', 'timeout 30 gh pr create --fill', 'time gh pr create --fill',
           'xargs gh pr create --fill', 'gh pr \\\n  create --fill', 'bash <<EOF\ngh pr create --fill\nEOF\n',
           'git add -A && git commit -m wip && git push && gh pr create --fill', 'cmd /c gh pr create --fill',
           'pwsh -Command gh pr create --fill', '`gh pr create --fill`', '(cd repo; gh pr create --fill)',
           'gh pr --repo=owner/repo create --fill', 'gh pr "create" --fill', "gh 'pr' create --fill",
           'gh.EXE pr create --fill', 'GH pr create --fill', 'gh pr cr""eate --fill', "gh pr c'r'eate --fill",
           'gh pr cre\\ate --fill', '"g"h pr create --fill', 'cd /tmp | true; gh pr create --fill',
           '(cd /tmp) && gh pr create --fill', 'gh pr create -t T -F - < body.md', 'nohup gh pr create --fill &',
           'stdbuf -oL gh pr create --fill', 'doas gh pr create --fill', 'command gh pr create --fill',
           'busybox sh -c "gh pr create --fill"', 'env -S "gh pr create --fill"')


class ReadsTheShell(unittest.TestCase):
    def test_wrappers_subshells_and_continuations_are_seen_through(self):
        for command in WRAPPED:
            with self.subTest(command=command):
                self.assertEqual(len(guard.parse_command(command).calls), 1)
                parsed = guard.parse_tool_call('terminal', {'command': command})
                self.assertIsNotNone(parsed, 'the fast path dropped a real gh pr create')
                self.assertEqual(len(parsed.calls), 1)

    def test_encoded_powershell_is_decoded(self):
        import base64
        encoded = base64.b64encode('gh pr create --fill'.encode('utf-16-le')).decode()
        self.assertEqual(len(guard.parse_command(f'pwsh -EncodedCommand {encoded}').calls), 1)

    def test_gh_pr_create_options_follow_pflag(self):
        cases = {
            'gh pr create --title T --body B': {'title': 'T', 'body': 'B'},
            'gh pr create --title=T --body=B --base main': {'title': 'T', 'body': 'B', 'base': 'main'},
            'gh pr create -t T -b B -B dev': {'title': 'T', 'body': 'B', 'base': 'dev'},
            'gh pr create -tT -bB': {'title': 'T', 'body': 'B'},
            'gh pr create -dt T --fill': {'title': 'T', 'draft': True, 'fill': True},
            'gh pr create -F notes.md': {'body-file': 'notes.md'},
            'gh pr create --fill=false': {'fill': False},
            "gh pr create --body $'a\\u202eb'": {'body': 'a' + RLO + 'b'},
            'gh pr create --head owner:topic --fill-first': {'head': 'owner:topic', 'fill-first': True},
        }
        for command, want in cases.items():
            with self.subTest(command=command):
                self.assertEqual(guard.parse_command(command).calls[0].opts, want)

    def test_cd_before_the_call_sets_its_folder(self):
        base = tempfile.gettempdir()
        calls = []
        guard._analyze(guard._lex('cd sub && cd .. && cd other && gh pr create --fill', 0), base, 0, calls, [])
        self.assertEqual(calls[0].cwd, os.path.normpath(os.path.join(base, 'other')))
        calls = []
        guard._analyze(guard._lex('cd "$REPO" && gh pr create --fill', 0), base, 0, calls, [])
        self.assertIsNone(calls[0].cwd, 'a folder only the shell knows is unknown here')
        calls = []
        guard._analyze(guard._lex('cd "$(git rev-parse --show-toplevel)" && gh pr create --fill', 0), base, 0, calls,
                       [])
        self.assertEqual(calls[0].cwd, base, "the checkout's top level is found from the folder itself")

    def test_arithmetic_shifts_are_no_heredocs(self):
        self.assertEqual(len(guard.parse_command('((n = 1 << 2))\ngh pr create --fill').calls), 1)
        self.assertEqual(len(guard.parse_command('echo $((1 << 2))\ngh pr create --fill').calls), 1)

    def test_git_add_pathspecs_are_followed(self):
        calls, adds = [], []
        base = tempfile.gettempdir()
        command = 'git add -A && git add src docs/a.md && git add -n x && gh pr create --fill'
        guard._analyze(guard._lex(command, 0), base, 0, calls, adds)
        self.assertEqual([(a.all, a.paths) for a in adds], [(True, []), (False, ['src', 'docs/a.md'])],
                         'a dry run (-n) stages nothing')

    def test_call_cwd_prefers_workdir_then_the_session_folder(self):
        base = tempfile.gettempdir()
        self.assertEqual(guard.call_cwd({'workdir': 'sub'}, base), os.path.normpath(os.path.join(base, 'sub')))
        self.assertEqual(guard.call_cwd({}, base), base)
        self.assertEqual(guard.call_cwd({'cwd': base}, None), os.path.normpath(base))


class F7Folders(unittest.TestCase):
    """F7: a cd carries over only where the shell keeps it."""

    def folders(self, command, base):
        calls = []
        guard._analyze(guard._lex(command, 0), base, 0, calls, [])
        return [c.cwd for c in calls]

    def test_cd_carries_over_only_where_the_shell_keeps_it(self):
        base = tempfile.gettempdir()
        x = os.path.normpath(os.path.join(base, 'x'))
        X = x.replace(os.sep, '/')
        cases = {
            f'cd {X} && gh pr create --fill': [x],
            f'cd {X}; gh pr create --fill': [x],
            f'cd {X}\ngh pr create --fill': [x],
            f'{{ cd {X}; }}; gh pr create --fill': [x],
            f'(cd {X}; gh pr create --fill)': [x],
            f'cd {X} && gh pr create --fill &': [x],
            f'false && cd {X} && gh pr create --fill': [x],
            f'cd {X} || exit 1; gh pr create --fill': [x],
            f'(cd {X}) && gh pr create --fill': [base],
            f'(cd {X}); gh pr create --fill': [base],
            f'cd {X} | true; gh pr create --fill': [base],
            f'true | cd {X}; gh pr create --fill': [base],
            f'cd {X} & gh pr create --fill': [base],
            f'false && cd {X}; gh pr create --fill': [None],
            f'true || cd {X}; gh pr create --fill': [None],
            f'((n = 1)) && cd {X}; gh pr create --fill': [None],
            f'(cd {X} && gh pr create --fill); gh pr create --fill': [x, base],
        }
        for command, want in cases.items():
            with self.subTest(command=command):
                self.assertEqual(self.folders(command, base), want)

    def test_deep_nesting_is_read_flat_and_finds_the_call(self):
        command = '( ' * 5_000 + 'gh pr create --fill' + ' )' * 5_000
        self.assertEqual(len(guard.parse_command(command).calls), 1)


class LinearTime(unittest.TestCase):
    """Hermes blocks a call whose hook runs past 30 s, so no input may cost quadratic time."""

    def test_hostile_text_costs_linear_time(self):
        run = ' ' * 200_000
        cases = [
            (guard.mentions_pr_create, ('gh' + run + 'x') * 3),
            (guard.parse_command, '$(' * 5_000 + 'gh pr create' + ')' * 5_000),
            (guard.parse_command, "'" + 'gh pr create ' * 20_000),
            (guard.parse_command, '( ' * 5_000 + 'gh pr create' + ' )' * 5_000),
            (guard.parse_command, 'cd a && ' * 20_000 + 'gh pr create'),
            (guard.mentions_pr_create, ('"g' + run + "h'") * 3),
            (guard._ISSUE_REF_RE.search, 'a.' * 100_000),
            (guard._ISSUE_REF_RE.search, 'https://github.com/' + 'a' * 200_000),
        ]
        for fn, text in cases:
            t0 = time.perf_counter()
            fn(text)
            self.assertLess(time.perf_counter() - t0, 1.0, f'{fn.__name__} on {text[:40]!r}')


if __name__ == '__main__':
    unittest.main()
