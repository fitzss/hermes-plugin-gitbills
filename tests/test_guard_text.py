"""The title, body and command are checked always: a credential or a bidi character there blocks, git or not. The body
is read however --body-file - gets it, or as the same command writes the body file first (red-team F5); a body file on
a network share, a device or a \\\\?\\ path is never opened, and neither is one outside the call's folder and
checkout or reached through a link (F3)."""
import os
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock

from helpers import (ANTHROPIC_KEY, GITHUB_TOKEN, LRI, OPENAI_KEY, PREFLIGHT_COMMAND, RLO, STRIPE_KEY, Ctx, guard,
                     plugin, rmtree, write)


class PullRequestText(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='gbt')
        self.addCleanup(rmtree, self.tmp)

    def test_a_credential_in_the_body_blocks_outside_any_checkout_and_is_never_echoed(self):
        out = guard.inspect_pre_pr_command(f'gh pr create --title "Fix" --body "token {GITHUB_TOKEN}"', cwd=self.tmp)
        self.assertEqual(out['action'], 'block')
        self.assertTrue(out['message'].startswith(guard.BLOCK_PREFIX), out)
        self.assertIn('a GitHub token in the pull request body', out['message'])
        self.assertIn(guard.RUN_PREFLIGHT, out['message'])
        self.assertNotIn(GITHUB_TOKEN, out['message'])
        self.assertNotIn(GITHUB_TOKEN[4:20], out['message'])

    def test_bidi_in_the_title_or_command_blocks(self):
        out = guard.inspect_pre_pr_command(f'gh pr create --title "Fix {RLO}lla" --body ok', cwd=self.tmp)
        self.assertIn('(U+202E) in the pull request title', out['message'])
        self.assertNotIn(RLO, out['message'])
        out = guard.inspect_pre_pr_command(f'gh pr create --fill --head feat{LRI}x', cwd=self.tmp)
        self.assertIn('(U+2066) in the command', out['message'])

    def test_a_body_file_and_a_heredoc_body_are_read(self):
        write(os.path.join(self.tmp, 'pr.md'), f'Summary\n\nkey: {ANTHROPIC_KEY}\n')
        out = guard.inspect_pre_pr_command('gh pr create --title T --body-file pr.md', cwd=self.tmp)
        self.assertIn('an Anthropic API key in the pull request body file', out['message'])
        out = guard.inspect_pre_pr_command(f'gh pr create --title T --body-file - <<EOF\nkey {OPENAI_KEY}\nEOF\n',
                                           cwd=self.tmp)
        self.assertIn('an OpenAI API key in the pull request body', out['message'])

    def test_a_clean_pull_request_outside_a_checkout_passes(self):
        self.assertIsNone(guard.inspect_pre_pr_command('gh pr create --title "Fix the parser" --body "Fixes #3"',
                                                       cwd=self.tmp))
        self.assertIsNone(guard.inspect_pre_pr_command('echo gh pr create', cwd=self.tmp))

    def test_the_hook_message_names_the_pinned_gitbills_and_never_another_product(self):
        out = plugin._gate(Ctx(), 'terminal', {'command': f'gh pr create -t T -b "{STRIPE_KEY}"', 'workdir': self.tmp})
        self.assertIn(f'`{PREFLIGHT_COMMAND}`', out['message'])
        self.assertIn('gitbills_preflight', out['message'])
        low = out['message'].lower()
        for word in ('npx', 'pip install', '@fitzdoud'):
            self.assertNotIn(word, low)

    def test_at_most_eight_calls_are_read(self):
        command = '; '.join(['gh pr create -t T -b ok'] * 8 + [f'gh pr create -t T -b "{GITHUB_TOKEN}"'])
        out = guard.inspect_pre_pr_command(command, cwd=self.tmp)
        self.assertIn('in the command itself', out['message'], 'the ninth call is not read, but the command is')


class F5CommandBodies(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='gbc')
        self.addCleanup(rmtree, self.tmp)

    def write(self, name, content):
        write(os.path.join(self.tmp, name), content)

    def inspect(self, command):
        return guard.inspect_pre_pr_command(command, cwd=self.tmp)

    def test_a_credential_anywhere_in_the_command_blocks_and_is_named_once(self):
        out = self.inspect(f'GH_TOKEN={GITHUB_TOKEN} gh pr create --fill')
        self.assertIn('a GitHub token in the command itself', out['message'])
        self.assertNotIn(GITHUB_TOKEN, out['message'])
        out = self.inspect(f'gh pr create -t T -b "{GITHUB_TOKEN}"')
        self.assertIn('in the pull request body', out['message'])
        self.assertNotIn('command itself', out['message'])

    def test_what_body_file_dash_reads_is_checked(self):
        self.write('body.md', f'token {GITHUB_TOKEN}\n')
        for command in ('gh pr create -t T -F - < body.md', 'gh pr create -t T --body-file - 0< body.md',
                        'cat body.md | gh pr create -t T -F -', 'cat < body.md | gh pr create -t T -F -',
                        'gh pr create -t T -F /dev/stdin < body.md'):
            with self.subTest(command=command):
                self.assertIn('in the pull request body', self.inspect(command)['message'])
        out = self.inspect(f'echo "{GITHUB_TOKEN}" | gh pr create -t T --body-file -')
        self.assertIn('in the pull request body', out['message'])

    def test_a_body_file_the_command_writes_first_is_read_from_the_command(self):
        heredoc = f"cat > body.md <<'EOF'\nSummary\ntoken {GITHUB_TOKEN}\nEOF\ngh pr create -t T --body-file body.md"
        self.assertIn('in the pull request body file', self.inspect(heredoc)['message'], 'the file does not exist yet')
        self.write('body.md', 'an old, clean body\n')
        self.assertIn('in the pull request body file', self.inspect(heredoc)['message'], 'the old file is not read')
        self.write('body.md', f'an old body with {GITHUB_TOKEN}\n')
        self.assertIsNone(self.inspect("cat > body.md <<'EOF'\nFixes #3\nEOF\ngh pr create -t T --body-file body.md"),
                          'a stale file the command overwrites is not blamed')
        os.remove(os.path.join(self.tmp, 'body.md'))
        for command in (f"tee body.md <<'EOF'\n{GITHUB_TOKEN}\nEOF\ngh pr create -t T -F body.md",
                        f"echo {GITHUB_TOKEN} > body.md && gh pr create -t T -F body.md",
                        f"printf '%s' {GITHUB_TOKEN} > body.md; gh pr create -t T -F body.md",
                        f"echo ok > body.md; echo {GITHUB_TOKEN} >> body.md; gh pr create -t T -F body.md"):
            with self.subTest(command=command.replace(GITHUB_TOKEN, 'KEY')):
                self.assertIn('in the pull request body file', self.inspect(command)['message'])

    def test_a_body_another_program_writes_is_not_known_and_the_stale_file_is_not_read(self):
        self.write('body.md', f'an old body with {GITHUB_TOKEN}\n')
        with mock.patch.object(guard, '_read_regular', wraps=guard._read_regular) as read:
            self.assertIsNone(self.inspect('python make_body.py > body.md; gh pr create -t T -F body.md'))
        self.assertEqual([c for c in read.call_args_list if c.args[0].endswith('body.md')], [])


class F3BodyFiles(unittest.TestCase):
    SHARES = ['//attacker.example/share/pr.md', "'\\\\attacker.example\\share\\pr.md'",
              '//attacker.example@SSL/DavWWWRoot/pr.md', '//./pipe/gitbills-test', "'\\\\.\\pipe\\gitbills-test'",
              '"//?/UNC/attacker.example/share/pr.md"', "'\\\\?\\C:\\pr.md'"]

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='gbf')
        self.addCleanup(rmtree, self.tmp)
        self.other = tempfile.mkdtemp(prefix='gbo')
        self.addCleanup(rmtree, self.other)
        write(os.path.join(self.other, 'pr.md'), f'token {GITHUB_TOKEN}\n')

    def test_shares_and_devices_are_never_touched(self):
        touched, real = [], os.lstat

        def lstat(p, *args, **kwargs):
            s = os.fspath(p)
            if s.startswith(('\\\\', '//')):
                touched.append(s)
                raise OSError('refused by the test before it reaches the network')
            return real(p, *args, **kwargs)

        with mock.patch.object(guard.os, 'lstat', side_effect=lstat), \
                mock.patch.object(guard, '_read_regular', wraps=guard._read_regular) as read:
            for target in self.SHARES:
                for command in (f'gh pr create -t T --body-file {target}', f'gh pr create -t T --body-file={target}',
                                f'gh pr create -t T -F {target}', f'gh pr create -t T -F - < {target}',
                                f'cat {target} | gh pr create -t T -F -'):
                    with self.subTest(command=command):
                        self.assertIsNone(guard.inspect_pre_pr_command(command, cwd=self.tmp))
        self.assertEqual(touched, [])
        self.assertEqual([c.args[0] for c in read.call_args_list if c.args[0].startswith(('\\\\', '//'))], [])
        if os.name == 'nt':
            read.assert_not_called()                      # elsewhere a backslash is part of a local file's name

    @unittest.skipUnless(os.name == 'nt', 'Windows named pipes')
    def test_a_named_pipe_is_never_connected(self):
        from multiprocessing.connection import Client, Listener
        name = '\\\\.\\pipe\\gitbills-plugin-test-%d' % os.getpid()
        listener = Listener(name, family='AF_PIPE')
        accepted = []

        def serve():
            try:
                listener.accept().close()
                accepted.append('connected')
            except Exception:  # noqa: BLE001 - the listener closed first
                pass

        server = threading.Thread(target=serve, daemon=True)
        server.start()
        try:
            for spelling in (name.replace('\\', '/'), name):
                guard.inspect_pre_pr_command(f"gh pr create -t T -F '{spelling}'", cwd=self.tmp)
            time.sleep(0.2)
            self.assertEqual(accepted, [], 'the guard connected to a named pipe')
        finally:
            try:
                Client(name, family='AF_PIPE').close()     # lets accept() return
            except OSError:
                pass
            server.join(2)
            listener.close()

    def test_a_body_file_outside_the_folder_and_checkout_is_not_read(self):
        target = os.path.join(self.other, 'pr.md').replace(os.sep, '/')
        with mock.patch.object(guard, '_read_regular', wraps=guard._read_regular) as read:
            self.assertIsNone(guard.inspect_pre_pr_command(f"gh pr create -t T -F '{target}'", cwd=self.tmp))
            self.assertIsNone(guard.inspect_pre_pr_command(
                f'gh pr create -t T -F ../{os.path.basename(self.other)}/pr.md', cwd=self.tmp))
        read.assert_not_called()
        shutil.copy(os.path.join(self.other, 'pr.md'), os.path.join(self.tmp, 'pr.md'))
        os.mkdir(os.path.join(self.tmp, 'sub'))
        for command in ('gh pr create -t T -F pr.md', 'cd sub && gh pr create -t T -F ../pr.md'):
            self.assertIn('in the pull request body file',
                          guard.inspect_pre_pr_command(command, cwd=self.tmp)['message'])

    def test_a_body_file_through_a_linked_folder_is_not_read(self):
        link = os.path.join(self.tmp, 'link')
        try:
            os.symlink(self.other, link, target_is_directory=True)
        except (OSError, NotImplementedError):
            if os.name != 'nt':
                self.skipTest('this system cannot make a symbolic link')
            import _winapi
            _winapi.CreateJunction(self.other, link)      # a junction needs no privilege
        with mock.patch.object(guard, '_read_regular', wraps=guard._read_regular) as read:
            self.assertIsNone(guard.inspect_pre_pr_command('gh pr create -t T -F link/pr.md', cwd=self.tmp))
        read.assert_not_called()

    def test_a_body_file_over_64_kb_is_not_read(self):
        write(os.path.join(self.tmp, 'big.md'), 'x' * (guard.MAX_BODY_FILE_BYTES + 10) + f'\n{GITHUB_TOKEN}\n')
        self.assertIsNone(guard.inspect_pre_pr_command('gh pr create -t T -F big.md', cwd=self.tmp))


if __name__ == '__main__':
    unittest.main()
