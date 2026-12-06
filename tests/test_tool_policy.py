"""gitbills_policy: AGENTS.md text, a local checkout's (offline, never through a link) or a public repository's from
GitHub (mocked here: api.github.com only, no credentials, redirects refused, 256 KB cap)."""
import base64
import os
import tempfile
import unittest
from unittest import mock

from helpers import FakeGitHub, contents_file, remote, rmtree, routes, tools, write

POLICY = '# Agents\n\n## Pull requests from agents\n- agents: maintainers_only\n- Max lines changed: 400\n- Nonsense\n'


def run(args, session_cwd=None, gh=None):
    if gh is None:
        return tools.run('gitbills_policy', args, session_cwd)
    with mock.patch.object(remote, 'DEFAULT_OPENER', gh):
        return tools.run('gitbills_policy', args, session_cwd)


class TextAndLocal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='gbq')
        self.addCleanup(rmtree, self.tmp)

    def test_text_is_read_with_rules_unread_lines_and_what_the_guard_enforces(self):
        out = run({'text': POLICY})
        self.assertTrue(out['ok'] and out['found'])
        self.assertEqual(out['heading_line'], 3)
        self.assertEqual(out['rules'], {'agents': 'maintainers_only', 'max_lines_changed': 400})
        self.assertEqual(out['unrecognized'], ['Nonsense'])
        self.assertEqual(out['guard_enforces'], {'agents_maintainers_only': True, 'require_linked_issue': False})
        self.assertEqual(out['protocol'], 'gitbills-policy/1')

    def test_no_section_says_so(self):
        out = run({'text': '# Contributing\nBe kind.\n'})
        self.assertFalse(out['found'])
        self.assertIn('No policy section', out['note'])

    def test_a_local_checkout_reads_its_root_then_github_folder_policy(self):
        os.mkdir(os.path.join(self.tmp, '.git'))
        os.makedirs(os.path.join(self.tmp, 'src', 'deep'))
        write(os.path.join(self.tmp, '.github', 'AGENTS.md'), '## GitBills\n- Issue link: required\n')
        out = run({'cwd': os.path.join(self.tmp, 'src', 'deep')})
        self.assertEqual(out['guard_enforces']['require_linked_issue'], True)
        self.assertTrue(out['source'].endswith(os.path.join('.github', 'AGENTS.md')))
        write(os.path.join(self.tmp, 'AGENTS.md'), POLICY)
        out = run({}, session_cwd=lambda: self.tmp)
        self.assertEqual(out['rules']['agents'], 'maintainers_only')
        self.assertEqual(len(out['sha256']), 64)

    def test_no_agents_md_locally(self):
        out = run({'cwd': self.tmp})
        self.assertEqual((out['ok'], out['found']), (True, False))
        self.assertIn('No AGENTS.md', out['note'])

    def test_an_oversized_policy_is_refused(self):
        write(os.path.join(self.tmp, 'AGENTS.md'), 'x' * 262_145)
        self.assertEqual(run({'cwd': self.tmp})['error']['code'], 'policy_unreadable')

    def test_a_link_is_followed_only_while_it_stays_in_the_checkout(self):
        os.mkdir(os.path.join(self.tmp, '.git'))
        write(os.path.join(self.tmp, 'CLAUDE.md'), POLICY)
        other = tempfile.mkdtemp(prefix='gbk')
        self.addCleanup(rmtree, other)
        write(os.path.join(other, 'AGENTS.md'), POLICY)
        try:
            os.symlink('CLAUDE.md', os.path.join(self.tmp, 'AGENTS.md'))
        except (OSError, NotImplementedError):
            self.skipTest('this system cannot make a symbolic link')
        out = run({'cwd': self.tmp})
        self.assertEqual(out['rules']['agents'], 'maintainers_only')
        self.assertTrue(out['source'].endswith('CLAUDE.md'))
        os.remove(os.path.join(self.tmp, 'AGENTS.md'))
        os.symlink(os.path.join(other, 'AGENTS.md'), os.path.join(self.tmp, 'AGENTS.md'))
        self.assertEqual(run({'cwd': self.tmp})['error']['code'], 'policy_unreadable')
        os.remove(os.path.join(self.tmp, 'AGENTS.md'))
        os.symlink('missing.md', os.path.join(self.tmp, 'AGENTS.md'))
        self.assertEqual(run({'cwd': self.tmp})['error']['code'], 'policy_unreadable')

    def test_local_paths_are_shown_as_display_text(self):
        from helpers import RLO
        folder = os.path.join(self.tmp, 'a' + RLO + 'b')
        write(os.path.join(folder, 'AGENTS.md'), POLICY)
        out = run({'cwd': folder})
        self.assertNotIn(RLO, out['source'])
        self.assertIn('[U+202E]', out['source'])
        self.assertIn('unrecognized_note', out)

    def test_a_linked_github_folder_is_not_followed(self):
        other = tempfile.mkdtemp(prefix='gbl')
        self.addCleanup(rmtree, other)
        write(os.path.join(other, 'AGENTS.md'), POLICY)
        try:
            os.symlink(other, os.path.join(self.tmp, '.github'), target_is_directory=True)
        except (OSError, NotImplementedError):
            if os.name != 'nt':
                self.skipTest('this system cannot make a symbolic link')
            import _winapi
            _winapi.CreateJunction(other, os.path.join(self.tmp, '.github'))
        self.assertFalse(run({'cwd': self.tmp})['found'])

    @unittest.skipUnless(os.name == 'nt', 'network shares are a Windows matter')
    def test_a_network_share_folder_is_never_opened(self):
        with mock.patch.object(os, 'listdir', side_effect=AssertionError('opened')):
            out = run({'cwd': '//attacker.example/share/repo'})
        self.assertEqual(out['error']['code'], 'not_a_folder')

    def test_text_and_repo_together_are_refused(self):
        self.assertEqual(run({'text': 'x', 'repo': 'o/r'})['error']['code'], 'bad_arguments')
        self.assertEqual(run({'text': 5})['error']['code'], 'bad_arguments')


class Confinement(unittest.TestCase):
    """With a folder Hermes records for the session, cwd must be inside it: under a container or SSH terminal backend
    the agent's shell is sandboxed while the plugin runs on the host."""

    def setUp(self):
        self.session = tempfile.mkdtemp(prefix='gbs')
        self.addCleanup(rmtree, self.session)
        self.other = tempfile.mkdtemp(prefix='gbe')
        self.addCleanup(rmtree, self.other)
        write(os.path.join(self.other, 'AGENTS.md'), POLICY)
        write(os.path.join(self.session, 'inner', 'AGENTS.md'), POLICY)

    def test_a_folder_outside_the_session_is_refused_alike_whether_it_exists_or_not(self):
        for cwd in (self.other, os.path.join(self.other, 'missing'), os.path.join(self.session, '..'),
                    os.path.join(self.session, 'inner', '..', '..')):
            with self.subTest(cwd=cwd):
                out = run({'cwd': cwd}, session_cwd=lambda: self.session)
                self.assertEqual(out['error']['code'], 'outside_session_folder')
                self.assertIn('pass its change as diff', out['error']['message'])
        out = tools.run('gitbills_preflight', {'cwd': self.other}, lambda: self.session)
        self.assertEqual(out['error']['code'], 'outside_session_folder')

    def test_inside_the_session_relative_or_absolute_works(self):
        for cwd in ('inner', os.path.join(self.session, 'inner')):
            out = run({'cwd': cwd}, session_cwd=lambda: self.session)
            self.assertTrue(out['found'], out)

    def test_a_link_inside_the_session_is_not_a_way_out(self):
        link = os.path.join(self.session, 'out')
        try:
            os.symlink(self.other, link, target_is_directory=True)
        except (OSError, NotImplementedError):
            if os.name != 'nt':
                self.skipTest('this system cannot make a symbolic link')
            import _winapi
            _winapi.CreateJunction(self.other, link)
        self.assertEqual(run({'cwd': link}, session_cwd=lambda: self.session)['error']['code'],
                         'outside_session_folder')

    def test_without_a_session_folder_or_from_the_command_line_nothing_is_confined(self):
        self.assertTrue(run({'cwd': self.other}, session_cwd=lambda: None)['found'])
        self.assertTrue(tools.run('gitbills_policy', {'cwd': self.other}, lambda: self.session, confine=False)['found'])

    @unittest.skipUnless(os.name == 'nt', "Git Bash's /c/... paths are a Windows matter")
    def test_git_bash_paths_are_read_as_windows_paths(self):
        drive, rest = os.path.splitdrive(os.path.join(self.session, 'inner'))
        bash = '/' + drive[0].lower() + rest.replace('\\', '/')
        self.assertTrue(run({'cwd': bash}, session_cwd=lambda: self.session)['found'])


class Remote(unittest.TestCase):
    def test_a_public_repositorys_agents_md(self):
        gh = FakeGitHub(routes({'/repos/octo/widgets/contents/AGENTS.md': (200, contents_file(POLICY))}))
        out = run({'repo': 'https://github.com/Octo/Widgets'}, gh=gh)
        self.assertEqual((out['ok'], out['repo'], out['found']), (True, 'octo/widgets', True))
        self.assertEqual(out['source'], 'https://github.com/octo/widgets/blob/HEAD/AGENTS.md')
        self.assertEqual(out['github_requests'], 1)
        self.assertTrue(out['guard_enforces']['agents_maintainers_only'])
        req = gh.requests[0]
        self.assertEqual(req.get_method(), 'GET')
        headers = {k.lower(): v for k, v in req.header_items()}
        self.assertNotIn('authorization', headers)
        self.assertTrue(headers['user-agent'].startswith('gitbills-hermes-plugin/'))
        self.assertEqual(headers['accept'], 'application/vnd.github+json')

    def test_the_github_folder_is_the_fallback_and_absence_is_checked_against_the_repository(self):
        answer = (200, contents_file('## GitBills\nagents: no\n'))
        gh = FakeGitHub(routes({'/repos/o/r/contents/.github/AGENTS.md': answer}))
        out = run({'repo': 'o/r'}, gh=gh)
        self.assertEqual(gh.paths(), ['/repos/o/r/contents/AGENTS.md', '/repos/o/r/contents/.github/AGENTS.md'])
        self.assertTrue(out['guard_enforces']['agents_maintainers_only'])
        gh = FakeGitHub(routes({'/repos/o/r': (200, {'full_name': 'o/r'})}))
        out = run({'repo': 'o/r'}, gh=gh)
        self.assertEqual((out['ok'], out['found'], out['github_requests']), (True, False, 3))
        self.assertIn('has no AGENTS.md', out['note'])
        out = run({'repo': 'o/missing'}, gh=FakeGitHub(routes({})))
        self.assertEqual(out['error']['code'], 'not_found')

    def test_bad_repositories_never_reach_the_network(self):
        gh = FakeGitHub(routes({}))
        for repo in ('o', 'o/r/x', '../etc', 'o/..', 'https://evil.example/o/r', 'o/r.git', 'o r/x', 'o/' + 'r' * 101):
            self.assertEqual(run({'repo': repo}, gh=gh)['error']['code'], 'invalid_repo', repo)
        self.assertEqual(gh.requests, [])

    def test_oversized_folders_links_and_odd_answers_are_refused(self):
        cases = {
            'too big': (200, contents_file('x', size=262_145)),
            'a folder': (200, [{'name': 'x', 'type': 'file'}]),
            'a link': (200, {'type': 'symlink', 'target': '../../x'}),
            'no base64': (200, {'type': 'file', 'encoding': 'none', 'size': 10, 'content': ''}),
            'bad base64': (200, {'type': 'file', 'encoding': 'base64', 'size': 3, 'content': '!!!'}),
            'lies about size': (200, {'type': 'file', 'encoding': 'base64', 'size': 1,
                                      'content': base64.b64encode(b'x' * 262_145).decode()}),
        }
        codes = {}
        for name, answer in cases.items():
            gh = FakeGitHub(routes({'/repos/o/r/contents/AGENTS.md': answer}))
            codes[name] = run({'repo': 'o/r'}, gh=gh)['error']['code']
        self.assertEqual(codes, {'too big': 'response_too_large', 'a folder': 'not_a_file', 'a link': 'not_a_file',
                                 'no base64': 'invalid_response', 'bad base64': 'invalid_response',
                                 'lies about size': 'response_too_large'})

    def test_rate_limits_and_refusals_are_named_without_echoing_github(self):
        limited = (403, {'message': 'API rate limit exceeded for 203.0.113.7.'},
                   {'X-RateLimit-Remaining': '0', 'X-RateLimit-Reset': '1765000000', 'X-RateLimit-Limit': '60'})
        out = run({'repo': 'o/r'}, gh=FakeGitHub(lambda path, q: limited))
        self.assertEqual(out['error']['code'], 'rate_limited')
        self.assertIn('60 requests an hour', out['error']['message'])
        self.assertNotIn('203.0.113.7', str(out))
        out = run({'repo': 'o/r'}, gh=FakeGitHub(lambda path, q: (429, {}, {'Retry-After': '30'})))
        self.assertIn('wait 30 s', out['error']['message'])
        out = run({'repo': 'o/r'}, gh=FakeGitHub(lambda path, q: (403, {'message': 'Resource protected'})))
        self.assertEqual(out['error']['code'], 'forbidden')
        self.assertNotIn('protected', out['error']['message'])
        out = run({'repo': 'o/r'}, gh=FakeGitHub(lambda path, q: (502, 'Bad gateway')))
        self.assertEqual(out['error']['code'], 'http_error')
        out = run({'repo': 'o/r'}, gh=FakeGitHub(lambda path, q: (451, {})))
        self.assertEqual(out['error']['code'], 'unavailable')


if __name__ == '__main__':
    unittest.main()
