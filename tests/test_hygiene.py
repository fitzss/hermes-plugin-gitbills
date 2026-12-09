"""Repository hygiene: every path is at most 38 characters (Hermes before v0.23.5 on Windows fails to enable a plugin
whose installed paths pass the old path-length limit), every file is plain ASCII with LF line ends, no file names a
word this plugin keeps out (the list is ROT13 below, so this file names none either), the code imports only the
standard library and parses as Python 3.10, and every file passes the guard's own check for leaked credentials."""
import ast
import codecs
import os
import re
import shutil
import subprocess
import sys
import unittest

from helpers import ROOT, added_diff, guard

MAX_PATH = 38
SKIP_DIRS = {'.git', '__pycache__', '.venv', 'venv', '.mypy_cache', '.pytest_cache', '.ruff_cache'}
# ROT13 of the words no file may contain, in any case, even inside another word.
_HIDDEN = ('inyha', 'regb', 'anabret', 'gret', 'mpnfu', 'ovgpbva', 'jnyyrg', 'gbxraf', 'oybpxpunva')
WORDS = tuple(codecs.decode(w, 'rot13') for w in _HIDDEN)
VENDORED = {'gb_core/text.py', 'gb_core/diff.py', 'gb_core/slop.py', 'gb_core/scan.py', 'gb_core/policy.py',
            'gb_core/preflight.py', 'gb_core/vouch.py'}


def repo_files():
    out = []
    for folder, dirs, files in os.walk(ROOT):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if name.endswith(('.pyc', '.pyo')):
                continue
            out.append(os.path.relpath(os.path.join(folder, name), ROOT).replace(os.sep, '/'))
    return out


def read(rel):
    with open(os.path.join(ROOT, *rel.split('/')), 'rb') as f:
        return f.read()


class Paths(unittest.TestCase):
    def test_the_repository_has_its_files(self):
        files = set(repo_files())
        for rel in ('plugin.yaml', '__init__.py', 'gitbills_guard.py', 'tools.py', 'cli.py', 'checkout.py', 'README.md',
                    'LICENSE', '.gitignore', '.gitattributes', '.github/workflows/ci.yml', 'skills/gitbills/SKILL.md',
                    'gb_core/__init__.py', 'gb_core/scan.py', 'gb_core/slop.py', 'gb_core/policy.py',
                    'gb_core/preflight.py', 'gb_core/remote.py', 'gb_core/diff.py', 'gb_core/text.py',
                    'gb_core/vouch.py', 'gb_core/triage.py', 'gb_core/standing.py', 'gb_core/version.py',
                    'gb_core/clear.py', 'gb_core/challenge.py', 'gb_core/feed.py', 'gb_core/observatory.py',
                    'gb_core/houses.py', 'gb_core/reviews.py'):
            self.assertIn(rel, files)

    def test_every_path_is_at_most_38_characters(self):
        long = [(len(p), p) for p in repo_files() if len(p) > MAX_PATH]
        self.assertEqual(long, [])

    def test_no_bytecode_is_tracked_and_the_ignore_file_says_so(self):
        ignore = read('.gitignore').decode('ascii')
        self.assertIn('__pycache__/', ignore)
        self.assertIn('*.py[cod]', ignore)
        if not shutil.which('git') or not os.path.isdir(os.path.join(ROOT, '.git')):
            self.skipTest('not a git checkout')
        tracked = subprocess.run(['git', 'ls-files'], cwd=ROOT, capture_output=True, text=True).stdout.split('\n')
        self.assertEqual([p for p in tracked if p.endswith(('.pyc', '.pyo')) or '__pycache__' in p], [])
        self.assertEqual([p for p in tracked if len(p) > MAX_PATH], [])


class Contents(unittest.TestCase):
    def test_every_file_is_plain_ascii_with_lf_line_ends(self):
        for rel in repo_files():
            data = read(rel)
            with self.subTest(rel):
                self.assertTrue(data.isascii(), rel)
                self.assertNotIn(b'\r', data, rel)
                self.assertTrue(not data or data.endswith(b'\n'), rel)
                self.assertNotIn(b'\t', data, rel)

    def test_no_file_holds_a_word_kept_out(self):
        self.assertEqual(len(WORDS), len(set(WORDS)))
        for rel in repo_files():
            low = read(rel).decode('ascii', 'replace').lower() + '\n' + rel.lower()
            with self.subTest(rel):
                self.assertEqual([w for w in WORDS if w in low], [], rel)

    def test_every_file_passes_the_guards_own_check(self):
        for rel in repo_files():
            lines = read(rel).decode('ascii', 'replace').splitlines()
            with self.subTest(rel):
                self.assertEqual(guard.scan_diff(added_diff(rel, lines)), [], rel)

    def test_no_file_names_a_raw_github_download(self):
        """The catalog's self-updater check: nothing fetches files from GitHub releases or raw content (the names are
        put together here so that this file names none)."""
        names = ['raw.github' + 'usercontent', 'releases/' + 'download', 'releases/' + 'latest', 'codeload.' + 'github']
        for rel in repo_files():
            low = read(rel).decode('ascii', 'replace').lower()
            for host in names:
                self.assertNotIn(host, low, rel)


class Python(unittest.TestCase):
    def sources(self, tests=False):
        return [p for p in repo_files() if p.endswith('.py') and (tests or not p.startswith('tests/'))]

    def test_the_code_imports_only_the_standard_library(self):
        stdlib = getattr(sys, 'stdlib_module_names', None)
        if stdlib is None:
            self.skipTest('Python 3.10+ names its standard library')
        for rel in self.sources():
            tree = ast.parse(read(rel).decode('ascii'))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [a.name.split('.')[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    names = [node.module.split('.')[0]]
                else:
                    continue
                for name in names:
                    self.assertIn(name, stdlib, f'{rel}: {name}')

    def test_everything_parses_as_python_3_10(self):
        for rel in self.sources(tests=True):
            with self.subTest(rel):
                ast.parse(read(rel).decode('ascii'), filename=rel, feature_version=(3, 10))

    def test_lines_are_at_most_120_characters(self):
        """The plugin's own code and tests; the modules vendored from gitbills keep its long regex tables."""
        for rel in self.sources(tests=True):
            if rel in VENDORED:
                continue
            long = [n for n, line in enumerate(read(rel).decode('ascii').split('\n'), 1) if len(line) > 120]
            with self.subTest(rel):
                self.assertEqual(long, [], rel)

    def test_the_plugin_reads_no_credential_and_no_hermes_internals(self):
        for rel in self.sources():
            source = read(rel).decode('ascii')
            with self.subTest(rel):
                self.assertNotRegex(source, r'\b(?:get_secret|secret_scope|getpass|keyring)\b')
                self.assertNotRegex(source, r'(?m)^\s*(?:from|import) (?:hermes_cli|agent|tools\.|gateway)')
                self.assertNotRegex(source, r'os\.environ\[|os\.getenv\(|environ\.get\(')


class Workflow(unittest.TestCase):
    def test_ci_runs_the_suite_with_actions_pinned_to_full_commits(self):
        ci = read('.github/workflows/ci.yml').decode('ascii')
        uses = re.findall(r'uses: ([^\s#]+)', ci)
        self.assertTrue(uses)
        for ref in uses:
            self.assertRegex(ref, r'^[\w.-]+/[\w.-]+@[0-9a-f]{40}$', ref)
        self.assertIn('python -B -m unittest discover -s tests', ci)
        self.assertIn('permissions:\n  contents: read', ci)
        self.assertIn('persist-credentials: false', ci)
        for os_name in ('ubuntu-latest', 'windows-latest', 'macos-latest'):
            self.assertIn(os_name, ci)


if __name__ == '__main__':
    unittest.main()
