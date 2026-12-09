"""Shared test helpers: the plugin loaded as a package (as Hermes loads it), throwaway credentials built at run time (no
credential-shaped literal in any source file), a fake Hermes plugin context, unified diffs, temporary git checkouts
with hand-written remotes, and a fake GitHub API. Nothing here reaches the network or a real Hermes home."""
import base64
import importlib
import importlib.util
import json
import os
import random
import shutil
import string
import subprocess
import sys
import tempfile
import unittest
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = 'gitbills_plugin'


def _load():
    if PKG not in sys.modules:
        spec = importlib.util.spec_from_file_location(PKG, os.path.join(ROOT, '__init__.py'),
                                                      submodule_search_locations=[ROOT])
        mod = importlib.util.module_from_spec(spec)
        sys.modules[PKG] = mod
        spec.loader.exec_module(mod)
    return sys.modules[PKG]


plugin = _load()
guard = importlib.import_module(PKG + '.gitbills_guard')
tools = importlib.import_module(PKG + '.tools')
cli = importlib.import_module(PKG + '.cli')
checkout = importlib.import_module(PKG + '.checkout')
core = importlib.import_module(PKG + '.gb_core')
remote = importlib.import_module(PKG + '.gb_core.remote')
policy = importlib.import_module(PKG + '.gb_core.policy')
preflight = importlib.import_module(PKG + '.gb_core.preflight')
triage = importlib.import_module(PKG + '.gb_core.triage')
standing = importlib.import_module(PKG + '.gb_core.standing')
scan = importlib.import_module(PKG + '.gb_core.scan')
slop = importlib.import_module(PKG + '.gb_core.slop')
vouch = importlib.import_module(PKG + '.gb_core.vouch')
schnorr = importlib.import_module(PKG + '.gb_core.schnorr')
bill = importlib.import_module(PKG + '.gb_core.bill')
issue_bill = importlib.import_module(PKG + '.gb_core.issue_bill')
attest = importlib.import_module(PKG + '.gb_core.attest')
challenge = importlib.import_module(PKG + '.gb_core.challenge')
clear = importlib.import_module(PKG + '.gb_core.clear')
feed = importlib.import_module(PKG + '.gb_core.feed')
houses = importlib.import_module(PKG + '.gb_core.houses')
observatory = importlib.import_module(PKG + '.gb_core.observatory')
reviews = importlib.import_module(PKG + '.gb_core.reviews')
text = importlib.import_module(PKG + '.gb_core.text')
version = importlib.import_module(PKG + '.gb_core.version')

# Throwaway credentials, assembled here so that no source line holds one.
_RND = random.Random(82)


def rand(n, alphabet=string.ascii_letters + string.digits):
    return ''.join(_RND.choice(alphabet) for _ in range(n))


GITHUB_TOKEN = 'gh' + 'p_' + rand(36)
ANTHROPIC_KEY = 'sk-' + 'ant-' + 'api03-' + rand(80)
OPENAI_KEY = 'sk-' + 'proj-' + rand(64)
AWS_KEY = 'AK' + 'IA' + rand(16, string.ascii_uppercase + string.digits)
SLACK_TOKEN = 'xo' + 'xb-' + rand(12, string.digits) + '-' + rand(24)
STRIPE_KEY = 'sk' + '_live_' + rand(24)
PEM_HEADER = '-----BEGIN ' + 'RSA PRIVATE' + ' KEY-----'
RLO = '\u202e'
LRI = '\u2066'
ZWSP = '\u200b'
GIT = shutil.which('git')
SHELL_TOOLS = ('terminal', 'bash', 'shell', 'execute_command', 'run_command')
PREFLIGHT_COMMAND = 'uvx --from gitbills==0.7.0 gitbills preflight --base origin/main'


class Ctx:
    """A Hermes plugin context: settings, the session's folder (PluginContext.session_cwd) and what register() adds."""

    def __init__(self, session_cwd=None, raises=False, **config):
        self.config = dict(config)
        self.asked, self._session_cwd, self._raises = [], session_cwd, raises
        self.tools, self.schemas, self.hooks, self.cli, self.skills = {}, {}, {}, {}, []
        self.profile_name, self.plugin_id = 'gitbills-test', 'gitbills'

    def get_config(self, key, default=None):
        self.asked.append(key)
        if self._raises:
            raise RuntimeError('settings unreadable')
        return self.config.get(key, default)

    def session_cwd(self):
        return self._session_cwd or ''

    def register_tool(self, name, toolset, schema, handler, **kwargs):
        self.tools[name], self.schemas[name] = handler, schema

    def register_hook(self, name, callback, **kwargs):
        self.hooks.setdefault(name, []).append(callback)

    def register_cli_command(self, name, help, setup_fn, handler_fn=None, description=''):
        self.cli[name] = (help, setup_fn, handler_fn)

    def register_skill(self, name, path, description='', frontmatter=None):
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        self.skills.append((name, path, description))


def gate(command, ctx=None, tool='terminal', **args):
    """The plugin's pre_tool_call answer for a shell tool call running command."""
    return plugin._gate(ctx or Ctx(), tool, dict({'command': command}, **args))


def added_diff(path, lines, new=True, mode='100644'):
    """A git diff that adds lines to path (a new file by default)."""
    head = f'diff --git a/{path} b/{path}\n'
    if new:
        head += f'new file mode {mode}\nindex 0000000..1111111\n--- /dev/null\n'
    else:
        head += f'index 1111111..2222222 {mode}\n--- a/{path}\n'
    body = ''.join(f'+{line}\n' for line in lines)
    return f'{head}+++ b/{path}\n@@ -{0 if new else 1},{0 if new else 1} +1,{len(lines)} @@\n{body}'


def kinds(findings):
    return sorted({f[0] for f in findings})


def git_env():
    return {k: v for k, v in os.environ.items() if not k.upper().startswith('GIT_')}


def rmtree(path):
    def retry(func, p, _exc):
        os.chmod(p, 0o700)
        func(p)
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=retry)
    else:
        shutil.rmtree(path, onerror=retry)


def write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(content)


def plain_git(cwd, *args, stdin=None):
    """The test's own git: no hook, no signing, local file transport allowed (for submodules and clones)."""
    return subprocess.run([GIT, '-c', 'user.name=Guard Test', '-c', 'user.email=guard@example.invalid', '-c',
                           'commit.gpgsign=false', '-c', 'protocol.file.allow=always', '-c',
                           f'core.hooksPath={os.path.join(os.path.dirname(cwd), "nohooks")}', *args],
                          cwd=cwd, env=git_env(), input=stdin, capture_output=True, text=True,
                          check=True).stdout.strip()


class RepoCase(unittest.TestCase):
    """A temporary checkout on branch feature, whose origin/main and origin/HEAD (the base commit) are written by hand.
    No test of its own."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='gbr')
        self.addCleanup(rmtree, self.tmp)
        self.repo = os.path.join(self.tmp, 'r')
        os.mkdir(self.repo)
        self.nohooks = os.path.join(self.tmp, 'nohooks')
        self.git('-c', 'init.defaultBranch=main', 'init', '-q')
        self.git('config', 'core.autocrlf', 'false')
        self.write('README.md', 'hello\n')
        self.commit('base')
        sha = self.git('rev-parse', 'HEAD')
        self.git('update-ref', 'refs/remotes/origin/main', sha)
        self.git('symbolic-ref', 'refs/remotes/origin/HEAD', 'refs/remotes/origin/main')
        self.git('checkout', '-q', '-b', 'feature')

    def git(self, *args, stdin=None):
        return subprocess.run([GIT, '-c', 'commit.gpgsign=false', '-c', 'user.name=Guard Test', '-c',
                               'user.email=guard@example.invalid', '-c', f'core.hooksPath={self.nohooks}', *args],
                              cwd=self.repo, env=git_env(), input=stdin, capture_output=True, text=True,
                              check=True).stdout.strip()

    def write(self, rel, content):
        write(os.path.join(self.repo, *rel.split('/')), content)

    def commit(self, message):
        self.git('add', '-A')
        self.git('commit', '-q', '-m', message)

    def gate(self, command, ctx=None, **args):
        return plugin._gate(ctx or Ctx(), 'terminal', dict({'command': command, 'workdir': self.repo}, **args))


# ---------------------------------------------------------------------------------------------------------------------
# A fake GitHub API: an opener for gb_core.remote (remote.DEFAULT_OPENER) that answers from a handler.
class _Headers:
    def __init__(self, headers):
        self._h = {k.lower(): v for k, v in (headers or {}).items()}

    def get(self, name, default=None):
        return self._h.get(name.lower(), default)


class FakeResponse:
    def __init__(self, status, body, headers=None):
        self.status = status
        if isinstance(body, bytes):
            self._data = body
        elif isinstance(body, str):
            self._data = body.encode('utf-8')
        else:
            self._data = json.dumps(body).encode('utf-8')
        self.headers, self._pos = _Headers(headers), 0

    def read1(self, n):
        chunk = self._data[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk

    def read(self, n=-1):
        return self.read1(len(self._data) if n is None or n < 0 else n)

    def close(self):
        pass


class FakeGitHub:
    """handler(path, query) -> (status, body[, headers]); every request is kept in requests (urllib Request objects)."""

    def __init__(self, handler, host='api.github.com'):
        self.handler, self.host, self.requests = handler, host, []

    def open(self, req, timeout=None):
        u = urllib.parse.urlsplit(req.full_url)
        assert u.scheme == 'https' and u.netloc == self.host, req.full_url
        self.requests.append(req)
        answer = self.handler(u.path, dict(urllib.parse.parse_qsl(u.query)))
        return FakeResponse(*answer)

    def paths(self):
        return [urllib.parse.urlsplit(r.full_url).path for r in self.requests]


class FakeGitBills(FakeGitHub):
    def __init__(self, handler):
        super().__init__(handler, host='gitbills.com')


def routes(table, default=(404, {'message': 'Not Found'})):
    """A FakeGitHub handler answering by path from {path: answer}; a search answers by its q, from
    {('search', q): answer}."""
    def handler(path, query):
        if path == '/search/issues':
            return table.get(('search', query.get('q')), default)
        return table.get(path, default)
    return handler


def contents_file(content, size=None):
    """GitHub's contents API answer for a regular file."""
    data = content.encode('utf-8')
    b64 = base64.b64encode(data).decode('ascii')
    return {'type': 'file', 'encoding': 'base64', 'size': len(data) if size is None else size, 'name': 'x',
            'content': '\n'.join(b64[i:i + 60] for i in range(0, len(b64), 60))}


def listing(entries):
    """GitHub's contents API answer for a folder, from {name: type}."""
    return [{'name': name, 'type': kind, 'path': name} for name, kind in entries.items()]


def pr(number, login='alice', association='CONTRIBUTOR', title='Fix the parser', body='Fixes #1.', draft=False,
       bot=False, sha=None, created='2026-12-01T10:00:00Z'):
    """One pull request as GitHub's list of open pull requests shows it."""
    return {'number': number, 'title': title, 'body': body, 'draft': draft, 'author_association': association,
            'user': {'login': login, 'type': 'Bot' if bot else 'User'},
            'head': {'sha': sha or ('%040x' % (0xabc000 + number))}, 'created_at': created}


def search_answer(total, items=(), incomplete=False):
    return {'total_count': total, 'incomplete_results': incomplete, 'items': list(items)}


def merged_item(repo, number, merged_at='2026-11-30T12:00:00Z'):
    return {'repository_url': 'https://api.github.com/repos/%s' % repo, 'number': number,
            'pull_request': {'merged_at': merged_at}, 'closed_at': merged_at, 'title': 'x'}
