"""gitbills_preflight on a local checkout: the diff a pull request from it would carry and the AGENTS.md its base commit
holds, read with the pre-PR guard's hardened system git (gitbills_guard: a trusted git found outside the checkout, a
PATH of trusted folders only, no GIT_* variable, no hooks, fsmonitor, transport, lazy fetch, external diff or textconv,
the checkout's own filter drivers off, and on Windows no git at all on a checkout whose git metadata names a network
share), then the gitbills-preflight/1 report (gb_core.preflight). Reads only; never writes to the checkout.

As `gitbills preflight` does: with a base (such as origin/main), the committed change merge-base...HEAD; without one,
the working tree against the merge base with the first of upstream/HEAD, upstream/main, upstream/master, origin/HEAD,
origin/main and origin/master that exists. The policy is AGENTS.md (else .github/AGENTS.md) as the base commit holds
it, so a change cannot rewrite the rules it is checked against.
"""
import os
import posixpath
import re
import stat
import time

from . import gitbills_guard as guard
from .gb_core.diff import MAX_DIFF_BYTES
from .gb_core.policy import POLICY_MAX_BYTES
from .gb_core.preflight import evaluate_preflight
from .gb_core.text import display_text, fail

GIT_CALL_TIMEOUT_S = 15.0
BUDGET_S = 30.0
AUTO_BASES = ('upstream/HEAD', 'upstream/main', 'upstream/master', 'origin/HEAD', 'origin/main', 'origin/master')
POLICY_PATHS = ('AGENTS.md', '.github/AGENTS.md')
_BASE_RE = re.compile(r'^[A-Za-z0-9_@][A-Za-z0-9._/@{}~^+-]{0,254}\Z', re.ASCII)
_SHA_RE = re.compile(r'^[0-9a-f]{40,64}\Z', re.ASCII)
_NAME_RE = re.compile(r'^[A-Za-z0-9._-]{1,100}\Z', re.ASCII)
_DIFF_ARGS = ('diff', '--no-ext-diff', '--no-textconv', '--no-color', '--no-relative', '--submodule=short',
              '--ignore-submodules=dirty', '--src-prefix=a/', '--dst-prefix=b/')
READ_ERRORS = {'symlink': 'a symbolic link out of the tree, dangling, or too deep', 'not_regular': 'not a regular file',
               'too_large': 'over %d bytes' % POLICY_MAX_BYTES, 'unreadable': 'could not be read in time'}


def _open_git(cwd, env, deadline):
    """(the checkout's root folder, a guard._Git for it), or a GitBillsError saying why git does not run here."""
    start = guard._usable_dir(cwd)
    if start is None:
        fail('not_a_checkout', 'The folder is missing, a network share or not a plain path: pass cwd (a folder of the '
             'checkout) or a diff.')
    root = guard._repo_root(start, deadline)
    if root is None:
        fail('not_a_checkout', 'No git checkout holds this folder: pass cwd (a folder of the checkout) or a diff.')
    untrusted = list(dict.fromkeys([root, start]))
    path_dirs = guard._trusted_dirs(untrusted, env, deadline)
    git_path = guard._git_in(path_dirs, deadline)
    if git_path is None:
        fail('git_not_found', 'git was not found on PATH outside this checkout (a git inside it, in node_modules or on '
             'a relative PATH entry is never run): pass a diff instead.')
    if not guard._metadata_is_local(root, deadline):
        fail('network_share', "This checkout's git metadata names a network share, which git would open: not run. "
             'Pass a diff instead.')
    known = {os.path.normcase(d) for d in path_dirs}
    own_dirs = guard._trusted_dirs(untrusted, {'PATH': os.pathsep.join(guard._system_dirs(env))}, deadline)
    git = guard._Git(git_path, root, env, deadline, GIT_CALL_TIMEOUT_S,
                     path_dirs + [d for d in own_dirs if os.path.normcase(d) not in known])
    if not git.neutralize_local_filters():
        fail('filter_driver', "This checkout's git config names a filter driver that cannot be switched off: not run. "
             'Pass a diff instead.')
    return root, git


def _rev(git, ref):
    out = git.run(['rev-parse', '--verify', '--quiet', '--end-of-options', ref + '^{commit}'], max_bytes=4096)
    sha = out.text.strip() if out is not None and not out.truncated else ''
    return sha if _SHA_RE.match(sha) else None


_LINK_TARGET_RE = re.compile(r'[A-Za-z0-9._@+ -][A-Za-z0-9._@+/ -]{0,254}\Z', re.ASCII)
MAX_LINK_HOPS = 4


def _tree_entry(git, rev, path):
    """(mode, kind, sha) of path in commit rev; None when the commit has no such path; 'error' when git fails."""
    ls = git.run(['ls-tree', '-z', '--full-tree', rev, '--', path], max_bytes=65_536)
    if ls is None or ls.truncated:
        return 'error'
    entry = ls.text.split('\0')[0]
    meta, _, name = entry.partition('\t')
    if not entry or name != path:
        return None
    return tuple((meta.split(' ') + ['', '', ''])[:3])


def _tree_file(git, rev, path, max_bytes):
    """{'text', 'path'} of a regular file as commit rev holds it, read through at most MAX_LINK_HOPS symbolic links
    that stay inside the tree (AGENTS.md -> CLAUDE.md: the link's target is a blob of the same commit, read with git,
    never from the disk); {'error'} when it is no regular file, a link out of the tree, a dangling link, or cannot be
    read; None when the commit has no such path. 'path' is the file finally read."""
    first = path
    for _ in range(MAX_LINK_HOPS + 1):
        entry = _tree_entry(git, rev, path)
        if entry == 'error':
            return {'error': 'unreadable'}
        if entry is None:
            return None if path == first else {'error': 'symlink'}
        mode, kind, sha = entry
        if mode != '120000':
            break
        link = git.run(['cat-file', 'blob', sha], max_bytes=255) if _SHA_RE.match(sha) else None
        target = link.text if link is not None and not link.truncated else ''
        nxt = posixpath.normpath(posixpath.join(posixpath.dirname(path), target)) if target else ''
        if not _LINK_TARGET_RE.match(target) or not _LINK_TARGET_RE.match(nxt) or nxt.split('/')[0] == '..':
            return {'error': 'symlink'}                   # absolute, outside the tree, or no plain path
        path = nxt
    else:
        return {'error': 'symlink'}                       # more links than MAX_LINK_HOPS
    if kind != 'blob' or not _SHA_RE.match(sha):
        return {'error': 'not_regular'}
    size = git.run(['cat-file', '-s', sha], max_bytes=64)
    text = size.text.strip() if size is not None and not size.truncated else ''
    if not re.match(r'^[0-9]{1,15}\Z', text):
        return {'error': 'unreadable'}
    if int(text) > max_bytes:
        return {'error': 'too_large'}
    blob = git.run(['cat-file', 'blob', sha], max_bytes=max_bytes)
    if blob is None or blob.truncated:
        return {'error': 'unreadable'}
    return {'text': blob.text, 'path': path}


def _ai_config_roots(git, rev):
    """The top-level AI tool folders and files (.claude, .cursor*, .windsurf*, .aider*, CLAUDE.md) rev already holds:
    the slop heuristics do not count a change inside them as a new AI artifact."""
    out = git.run(['ls-tree', '-z', '--full-tree', rev], max_bytes=1_048_576)
    if out is None or out.truncated:
        return []
    roots = []
    for entry in out.text.split('\0'):
        tab = entry.find('\t')
        if tab < 0:
            continue
        parts = entry[:tab].split(' ')
        kind, name = (parts[1] if len(parts) > 1 else ''), entry[tab + 1:]
        if not _NAME_RE.match(name):
            continue
        low = name.lower()
        ai = low == '.claude' or low.startswith(('.cursor', '.windsurf', '.aider'))
        if kind == 'tree' and ai:
            roots.append(name + '/')
        elif kind == 'blob' and (ai or low == 'claude.md'):
            roots.append(name)
    return sorted(roots)[:32]


def collect(cwd, base=None, env=None, budget=BUDGET_S) -> dict:
    """{'diff', 'label', 'root', 'base': {'name', 'sha', 'merge_base'}, 'roots', 'note', 'policy'} for the checkout
    holding cwd. Raises GitBillsError when the change cannot be read."""
    env = os.environ if env is None else env
    deadline = time.monotonic() + max(0.0, budget)
    if base is not None and (not isinstance(base, str) or not _BASE_RE.match(base) or '..' in base):
        fail('invalid_base', 'base must name one git revision, such as origin/main (not an option or a range).')
    root, git = _open_git(cwd, env, deadline)
    head = _rev(git, 'HEAD')
    if head is None:
        fail('no_commit', 'This checkout has no commit yet (or git took too long): commit first, or pass a diff.')
    candidates = AUTO_BASES if base is None else (base,)
    base_sha = name = None
    for candidate in candidates:
        base_sha = _rev(git, candidate)
        if base_sha:
            name = candidate
            break
    if base_sha is None:
        fail('no_base', 'Could not tell the pull request base (no upstream or origin default branch): pass base.'
             if base is None else 'base %s is not a commit in this checkout: fetch it first (git fetch origin).' % base)
    out = git.run(['merge-base', base_sha, head], max_bytes=4096)
    merge_base = out.text.strip() if out is not None and not out.truncated else ''
    if not _SHA_RE.match(merge_base):
        fail('no_merge_base', 'HEAD and %s share no commit: pass another base (a shallow clone needs git fetch '
             '--unshallow).' % name)
    if merge_base == head and base is not None:
        fail('base_holds_head', '%s already holds HEAD, so it cannot be the pull request base: commit on a branch, or '
             'pass another base.' % name)
    label = '%s...HEAD' % name if base is not None else '%s merge base...working tree' % name
    rng = [merge_base, head] if base is not None else [merge_base]
    diff = git.run([*_DIFF_ARGS, *rng, '--'], max_bytes=MAX_DIFF_BYTES, attr_source=merge_base)
    if diff is None:
        fail('git_failed', 'git diff (%s) failed or took longer than %g s.' % (label, GIT_CALL_TIMEOUT_S))
    if diff.truncated:
        fail('diff_too_large', 'The diff (%s) is over %d bytes: check it in parts (pass a diff).'
             % (label, MAX_DIFF_BYTES))
    note = None
    if base is None:
        untracked = git.run(['ls-files', '-z', '--others', '--exclude-standard', '--full-name', '--', ':/'],
                            max_bytes=1_048_576)
        count = len([n for n in untracked.text.split('\0') if n]) if untracked is not None else 0
        if count:
            note = ('%d untracked file(s) are not in the diff: git add the ones the pull request needs.' % count)
    policy = {'text': None, 'source': None, 'path': None}
    for path in POLICY_PATHS:
        got = _tree_file(git, base_sha, path, POLICY_MAX_BYTES)
        if got is None:
            continue
        source = '%s:%s' % (name, path)
        if 'error' in got:
            policy = {'text': None, 'source': source, 'path': path, 'error': READ_ERRORS[got['error']]}
        else:
            if got['path'] != path:
                source += ' -> %s' % got['path']         # a link in the tree: the file it names is the policy
            policy = {'text': got['text'], 'source': source, 'path': got['path']}
        break
    return {'diff': diff.text, 'label': label, 'root': root, 'base': {'name': name, 'sha': base_sha,
                                                                     'merge_base': merge_base},
            'roots': _ai_config_roots(git, merge_base), 'note': note, 'policy': policy}


def worktree_policy(root):
    """(path, bytes) of the AGENTS.md a checkout's working tree holds at its root, else in a real .github folder; None
    when there is none. A link is followed only while it stays inside the checkout (AGENTS.md -> CLAUDE.md), at most
    MAX_LINK_HOPS times, looked at with lstat and readlink (never opened through), never to a network share. Raises
    policy_unreadable for one that leads elsewhere, is no regular file or is over POLICY_MAX_BYTES. (The pre-PR guard
    reads no link at all: gitbills_guard._agents_md.)"""
    for folder in (root, os.path.join(root, '.github')):
        if folder != root:
            try:
                st = os.lstat(folder)
            except (OSError, ValueError):
                continue
            if not stat.S_ISDIR(st.st_mode) or guard._is_reparse(st):
                continue
        try:
            present = 'AGENTS.md' in os.listdir(folder)
        except OSError:
            continue
        if present:
            path = _in_checkout(root, os.path.join(folder, 'AGENTS.md'))
            data = guard._read_regular(path, POLICY_MAX_BYTES) if path else None
            if data is None:
                fail('policy_unreadable', '%s is a link out of the checkout, not a regular file, or over %d bytes: '
                     'not read.' % (display_text(os.path.join(folder, 'AGENTS.md'), 400), POLICY_MAX_BYTES))
            return path, data
    return None


def _in_checkout(root, path):
    """path, or the file its links lead to while they stay inside root (lexically, with no linked folder on the way);
    None when they lead elsewhere, dangle or go deeper than MAX_LINK_HOPS."""
    for _ in range(MAX_LINK_HOPS + 1):
        try:
            st = os.lstat(path)
        except (OSError, ValueError):
            return None
        if not stat.S_ISLNK(st.st_mode):
            return path
        try:
            target = os.readlink(path)
        except (OSError, ValueError):
            return None
        nxt = os.path.normpath(os.path.join(os.path.dirname(path), guard._msys_path(target)))
        if (guard._is_unc(target) or guard._is_unc(nxt) or not guard._inside(nxt, root)
                or not guard._no_link_between(root, nxt, float('inf'))):
            return None
        path = nxt
    return None


def preflight(cwd, base=None, title='', body='', repo=None, pr_number=None, env=None, budget=BUDGET_S) -> dict:
    """The gitbills-preflight/1 report of the checkout holding cwd, with what was checked ('checked')."""
    got = collect(cwd, base, env, budget)
    pol = got['policy']
    if pol.get('error'):
        fail('policy_unreadable', '%s is %s: fix it (or pass a diff and policy text).' % (pol['source'], pol['error']))
    report = evaluate_preflight(got['diff'], title, body, repo, pr_number, pol['text'], pol['source'], got['roots'],
                                None, True, pol['path'])
    report['checked'] = {'checkout': display_text(got['root'], 400), 'range': got['label'], 'base': got['base'],
                         'note': got['note']}
    return report
