"""Anti-slop heuristics (gitbills src/slop.js): deterministic signs of low-effort or machine-farmed pull requests.

Each reason carries points; a score of 50 or more is slop.
"""
from __future__ import annotations

import re
import unicodedata

from .text import js_slice, utf16_key

SLOP_THRESHOLD = 50
SLOP_POINTS = {
    'empty_or_unparseable_diff': 80,
    'homoglyph_or_invisible_path_obfuscation': 80,
    'ai_scratch_or_solution_artifact': 75,
    'autonomous_spam_agent_signature': 65,
    'bounty_payout_spam': 65,
    'escaped_newline_bot_template': 65,
    'leaked_llm_refusal_or_placeholder': 85,
    'leaked_llm_tool_call_stub': 85,
    'gitignore_ai_tool_spam': 75,
    'config_only_claiming_code_fix': 70,
    'unexplained_config_ignore_driveby': 60,
    'docs_only_claiming_code_fix': 65,
    'cosmetic_or_comment_only_bugfix_claim': 60,
    'trivial_comment_typo_farming': 55,
    'lockfile_or_generated_only_bloat': 65,
    'test_skip_or_only_introduced': 70,
    'test_assertion_deletion': 70,
    'tautology_only_test_assertions': 70,
    'hallucinated_codebase_claim': 65,
    'generic_llm_pr_boilerplate': 35,
}
SLOP_REMEDIATIONS = {
    'empty_or_unparseable_diff': 'Check a real unified diff (git diff output): no file change could be read from this one.',
    'homoglyph_or_invisible_path_obfuscation': 'Rename the file in plain ASCII: lookalike letters or invisible characters in a path hide what it is.',
    'ai_scratch_or_solution_artifact': 'Leave AI scratch and agent files (CLAUDE.md, .cursor/, .aider*, solution.md, stray .patch files) out of the commit.',
    'autonomous_spam_agent_signature': 'Remove the autonomous-agent signature from the title and body; say what changed and why.',
    'bounty_payout_spam': 'Remove payout, payment-address and bounty-claim lines from the title and body.',
    'escaped_newline_bot_template': 'Rewrite the body as plain Markdown: it reads as a bot template with escaped newlines.',
    'leaked_llm_refusal_or_placeholder': 'Delete the leaked model refusal or placeholder text, and finish the change.',
    'leaked_llm_tool_call_stub': 'Delete files that hold only an unexecuted tool call (read_file, write_file, run_terminal_cmd).',
    'gitignore_ai_tool_spam': 'Keep AI-tool ignore lines out of a fix: use .git/info/exclude, or send a chore pull request of its own.',
    'config_only_claiming_code_fix': 'Only config or ignore files change here: drop the fix claim, or include the code change.',
    'unexplained_config_ignore_driveby': 'Explain the config or ignore change in the pull request body, or leave it out.',
    'docs_only_claiming_code_fix': 'Docs alone fix no code issue: include the code and test change, or title the pull request as docs.',
    'cosmetic_or_comment_only_bugfix_claim': 'Comments, renames and whitespace fix no bug: make the real code change, with a test.',
    'trivial_comment_typo_farming': 'Fold small comment or typo edits into a meaningful change instead of a pull request of their own.',
    'lockfile_or_generated_only_bloat': 'Lockfile or generated changes alone fix no issue: include the source change, or title it chore(deps).',
    'test_skip_or_only_introduced': 'Remove the added skip or only marker, and fix the test instead of silencing it.',
    'test_assertion_deletion': 'Restore the deleted assertions: weakening a test is no fix.',
    'tautology_only_test_assertions': 'Replace always-true assertions (assert True, 1 == 1) with checks of real behavior.',
    'hallucinated_codebase_claim': 'Check that every new path and claim matches this codebase; remove invented files and CVSS scores.',
    'generic_llm_pr_boilerplate': 'Replace the generic AI pull request text with what changed, why, and how it was tested.',
}

_A = re.ASCII
_I = re.IGNORECASE | re.ASCII
_INVISIBLE_RE = re.compile('[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]')
_CONFUSABLES = {
    '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c', '\u0445': 'x', '\u0443': 'y',
    '\u0456': 'i', '\u0458': 'j', '\u0455': 's', '\u04bb': 'h', '\u0501': 'd', '\u0410': 'A', '\u0412': 'B',
    '\u0415': 'E', '\u041a': 'K', '\u041c': 'M', '\u041d': 'H', '\u041e': 'O', '\u0420': 'P', '\u0421': 'C',
    '\u0422': 'T', '\u0425': 'X', '\u0406': 'I', '\u03b1': 'a', '\u03bf': 'o', '\u03c1': 'p', '\u03b5': 'e',
    '\u03ba': 'k', '\u03bd': 'v', '\u017f': 's', '\u212a': 'K',
}
_CONFUSABLE_RE = re.compile('[%s]' % ''.join(_CONFUSABLES))
_TRIM = '\t\n\v\f\r \u00a0\ufeff'


def ascii_trim(value) -> str:
    return ('' if value is None else str(value)).strip(_TRIM)


def fold(value) -> str:
    s = js_slice('' if value is None else str(value), 65_536)
    s = unicodedata.normalize('NFKC', _INVISIBLE_RE.sub('', s))
    return _CONFUSABLE_RE.sub(lambda m: _CONFUSABLES[m.group(0)], s)


def _low(p):
    return fold(p).lower()


_SPAM_SIGNATURE_RE = re.compile(r'autonomous[ \t]+fix[ \t]+by[ \t]+[a-z0-9_-]+[ \t]+ai[ \t]+agent|submitted[ \t]+by[ \t]+[a-z0-9_ -]+ai[ \t]+agent[ \t]*[\u2014-][ \t]*autonomous[ \t]+bounty[ \t]+solver|deliverable[ \t]+submitted[ \t]+via[ \t]+task[ \t]+pipeline|generated[ \t]+automatically[ \t]+by[ \t]+[a-z0-9_-]+[ \t]+bounty[ \t]+bot', _I)
_PAYOUT_RE = re.compile(r'<!--[ \t]*(?:issuehunt|algora|gitcoin|polar|opire|boss)-payout[ \t]*:|#bounty[ \t]*\([ \t]*(?:algora|polar|issuehunt|gitcoin|opire)(?![A-Za-z0-9_])|(?:eth|usdt|btc|sol)(?:[ \t]+(?:payment|address))?[ \t]*:[ \t]*`?0x[0-9a-f]{40}|paypal[ \t]*:[ \t]*[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}', _I)
_ESCAPED_BOT_RE = re.compile(r'^##[ \t]+[A-Za-z]+\\n[^\n]{10,}\\n(?:Fixes|Closes|Resolves)[ \t]+#', _A)
_BOILERPLATE_RE = re.compile(r'updated[ \t]+`?readme\.md`?[ \t]+to[ \t]+address[ \t]+the[ \t]+reported[ \t]+issue|verified[ \t]+the[ \t]+change[ \t]+resolves[ \t]+the[ \t]+described[ \t]+problem[^\n]{0,120}no[ \t]+breaking[ \t]+changes[ \t]+introduced', _I)
_REFUSAL_RE = re.compile(r"as[ \t]+an[ \t]+ai[ \t]+language[ \t]+model[, \t]+i[ \t]+cannot|i'm[ \t]+sorry,[ \t]+i[ \t]+can't[ \t]+assist[ \t]+with|your_private_key_here|\[insert[ \t]+(?:your[ \t]+)?(?:code|implementation)[ \t]+here\]", _I)
_TOOL_CALL_RE = re.compile(r'''^[ \t]*(?:file_read|read_file|write_file|run_terminal_cmd)\([ \t]*['"][^'"]+['"][ \t]*\)[ \t]*$''', _A)
_CLOSES_RE = re.compile(r'(?:^|[^A-Za-z0-9_])(?:fix(?:es|ed)?|clos(?:es|ed)|resolv(?:es|ed))[ \t]+#[0-9]+(?![0-9A-Za-z_])', _I)
_CODE_CLAIM_TITLE_RE = re.compile(r'^[ \t]*(?:(?:fix|feat|refactor|security)(?:\([a-z0-9_./-]+\))?[ \t]*:|fix(?:es|ed)?[ \t]+[a-z])|bounty[ \t]*(?:bill|#|\()|security[ \t]+patch', _I)
_DOC_SCOPED_TITLE_RE = re.compile(r'^[ \t]*(?:docs?|fix\([ \t]*(?:docs?|readme|changelog|typo|spelling)[ \t]*\))[ \t]*:', _I)
_DOC_INTENT_TITLE_RE = re.compile(r'(?:^|[^A-Za-z0-9_])(?:docs?|documentation|readme|changelog|broken[ \t]+link)(?![A-Za-z0-9_])', _I)
_HYGIENE_TITLE_RE = re.compile(r'^[ \t]*(?:chore|ci|build|style)(?:\([a-z0-9_.-]+\))?[ \t]*:', _I)
_ADVISORY_RE = re.compile(r'(?:^|[^A-Za-z0-9_])(?:yanked|advisories|cargo[ \t]+deny|ghsa-[a-z0-9]{4}|cve-[0-9]{4}-[0-9]+|rustsec-[0-9]{4})', _I)
_DEPS_TITLE_RE = re.compile(r'^[ \t]*(?:(?:fix|chore|build|ci|deps)\((?:deps|deps-dev|dev-deps|dependencies|lockfile|cargo|npm|pnpm|uv|pip)\)[ \t]*:|(?:update|bump|upgrade|pin|refresh)[ \t][^\n]{0,80}(?:[ \t]to[ \t]+v?[0-9]|lock[ \t]*file|dependenc)|lock[ \t]*file[ \t]+maintenance)|\[security\]', _I)
_PY_PROSE_RE = re.compile(r'''^[A-Za-z_][A-Za-z0-9_,'".:` -]*:[ \t]+[A-Za-z]+[ \t]+[a-z]+[ \t]+[a-z]+|^[A-Za-z,'".:` -]{12,}$''', _A)
_FAKE_CVSS_RE = re.compile(r'(?:^|[^A-Za-z0-9_])CVSS[ \t]*3\.[01](?![0-9A-Za-z_])', _I)
_SKIP_RE = re.compile(r'^[ \t]*(?:(?:it|test|describe)[ \t]*\.[ \t]*(?:skip|only)[ \t]*\(|(?:xit|xtest|xdescribe)[ \t]*\(|@[ \t]*(?:unittest[ \t]*\.[ \t]*skip(?:If|Unless)?|pytest[ \t]*\.[ \t]*mark[ \t]*\.[ \t]*skip(?:if)?)(?![A-Za-z0-9_]))', _A)
_CONDITIONAL_SKIP_RE = re.compile(r'(?:skipif|skipIf|skipUnless)[ \t]*\((?![ \t]*(?:True|1)[ \t]*[,)])', _A)
_ASSERT_RE = re.compile(r'(?:^|[^A-Za-z0-9_])(?:assert(?:\.[A-Za-z]+|Equal|NotEqual|True|False|Raises|In|NotIn|IsNone|IsNotNone|Greater|GreaterEqual|Less|LessEqual)?|expect[ \t]*\(|assert_eq!|assert!)', _A)
_TAUTOLOGY_RE = re.compile(r'''^[ \t]*(?:assert[ \t]+(?:True|1[ \t]*==[ \t]*1|['"]ok['"][ \t]*==[ \t]*['"]ok['"])[ \t]*$|self\.assertTrue\([ \t]*True[ \t]*\)[ \t]*$|self\.assertEqual\([ \t]*(?:1,[ \t]*1|['"]ok['"],[ \t]*['"]ok['"]|True,[ \t]*True)[ \t]*\)[ \t]*$|(?:assert\.(?:equal|strictEqual)\([ \t]*(?:1,[ \t]*1|true,[ \t]*true)[ \t]*\)|expect\([ \t]*(?:true|1)[ \t]*\)\.toBe\([ \t]*(?:true|1)[ \t]*\))[ \t]*;?[ \t]*$)''', _A)
_TEST_DEF_RE = re.compile(r'^[ \t]*(?:(?:async[ \t]+)?def[ \t]+test|(?:it|test|describe)[ \t]*(?:\.[A-Za-z]+)?[ \t]*\(|fn[ \t]+test_|#\[(?:tokio::)?test|func[ \t]+Test)', _A)
_NOOP_RE = re.compile(r'''^(?:pass|;|return[ \t]*;?|export[ \t]+const[ \t]+_[A-Za-z0-9_]*[ \t]*=[ \t]*[0-9'"]+;[ \t]*|_[A-Za-z0-9_]*[ \t]*=[ \t]*[0-9'"]+)$''', _A)
_KNOWN_ROOTS = ('src/', 'lib/', 'libs/', 'crates/', 'packages/', 'pkg/', 'internal/', 'cmd/', 'app/', 'apps/', 'test/',
                'tests/', '__tests__/', 'spec/', 'scripts/', 'docs/', 'examples/', '.github/', 'benchmarks/', 'tools/',
                'include/', 'bin/', 'python/', 'js/', 'readme.md', 'changelog.md', 'contributing.md', 'security.md',
                'license', 'pyproject.toml', 'package.json', 'cargo.toml', 'go.mod', 'makefile', 'dockerfile',
                '.gitignore', 'action.yml')
_KEYWORDS = {'if', 'else', 'for', 'while', 'return', 'function', 'const', 'let', 'var', 'export', 'import', 'from',
             'async', 'await', 'throw', 'new', 'try', 'catch', 'finally', 'class', 'def', 'None', 'True', 'False', 'true',
             'false', 'null', 'undefined', 'in', 'not', 'and', 'or', 'is', 'raise', 'with', 'as', 'typeof'}
_OBFUSCATION_RE = re.compile('[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]')
_FULLWIDTH_RE = re.compile('[\uff01-\uff5e]')
_ALPHA_RE = re.compile(r'[A-Za-z]', _A)
_DOC_LEAF_RE = re.compile(r'^(?:readme|changelog|contributing|history|code_of_conduct|security|authors|license)(?:[._-][a-z0-9_-]+)?(?:\.(?:md|mdx|rst|txt))?\Z', _A)
_DOC_EXT_RE = re.compile(r'\.(?:md|mdx|rst|txt)\Z', _A)
_TEST_LEAF_RE = re.compile(r'(?:_test\.|\.test\.|_spec\.|\.spec\.|^test_)', _A)
_AI_LEAF_RE = re.compile(r'^(?:[a-z0-9_-]*_solution_[0-9a-z_.-]*|task-[0-9a-z_-]*-deliverable\.md|[a-z0-9_-]+-deliverable\.md)\Z', _A)
_CODE_EXT_RE = re.compile(r'\.(?:js|mjs|cjs|ts|tsx|jsx|py|rs|go|zig|java|kt|scala|swift|c|cc|cpp|h|hpp|rb|php|cs|lua|ex|exs)\Z', _A)
_SYNTAX_RE = re.compile(r'[=()[\]{};]|^(?:def|class|return|import|from|if|elif|else|for|while|with|try|except|raise|assert)(?![A-Za-z0-9_])', _A)
_TOKEN_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*', _A)
_UPPER_RE = re.compile(r'^[A-Z][A-Z0-9_]+$', _A)
_WS_RUN_RE = re.compile(r'[ \t]+', _A)
_DOCSTRINGS_RE = re.compile(r'(?:^|[^A-Za-z0-9_])docstrings?(?![A-Za-z0-9_])', _I)
_AI_IGNORE_RE = re.compile(r'^[ \t]*\.(?:aider|cursor|windsurf|claude)', _A)
_HARD_CLAIM_RE = re.compile(r'bounty[ \t]*(?:bill|#)|security[ \t]+patch|updated[ \t]+`?readme\.md`?[ \t]+to[ \t]+address', _I)
_FIX_TITLE_RE = re.compile(r'^[ \t]*fix(?:\([a-z0-9_.-]+\))?[ \t]*:', _I)
_BOUNTY_RE = re.compile(r'bounty', _I)
_PATCH_DIRS = ('patches', '.patches', 'patch', 'compat', 'third_party', 'thirdparty', 'vendor', 'ports', 'debian', 'rpm')


def _leaf(p):
    return p.split('/')[-1]


def _is_obfuscated_path(raw):
    s = '' if raw is None else str(raw)
    if _OBFUSCATION_RE.search(s):
        return True
    return any((_ALPHA_RE.search(seg) and _CONFUSABLE_RE.search(seg)) or _FULLWIDTH_RE.search(seg) for seg in s.split('/'))


def is_doc_file(p) -> bool:
    low = _low(p)
    if (low.startswith('docs/') or low.startswith('doc/')) and _DOC_EXT_RE.search(low):
        return True
    return bool(_DOC_LEAF_RE.search(_leaf(low)))


def is_test_file(p) -> bool:
    parts = _low(p).split('/')
    if any(s in ('test', 'tests', '__tests__', 'spec', 'specs') for s in parts):
        return True
    return bool(_TEST_LEAF_RE.search(parts[-1]))


def _is_lock_file(p):
    low = _low(p)
    if _leaf(low) in ('package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'poetry.lock', 'cargo.lock', 'uv.lock',
                      'composer.lock', 'go.sum'):
        return True
    return low.startswith('dist/') or low.startswith('build/') or low.endswith('.min.js') or low.endswith('.min.css')


def is_ai_artifact(p) -> bool:
    low = _low(p)
    parts = low.split('/')
    name = parts[-1]
    if any(s.startswith('.aider') or s.startswith('.cursor') or s.startswith('.windsurf') or s == '.claude' for s in parts):
        return True
    if name in ('claude.md', 'fix_summary.md', 'solution.md', 'solution.txt', '.ds_store'):
        return True
    if _AI_LEAF_RE.search(name):
        return True
    return ((name.endswith('.patch') or name.endswith('.diff')) and not is_test_file(low) and 'fixture' not in low
            and not any(s in _PATCH_DIRS for s in parts[:-1]))


def _is_config_only(p):
    return _leaf(_low(p)) in ('.gitignore', '.editorconfig', '.prettierrc', '.prettierrc.json', '.prettierignore', '.gitattributes')


def is_code_file(p) -> bool:
    low = _low(p)
    return not low.endswith('.d.ts') and bool(_CODE_EXT_RE.search(low))


def _strip_comments(lines, py):
    out = []
    block = False
    triple = None
    for raw in lines:
        t = ascii_trim(raw)
        if not t:
            continue
        if py:
            if triple:
                if triple in t:
                    triple = None
                continue
            if t.startswith('"""') or t.startswith("'''"):
                d = t[:3]
                if d not in t[3:]:
                    triple = d
                continue
            if t.startswith('#'):
                continue
            out.append(t)
        else:
            if block:
                if '*/' in t:
                    block = False
                continue
            if t.startswith('/*'):
                if '*/' not in t:
                    block = True
                continue
            if t.startswith('//'):
                continue
            if t == '*' or t.startswith('*/') or (t.startswith('* ') and '=' not in t and ';' not in t):
                continue
            out.append(t)
    return out


_STR_PREFIX_RE = re.compile(r'^(?:[A-Za-z]|[rRbBfF]{2})\Z', _A)
_IDENT_CHAR_RE = re.compile(r'[A-Za-z0-9_]', _A)
_IDENT_START_RE = re.compile(r'[A-Za-z_]', _A)


def _close_quote(ln, i, q, dead):
    if q in dead:
        return -1
    j = i + 1
    n = len(ln)
    while j < n:
        if ln[j] == '\\':
            j += 2
            continue
        if ln[j] == q:
            return j
        j += 1
    dead.add(q)
    return -1


def _opens_single_quote(ln, i):
    if i > 0 and _IDENT_CHAR_RE.match(ln[i - 1]):
        p = i - 1
        while p > 0 and _IDENT_CHAR_RE.match(ln[p - 1]):
            p -= 1
        if not _STR_PREFIX_RE.match(ln[p:i]):
            return False
    if i > 0 and ln[i - 1] in ('&', '<'):
        k = i + 1
        n = len(ln)
        if k < n and _IDENT_START_RE.match(ln[k]):
            while k < n and _IDENT_CHAR_RE.match(ln[k]):
                k += 1
            if k >= n or ln[k] != "'":
                return False
    return True


def _skel_code(ln, start, end):
    if start >= end:
        return ''
    seg = ln[start:end]
    out = []
    last = 0
    for m in _TOKEN_RE.finditer(seg):
        tok, s, e = m.group(0), m.start(), m.end()
        gs = start + s
        out.append(seg[last:s])
        k = start + e
        while k < len(ln) and ln[k] in ' \t':
            k += 1
        keep = (tok in _KEYWORDS or (gs > 0 and ln[gs - 1] == '.') or (k < len(ln) and ln[k] == '(')
                or (len(tok) >= 2 and _UPPER_RE.search(tok)))
        out.append(tok if keep else '$id')
        last = e
    out.append(seg[last:])
    return _WS_RUN_RE.sub(' ', ''.join(out))


def _skeleton(lines):
    rows = []
    for ln in lines:
        dead = set()
        stack = []
        last_bt = ln.rfind('`')
        out = []
        mark = 0
        i = 0
        n = len(ln)
        while i < n:
            top = stack[-1] if stack else None
            ch = ln[i]
            if top == 'tpl':
                if ch == '\\':
                    i += 2
                    continue
                if ch == '`':
                    stack.pop()
                    out.append(ln[mark:i + 1])
                    i += 1
                    mark = i
                    continue
                if ch == '$' and i + 1 < n and ln[i + 1] == '{':
                    out.append(ln[mark:i + 2])
                    stack.append(1)
                    i += 2
                    mark = i
                    continue
                i += 1
            else:
                if ch == '"' or (ch == "'" and _opens_single_quote(ln, i)):
                    end = _close_quote(ln, i, ch, dead)
                    if end > i:
                        out.append(_skel_code(ln, mark, i))
                        out.append(ln[i:end + 1])
                        i = end + 1
                        mark = i
                        continue
                elif ch == '`' and i < last_bt:
                    out.append(_skel_code(ln, mark, i))
                    stack.append('tpl')
                    mark = i
                    i += 1
                    continue
                elif isinstance(top, int):
                    if ch == '{':
                        stack[-1] += 1
                    elif ch == '}':
                        stack[-1] -= 1
                        if stack[-1] == 0:
                            stack.pop()
                            out.append(_skel_code(ln, mark, i))
                            mark = i
                            i += 1
                            continue
                i += 1
        in_tpl = bool(stack) and stack[-1] == 'tpl'
        out.append(ln[mark:] if in_tpl else _skel_code(ln, mark, n))
        rows.append(''.join(out))
    return '\n'.join(rows)


def _added_text(f):
    return [a['text'] for a in f['added']]


def _comment_only(f, docstrings):
    py = _low(f['path'] or '').endswith('.py')
    a, r = _strip_comments(_added_text(f), py), _strip_comments(f['removed'], py)
    if not a and not r:
        return True
    if py and docstrings:
        both = a + r
        syntax = any(_SYNTAX_RE.search(ln) for ln in both)
        if not syntax and both and all(_PY_PROSE_RE.search(ln) for ln in both):
            return True
    return False


def _substantive(f, noise, docstrings):
    if _comment_only(f, docstrings):
        return False
    py = _low(f['path'] or '').endswith('.py')
    a, r = _strip_comments(_added_text(f), py), _strip_comments(f['removed'], py)
    if len(a) == len(r) and _skeleton(a) == _skeleton(r):
        return False
    if noise and not r and len(a) <= 2 and all(_NOOP_RE.search(ln) for ln in a):
        return False
    return True


def evaluate_slop(parsed, title='', body='', known_ai_config_roots=()) -> dict:
    """Score a parsed diff with its title and body: score, threshold, slop_detected, reasons."""
    t = fold(js_slice(str(title), 4096))
    b = fold(js_slice(str(body), 32_768))
    meta = t + '\n' + b
    files = parsed['files']
    reasons: dict = {}

    def add(code):
        reasons[code] = SLOP_POINTS[code]

    touches_tests = any(is_test_file(p) for p in parsed['paths'])
    if not parsed['paths']:
        add('empty_or_unparseable_diff')
    if any(_is_obfuscated_path(p) for p in parsed['paths']):
        add('homoglyph_or_invisible_path_obfuscation')

    roots = [_low(r) for r in known_ai_config_roots]

    def under_root(p):
        return any(p.startswith(r) if r.endswith('/') else p == r for r in roots)

    def introduced_ai(f):
        if not f['newPath'] or f['isDeleted'] or not is_ai_artifact(f['newPath']):
            return False
        introduced = f['isNew'] or (f['renamedFrom'] is not None and not is_ai_artifact(f['renamedFrom']))
        return introduced and not under_root(_low(f['newPath']))

    if any(introduced_ai(f) for f in files):
        add('ai_scratch_or_solution_artifact')
    if _SPAM_SIGNATURE_RE.search(meta):
        add('autonomous_spam_agent_signature')
    if _PAYOUT_RE.search(meta):
        add('bounty_payout_spam')
    if _ESCAPED_BOT_RE.search(b):
        add('escaped_newline_bot_template')
    all_added = '\n'.join(fold(a['text']) for f in files for a in f['added'])
    if _REFUSAL_RE.search(all_added) or _REFUSAL_RE.search(b):
        add('leaked_llm_refusal_or_placeholder')
    if any(f['isNew'] and 1 <= len(f['added']) <= 3
           and all(not ascii_trim(a['text']) or _TOOL_CALL_RE.search(fold(a['text'])) for a in f['added']) for f in files):
        add('leaked_llm_tool_call_stub')

    stripped = ''
    i = 0
    while i < len(b):
        s = b.find('<!--', i)
        if s < 0:
            stripped += b[i:]
            break
        stripped += b[i:s] + ' '
        e = b.find('-->', s + 4)
        if e < 0:
            break
        i = e + 3
    meta_no_comments = t + '\n' + stripped
    claims_fix = bool(_CLOSES_RE.search(meta_no_comments) or _CODE_CLAIM_TITLE_RE.search(t))
    hygiene = bool(_HYGIENE_TITLE_RE.search(t))
    docs_ok = bool(_DOC_SCOPED_TITLE_RE.search(t) or (_DOC_INTENT_TITLE_RE.search(t) and not _BOUNTY_RE.search(meta)))

    def path_of(f):
        return f['path'] or ''

    def is_move(f):
        return f['renamedFrom'] is not None and not f['added'] and not f['removed']

    config_files = [f for f in files if _is_config_only(path_of(f))]
    doc_files = [f for f in files if is_doc_file(path_of(f))]
    lock_files = [f for f in files if _is_lock_file(path_of(f))]
    test_files = [f for f in files if is_test_file(path_of(f))]
    moves = [f for f in files if is_move(f) and not is_ai_artifact(f['newPath'] or '')]
    code_files = [f for f in files if is_code_file(path_of(f)) and not is_test_file(path_of(f))
                  and not _is_lock_file(path_of(f)) and not is_move(f)]
    other_files = [f for f in files if not _is_config_only(path_of(f)) and not is_doc_file(path_of(f))
                   and not _is_lock_file(path_of(f)) and not is_test_file(path_of(f))
                   and not is_code_file(path_of(f)) and not is_ai_artifact(path_of(f))]
    docstrings = bool(_DOCSTRINGS_RE.search(meta))
    noise = bool(config_files or doc_files or lock_files)
    real_code = [f for f in code_files if _substantive(f, noise, docstrings)]
    all_comments = bool(code_files) and all(_comment_only(f, docstrings) for f in code_files)
    real_work = bool(real_code or test_files or other_files or moves)

    adds_ai_ignore = any(_AI_IGNORE_RE.search(fold(a['text'])) for f in config_files for a in f['added'])
    if adds_ai_ignore and claims_fix and not hygiene:
        add('gitignore_ai_tool_spam')
    elif not real_work and config_files and not doc_files and not lock_files and not code_files:
        if claims_fix and not hygiene:
            add('config_only_claiming_code_fix')
        elif ascii_trim(b) == '' and not hygiene:
            add('unexplained_config_ignore_driveby')
    elif not real_work and config_files and (doc_files or lock_files) and claims_fix and not docs_ok and not hygiene:
        add('config_only_claiming_code_fix')
    if not real_work and doc_files and not code_files:
        hard_claim = bool(_HARD_CLAIM_RE.search(meta))
        code_claim = hard_claim or bool(_FIX_TITLE_RE.search(t) and _CLOSES_RE.search(meta_no_comments) and not docs_ok)
        if hard_claim or (not docs_ok and code_claim):
            add('docs_only_claiming_code_fix')
    if code_files and not real_code and not touches_tests and not other_files:
        if claims_fix and not hygiene:
            add('cosmetic_or_comment_only_bugfix_claim')
        elif all_comments and not doc_files and not config_files and parsed['linesAdded'] <= 6:
            add('trivial_comment_typo_farming')
    deps_maintenance = bool(_DEPS_TITLE_RE.search(t) or _ADVISORY_RE.search(meta))
    if (claims_fix and not hygiene and not deps_maintenance and not real_work and lock_files and not code_files
            and ((not doc_files and not config_files) or not docs_ok)):
        add('lockfile_or_generated_only_bloat')

    added_all = [a['text'] for f in files for a in f['added']]
    removed_all = [r for f in files for r in f['removed']]

    def unconditional_skip(ln):
        return bool(_SKIP_RE.search(ln)) and not _CONDITIONAL_SKIP_RE.search(ln)

    if any(unconditional_skip(ln) for ln in added_all) and not any(unconditional_skip(ln) for ln in removed_all):
        add('test_skip_or_only_introduced')
    if test_files and not real_code and not other_files:
        plus = [ln for f in test_files for ln in _added_text(f) if _ASSERT_RE.search(ln)]
        minus = [ln for f in test_files for ln in f['removed'] if _ASSERT_RE.search(ln)]
        dropped = any(f['isDeleted'] or any(_TEST_DEF_RE.search(ln) for ln in f['removed']) for f in test_files)
        if minus and not plus and not dropped:
            add('test_assertion_deletion')
        elif plus and all(_TAUTOLOGY_RE.search(ln) for ln in plus):
            add('tautology_only_test_assertions')
    # Top-level folders and files this diff shows already exist; every path is folded once (linear in the diff).
    known = set(_KNOWN_ROOTS)
    for f in files:
        if not f['isNew'] and f['oldPath']:
            low = _low(f['oldPath'])
            slash = low.find('/')
            if slash > 0:
                known.add(low[:slash + 1])

    def outside(p):
        low = _low(p)
        slash = low.find('/')
        return low not in known and not (slash > 0 and low[:slash + 1] in known)

    new_outside = any(f['isNew'] and f['newPath'] and outside(f['newPath']) for f in files)
    if new_outside and (_FAKE_CVSS_RE.search(meta) or _BOILERPLATE_RE.search(meta)):
        add('hallucinated_codebase_claim')
    if _BOILERPLATE_RE.search(meta):
        add('generic_llm_pr_boilerplate')

    codes = sorted(reasons, key=utf16_key)
    score = min(100, sum(reasons[c] for c in codes))
    return {'score': score, 'threshold': SLOP_THRESHOLD, 'slop_detected': score >= SLOP_THRESHOLD, 'reasons': codes}


# The reasons a pull request's title and body show by themselves, with no diff (the triage of a queue reads no diffs).
META_REASONS = ('autonomous_spam_agent_signature', 'bounty_payout_spam', 'escaped_newline_bot_template',
                'leaked_llm_refusal_or_placeholder', 'generic_llm_pr_boilerplate')


def meta_reasons(title='', body='') -> list:
    """The slop reasons of META_REASONS that a pull request's title and body show, as evaluate_slop reads them."""
    t = fold(js_slice('' if title is None else str(title), 4096))
    b = fold(js_slice('' if body is None else str(body), 32_768))
    meta = t + '\n' + b
    out = []
    if _SPAM_SIGNATURE_RE.search(meta):
        out.append('autonomous_spam_agent_signature')
    if _PAYOUT_RE.search(meta):
        out.append('bounty_payout_spam')
    if _ESCAPED_BOT_RE.search(b):
        out.append('escaped_newline_bot_template')
    if _REFUSAL_RE.search(b):
        out.append('leaked_llm_refusal_or_placeholder')
    if _BOILERPLATE_RE.search(meta):
        out.append('generic_llm_pr_boilerplate')
    return out
