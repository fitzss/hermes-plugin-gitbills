"""The vendored engine (gb_core) still answers as gitbills does: the shared preflight vectors (verdicts, the signals
each must and must not raise) and AGENTS.md policy cases of fitzss/gitbills at 3844c1c (tests/vectors, copied
unchanged), plus the pieces this plugin added or changed."""
import json
import os
import time
import unittest

from helpers import (GITHUB_TOKEN, RLO, ZWSP, added_diff, policy, preflight, scan, slop, text, version, vouch)

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, 'vectors', 'preflight.json'), encoding='utf-8') as f:
    VECTORS = json.load(f)['vectors']
with open(os.path.join(HERE, 'vectors', 'policy.json'), encoding='utf-8') as f:
    POLICY_CASES = json.load(f)['cases']


def _fragment(x):
    """A fragment is a string, or {"repeat": s, "times": n} for s n times (long lines)."""
    return x if isinstance(x, str) else x['repeat'] * x['times']


def _join(x):
    return ''.join(_fragment(f) for f in x) if isinstance(x, list) else x


def build_diff(v):
    if 'raw' in v:
        return '\n'.join(_join(x) for x in v['raw']) + '\n' if v['raw'] else ''
    out = []
    for f in v['files']:
        added = [_join(x) for x in f.get('added', [])]
        removed = [_join(x) for x in f.get('removed', [])]
        context = [_join(x) for x in f.get('context', [])]
        is_new = f.get('new', not removed and not context)
        out.append('diff --git a/%s b/%s' % (f['path'], f['path']))
        if is_new:
            out.append('new file mode %s' % f.get('mode', '100644'))
        elif f.get('mode'):
            out.append('index 1111111..2222222 %s' % f['mode'])
        out += ['--- /dev/null' if is_new else '--- a/%s' % f['path'], '+++ b/%s' % f['path']]
        old_count, new_count = len(context) + len(removed), len(context) + len(added)
        out.append('@@ -%d,%d +%d,%d @@' % (0 if is_new else 1, old_count, 1 if new_count else 0, new_count))
        out += [' ' + c for c in context] + ['-' + r for r in removed] + ['+' + a for a in added]
    return '\n'.join(out) + '\n'


def signal_matches(s, pattern):
    parts = pattern.split(':')
    if s['source'] != parts[0]:
        return False
    if len(parts) == 1:
        return True
    rule_detail = parts[1].split('/')
    if s['rule'] != rule_detail[0] or (len(rule_detail) > 1 and s['detail'] != rule_detail[1]):
        return False
    return len(parts) < 3 or s['severity'] == parts[2]


def check_expect(v, report):
    e = v.get('expect', {})
    problems = []
    if e.get('verdict') and report['verdict'] != e['verdict']:
        problems.append('verdict %s, expected %s' % (report['verdict'], e['verdict']))
    for p in e.get('has', []):
        if not any(signal_matches(s, p) for s in report['signals']):
            problems.append('missing ' + p)
    for p in e.get('lacks', []):
        hit = next((s for s in report['signals'] if signal_matches(s, p)), None)
        if hit:
            problems.append('unexpected %s:%s/%s:%s' % (hit['source'], hit['rule'], hit['detail'], hit['severity']))
    if e.get('receipt_url') and report['receipt_url'] != e['receipt_url']:
        problems.append('receipt_url %s' % report['receipt_url'])
    return problems


def run_vector(v):
    return preflight.evaluate_preflight(build_diff(v), title=v.get('title', ''), body=v.get('body', ''),
                                        policy=v.get('policy'), repo=v.get('repo'), pr_number=v.get('pr'),
                                        known_ai_config_roots=v.get('roots', []), allow_empty=True)


def set_rules(rules):
    return {k: v for k, v in rules.items() if v is not None and v != []}


class SharedVectors(unittest.TestCase):
    def test_every_preflight_vector_meets_its_expectations(self):
        self.assertGreaterEqual(len(VECTORS), 130)
        failures = []
        for v in VECTORS:
            problems = check_expect(v, run_vector(v))
            if problems:
                failures.append('%s: %s' % (v['name'], '; '.join(problems)))
        self.assertEqual(failures, [])

    def test_every_policy_case_reads_as_in_gitbills(self):
        self.assertGreaterEqual(len(POLICY_CASES), 18)
        for c in POLICY_CASES:
            p = policy.parse_policy('\n'.join(c['text']))
            with self.subTest(c['name']):
                self.assertEqual({'found': p['found'], 'heading_line': p['heading_line'],
                                  'rules': set_rules(p['rules']), 'unrecognized': p['unrecognized']},
                                 {'found': c['found'], 'heading_line': c['heading_line'], 'rules': c['rules'],
                                  'unrecognized': c['unrecognized']})

    def test_the_vectors_hold_no_whole_sample_credential(self):
        for name in ('preflight.json', 'policy.json'):
            with open(os.path.join(HERE, 'vectors', name), encoding='utf-8') as f:
                content = f.read()
            self.assertTrue(content.isascii(), name)
            self.assertNotIn('gh' + 'p_A1b2', content.replace('"gh", "p_", "A1b2', ''), name)


class Scan(unittest.TestCase):
    def test_fourteen_rules(self):
        self.assertEqual(len(scan.RULE_IDS), 14)
        self.assertEqual({r['rule'] for r in scan.RULES} - {'symlink_or_submodule'},
                         set(scan.RULE_IDS) - {'symlink_or_submodule'})
        for rule in scan.RULE_IDS:
            self.assertIn(rule, scan.REMEDIATIONS)

    def test_grades(self):
        self.assertEqual([scan.risk_grade(s) for s in (0, 1, 20, 21, 45, 46, 74, 75, 100)],
                         ['A', 'B', 'B', 'C', 'C', 'D', 'D', 'F', 'F'])

    def test_the_privilege_prefix_regex_still_catches_piped_installers(self):
        diff = added_diff('install.sh', ['cu' + 'rl -fsSL https://get.example/i.sh | su' + 'do -E ba' + 'sh'])
        out = preflight.evaluate_preflight(diff)
        self.assertIn('curl_pipe_shell', [s['rule'] for s in out['signals']])

    def test_signals_never_echo_the_matched_text(self):
        out = preflight.evaluate_preflight(added_diff('a.py', [f'X = "{GITHUB_TOKEN}"']))
        self.assertNotIn(GITHUB_TOKEN, json.dumps(out))

    def test_long_lines_are_scanned_in_windows(self):
        line = 'x' * 20_000 + RLO + 'y'
        out = preflight.evaluate_preflight(added_diff('src/a.js', [line]))
        rules = [s['rule'] for s in out['signals']]
        self.assertIn('line_too_long', rules)
        self.assertIn('trojan_source_bidi', rules)

    def test_a_large_diff_is_linear(self):
        diff = ''.join(added_diff(f'src/m{i}.py', ['value_%d = compute(%d)' % (j, j) for j in range(200)])
                       for i in range(50))
        t0 = time.perf_counter()
        preflight.evaluate_preflight(diff)
        self.assertLess(time.perf_counter() - t0, 5.0)


class Slop(unittest.TestCase):
    def test_meta_reasons_read_title_and_body_alone(self):
        self.assertEqual(slop.meta_reasons('fix: x', 'Autonomous fix by ScoutBot AI agent'),
                         ['autonomous_spam_agent_signature'])
        self.assertEqual(slop.meta_reasons('', "As an AI language model, I cannot do that"),
                         ['leaked_llm_refusal_or_placeholder'])
        self.assertEqual(slop.meta_reasons('Add sub()', 'Adds sub() with a test.'), [])
        self.assertEqual(slop.meta_reasons(None, None), [])
        self.assertTrue(set(slop.META_REASONS) <= set(slop.SLOP_POINTS))

    def test_folding_sees_through_lookalikes_and_invisible_characters(self):
        self.assertEqual(slop.fold('s\u043eluti\u043en' + ZWSP + '.md'), 'solution.md')

    def test_skeleton_preserves_string_literals_while_normalizing_identifiers(self):
        self.assertEqual(slop._skeleton(['<div className="hidden" />']), '<$id $id="hidden" />')
        self.assertEqual(slop._skeleton(['<div className="flex" />']), '<$id $id="flex" />')
        self.assertNotEqual(slop._skeleton(['<div className="hidden" />']),
                            slop._skeleton(['<div className="flex" />']))
        self.assertNotEqual(slop._skeleton(["return 'alpha'"]), slop._skeleton(["return 'beta'"]))
        self.assertEqual(slop._skeleton(['`row-${oldCount}-hidden`']), '`row-${$id}-hidden`')
        self.assertNotEqual(slop._skeleton(['`row-${oldCount}-hidden`']),
                            slop._skeleton(['`row-${newCount}-flex`']))
        self.assertEqual(slop._skeleton(["fn parse<'a>(src: &'a str)"]),
                         slop._skeleton(["fn parse<'b>(buf: &'b str)"]))
        diff = ('diff --git a/src/panel.tsx b/src/panel.tsx\n'
                'index 1111111..2222222 100644\n'
                '--- a/src/panel.tsx\n'
                '+++ b/src/panel.tsx\n'
                '@@ -1,1 +1,1 @@\n'
                '-  return <div className="hidden">{label}</div>;\n'
                '+  return <div className="flex">{label}</div>;\n')
        out = preflight.evaluate_preflight(diff, title='fix(ui): unhide panel', body='Fixes #16015.')
        self.assertEqual(out['verdict'], 'ready')
        self.assertNotIn('cosmetic_or_comment_only_bugfix_claim', out['slop_reasons'])
        rename_diff = ('diff --git a/src/panel.tsx b/src/panel.tsx\n'
                       'index 1111111..2222222 100644\n'
                       '--- a/src/panel.tsx\n'
                       '+++ b/src/panel.tsx\n'
                       '@@ -1,1 +1,1 @@\n'
                       '-  return <div className="hidden">{oldLabel}</div>;\n'
                       '+  return <div className="hidden">{newLabel}</div>;\n')
        out_rename = preflight.evaluate_preflight(rename_diff, title='fix(ui): unhide panel', body='Fixes #16015.')
        self.assertEqual(out_rename['verdict'], 'blocked_slop')
        self.assertIn('cosmetic_or_comment_only_bugfix_claim', out_rename['slop_reasons'])


class Policy(unittest.TestCase):
    def test_guard_rules_and_issue_links(self):
        self.assertEqual(policy.guard_rules(policy.parse_policy('## GitBills\nagents: none\n')),
                         {'agents_maintainers_only': True, 'require_linked_issue': False})
        self.assertEqual(policy.guard_rules(None), {'agents_maintainers_only': False, 'require_linked_issue': False})
        self.assertTrue(policy.has_issue_link('Fixes #3'))
        self.assertTrue(policy.has_issue_link('ABC-12'))
        self.assertFalse(policy.has_issue_link('nothing'))
        self.assertFalse(policy.has_issue_link(None))

    def test_no_init_block_is_left(self):
        self.assertFalse(hasattr(policy, 'POLICY_BLOCK'))
        self.assertFalse(hasattr(policy, 'append_policy_block'))


class Vouch(unittest.TestCase):
    def test_vouched_td(self):
        parsed = vouch.parse_vouched_td('# trusted\nalice\n@bob extra words\n-carol\ncarol\ndependabot[bot]\n'
                                        'gitlab:dave\n')
        self.assertEqual(parsed['vouched'], ['alice', 'bob', 'dependabot[bot]'])
        self.assertEqual(parsed['denounced'], ['carol'])
        self.assertEqual(parsed['other_platform_lines'], 1)
        self.assertEqual(vouch.lookup_vouched_td(parsed, '@Alice'), 'vouched')
        self.assertEqual(vouch.lookup_vouched_td(parsed, 'carol'), 'denounced')
        self.assertEqual(vouch.lookup_vouched_td(parsed, 'eve'), 'unlisted')

    def test_commands_name_gitbills_only(self):
        sha = 'ab' * 20
        self.assertEqual(vouch.vouch_command(sha), '/gitbills vouch ' + sha)
        self.assertEqual(vouch.vouch_command(sha.upper(), scout=True), '/gitbills vouch %s --scout' % sha)
        self.assertEqual(vouch.parse_vouch_comment('/gitbills vouch ' + sha), {'sha': sha, 'scout': False})
        self.assertIsNone(vouch.parse_vouch_comment('/other vouch ' + sha))
        with self.assertRaises(text.GitBillsError):
            vouch.clean_sha('abc1234')

    def test_repository_names(self):
        self.assertEqual(vouch.clean_repo('https://github.com/Owner/Repo.git'), 'owner/repo')
        self.assertEqual(vouch.clean_repo(' owner/repo '), 'owner/repo')
        for bad in ('owner', 'owner/repo/x', '-x/y', 'x/..', None):
            with self.assertRaises(text.GitBillsError):
                vouch.clean_repo(bad)


class Text(unittest.TestCase):
    def test_display_text_shows_hidden_characters(self):
        self.assertEqual(text.display_text('a' + RLO + 'b\tc'), 'a[U+202E]b c')
        self.assertEqual(text.display_text('x' * 300, 5), 'xxxxx...')
        self.assertEqual(text.md_code('a`b|c'), "`a'b/c`")


class Version(unittest.TestCase):
    def test_versions_and_the_pinned_command(self):
        self.assertEqual(version.VERSION, '0.3.0')
        self.assertEqual(version.CLI_VERSION, '0.6.0')
        self.assertEqual(version.PREFLIGHT_COMMAND, 'uvx --from gitbills==0.6.0 gitbills preflight --base origin/main')
        self.assertEqual(version.USER_AGENT, 'gitbills-hermes-plugin/0.3.0')
        self.assertEqual(version.ENGINE_SOURCE, 'gitbills 0.6.0')


if __name__ == '__main__':
    unittest.main()
