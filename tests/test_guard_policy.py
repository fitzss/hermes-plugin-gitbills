"""The guard reads AGENTS.md with gb_core.policy, the reader of `gitbills preflight`: the first level-2 or level-3
heading named `Pull requests from agents`, `Agent pull requests`, `GitBills` or `GitBills policy`, in both dialects
(gitbills's `- Issue link: required`, `agents: none` ... and gitbills.com's `require_linked_issue: true`,
`agents: maintainers_only` ...). It enforces agents maintainers_only and a required linked issue."""
import os
import time
import unittest

from helpers import GIT, RepoCase, guard

HEADINGS = ('## Pull requests from agents', '## Agent pull requests', '## GitBills', '## GitBills policy',
            '### GitBills policy', '## gitbills', '## GITBILLS POLICY:', '## Agent pull requests ##',
            '## Pull requests from AI agents', '## AI agent pull requests', '## Pull request from agents')
MAINTAINERS_ONLY = ('agents: maintainers_only', '- agents: none', '* Agents: closed', '- agents: no',
                    '- agents: false', 'agents: disallow', '- **agents**: forbidden', '- agents: Maintainers only.',
                    "agents: 'maintainers_only'  # strict", '- Agent PRs: none', '- AI PRs: closed')
LINKED = ('require_linked_issue: true', '- require-linked-issue: yes', '- Issue link: required',
          '- Linked issue: must', '* issue_link: always', 'require_linked_issue: "true"')


class AgentsPolicy(unittest.TestCase):
    def test_all_four_gitbills_headings_and_their_variants_open_the_section(self):
        for heading in HEADINGS:
            with self.subTest(heading=heading):
                got = guard.parse_pr_policy(f'# Title\n\n{heading}\n\n- agents: maintainers_only\n')
                self.assertEqual(got['agents'], 'maintainers_only')
                self.assertTrue(got['enforced']['agents_maintainers_only'])

    def test_both_dialects_say_maintainers_only(self):
        for line in MAINTAINERS_ONLY:
            with self.subTest(line=line):
                got = guard.parse_pr_policy(f'## GitBills\n{line}\n')
                self.assertTrue(got['enforced']['agents_maintainers_only'], got)

    def test_both_dialects_require_a_linked_issue(self):
        for line in LINKED:
            with self.subTest(line=line):
                got = guard.parse_pr_policy(f'## Pull requests from agents\n{line}\n')
                self.assertIs(got['require_linked_issue'], True)
                self.assertTrue(got['enforced']['require_linked_issue'])
        for line in ('require_linked_issue: false', '- Issue link: optional', '- linked issue: no'):
            got = guard.parse_pr_policy(f'## GitBills\n{line}\n')
            self.assertIs(got['require_linked_issue'], False, line)

    def test_the_guard_enforces_a_linked_issue_only_when_the_line_says_so_outright(self):
        """gitbills reads `Issue link: recommended, depending on scope` as required (the word `on`); the guard, which
        blocks a command, holds the rule only for a value that starts by requiring it."""
        for line in ('- Issue link: recommended, depending on scope', '- linked issue: nice to have, if one exists',
                     '- Issue link: when there is one (yes for bug fixes)'):
            with self.subTest(line=line):
                got = guard.parse_pr_policy(f'## GitBills\n{line}\n')
                self.assertFalse(got['enforced']['require_linked_issue'])
        for line in ('- Issue link: Required for every change', '- issue_link: yes (bug fixes)',
                     '- Linked issue: **must**', 'require_linked_issue: "true"', '- issue link: on'):
            with self.subTest(line=line):
                self.assertTrue(guard.parse_pr_policy(f'## GitBills\n{line}\n')['enforced']['require_linked_issue'])

    def test_other_agent_values_are_read_and_enforce_nothing(self):
        for value, want in (('welcome', 'allowed'), ('allowed_with_preflight', 'allowed_with_preflight'),
                            ('vouch_required', 'vouched_only'), ('open', 'allowed'), ('yes', 'allowed')):
            got = guard.parse_pr_policy(f'## GitBills\nagents: {value}\n')
            self.assertEqual(got['agents'], want, value)
            self.assertFalse(got['enforced']['agents_maintainers_only'])

    def test_explicit_rules_are_read(self):
        text = ('# Contributing\n\nBe kind.\n\n## Pull requests from agents\n\n- agents: maintainers_only  # strict\n'
                '- require-linked-issue: yes\n\n## Other\nagents: welcome\n')
        got = guard.parse_pr_policy(text)
        self.assertEqual((got['agents'], got['require_linked_issue']), ('maintainers_only', True))
        text = '### GitBills policy\nrequire_linked_issue: "true"\nagents: allowed_with_preflight\n'
        got = guard.parse_pr_policy(text)
        self.assertEqual((got['agents'], got['require_linked_issue']), ('allowed_with_preflight', True))

    def test_fences_comments_other_sections_levels_and_unknown_values_state_nothing(self):
        for text in ('## Pull requests from agents\n```\nagents: maintainers_only\nrequire_linked_issue: true\n```\n',
                     '## Pull requests from agents\n<!-- agents: maintainers_only\nrequire_linked_issue: true -->\n',
                     '## Pull requests from agents\n<!-- agents: maintainers_only -->\n',
                     '## Contributing\nagents: maintainers_only\nrequire_linked_issue: true\n',
                     '## Pull requests from agents\nagents: nobody\nrequire_linked_issue: maybe\n',
                     '# Pull requests from agents\nagents: maintainers_only\n',
                     '#### GitBills\nagents: maintainers_only\n',
                     '## Pull requests from agents\n    agents: maintainers_only\n',
                     '## Pull requests from agents and humans\nagents: maintainers_only\n', '', None, 7):
            with self.subTest(text=text):
                got = guard.parse_pr_policy(text)
                self.assertIsNone(got['agents'])
                self.assertFalse(got['require_linked_issue'])
                self.assertEqual(got['enforced'], {'agents_maintainers_only': False, 'require_linked_issue': False})

    def test_the_section_ends_at_the_next_heading_of_its_level(self):
        text = '## GitBills\n- issue link: required\n### Notes\nagents: none\n## Other\nagents: closed\n'
        got = guard.parse_pr_policy(text)
        self.assertTrue(got['require_linked_issue'])
        self.assertEqual(got['agents'], 'maintainers_only', 'a ### heading inside the section stays in it')
        got = guard.parse_pr_policy('## GitBills\n- issue link: required\n## Other\nagents: closed\n')
        self.assertIsNone(got['agents'])

    def test_issue_references_both_readers_accept(self):
        for t in ('Fixes #12', 'see owner/repo#12', 'https://github.com/o/r/issues/12', 'GH-12', 'Closes JIRA-123',
                  '(#7)', 'http://github.com/o/r/issues/1'):
            self.assertTrue(guard._names_issue(t), t)
        for t in ('no issue', 'color: #fff', 'C#9 is nice', '&#12;'):
            self.assertFalse(guard._names_issue(t), t)

    def test_hostile_policy_text_costs_linear_time(self):
        run = ' ' * 200_000
        for text in (f'## Pull requests from agents{run}x\nagents{run}x\nagents: welcome{run}x\n', f'## x{run}y ##\n',
                     '## GitBills\n' + ('- agents: ' + 'a' * 100 + '\n') * 2000, '<!--' * 50_000,
                     '## GitBills\n' + '```\n' * 50_000):
            t0 = time.perf_counter()
            guard.parse_pr_policy(text)
            self.assertLess(time.perf_counter() - t0, 1.0, text[:40])


@unittest.skipUnless(GIT, 'needs git on PATH')
class PolicyInCheckouts(RepoCase):
    def test_require_linked_issue_in_either_dialect(self):
        for policy_text in ('# Agents\n\n## Pull requests from agents\n\n- agents: allowed_with_preflight\n'
                            '- require_linked_issue: true\n', '## GitBills policy\n- Issue link: required\n'):
            with self.subTest(policy=policy_text):
                self.write('AGENTS.md', policy_text)
                self.write('src/app.py', 'x = 1\n')
                self.commit('policy')
                message = self.gate('gh pr create --title "Add x" --body "Adds x."')['message']
                self.assertIn('`require_linked_issue: true`', message)
                for command in ('gh pr create --title "Add x" --body "Fixes #12"',
                                'gh pr create --title "Add x (#12)" --body ok',
                                'gh pr create --title t --body "See https://github.com/o/r/issues/12"',
                                'gh pr create --title t --body "Part of PROJ-12"', 'gh pr create --fill',
                                'gh pr create --title t --body "$(cat notes.md)"', 'gh pr create --web',
                                'gh pr create --title t --editor'):
                    self.assertIsNone(self.gate(command), command)

    def test_loose_wording_never_blocks_but_preflight_still_reports_it(self):
        self.write('AGENTS.md', '## Pull requests from agents\n- Issue link: recommended, depending on scope\n')
        self.commit('policy')
        self.git('update-ref', 'refs/remotes/origin/main', self.git('rev-parse', 'HEAD'))   # the base holds it
        self.write('src/app.py', 'x = 1\n')
        self.commit('app')
        self.assertIsNone(self.gate('gh pr create --title "Tidy the README" --body "Small wording fix."'))
        from helpers import tools
        out = tools.run('gitbills_preflight', {'cwd': self.repo, 'base': 'origin/main', 'title': 'Tidy',
                                               'body': 'Small wording fix.'})
        self.assertIn('issue_link_missing', out['policy']['violations'], 'the preflight reads it as gitbills does')

    def test_maintainers_only_in_either_dialect_and_heading(self):
        for policy_text in ('## Agent pull requests\nagents: maintainers_only\n', '## GitBills\n- Agents: none\n',
                            '### GitBills policy\n- agents: closed (we review by hand)\n'):
            with self.subTest(policy=policy_text):
                self.write('AGENTS.md', policy_text)
                self.commit('policy')
                self.assertIn('`agents: maintainers_only`', self.gate('gh pr create --fill')['message'])

    def test_a_github_folder_policy_counts_when_the_root_has_none(self):
        self.write('.github/AGENTS.md', '## GitBills\nagents: maintainers_only\n')
        self.commit('policy')
        self.assertIn('maintainers_only', self.gate('gh pr create --fill')['message'])

    def test_a_policy_that_allows_agents_blocks_nothing(self):
        self.write('AGENTS.md', '## GitBills\n- agents: welcome\n- Max lines changed: 1\n- Tests: required\n')
        self.write('src/app.py', 'a = 1\nb = 2\n')
        self.commit('policy')
        self.assertIsNone(self.gate('gh pr create --fill'), 'the guard enforces only its two rules')

    def test_an_agents_md_over_256_kb_states_nothing(self):
        self.write('AGENTS.md',
                   '## Pull requests from agents\nagents: maintainers_only\n' + 'x' * guard.MAX_AGENTS_MD_BYTES)
        self.commit('big policy')
        with self.assertLogs(guard._log, 'WARNING') as logs:
            self.assertIsNone(self.gate('gh pr create --fill'))
        self.assertIn('could not be checked whole', logs.output[0], 'a diff longer than a read is logged, not blocked')

    def test_an_agents_md_that_is_a_link_states_nothing(self):
        self.write('policy.md', '## Pull requests from agents\nagents: maintainers_only\n')
        with open(os.path.join(self.repo, 'policy.md'), encoding='utf-8') as f:
            self.assertEqual(guard.parse_pr_policy(f.read())['agents'], 'maintainers_only', 'the policy itself is read')
        try:
            os.symlink('policy.md', os.path.join(self.repo, 'AGENTS.md'))
        except (OSError, NotImplementedError):
            self.skipTest('this system cannot make a symbolic link')
        self.assertIsNone(guard._agents_md(self.repo))

    def test_f5_agents_md_reads_the_body_the_command_writes(self):
        self.write('AGENTS.md', '## Pull requests from agents\nrequire_linked_issue: true\n')
        self.commit('policy')
        for command in ("cat > pr.md <<'EOF'\nFixes #12\nEOF\ngh pr create --title \"Add x\" --body-file pr.md",
                        "gh pr create --title \"Add x\" --body-file - <<'EOF'\nFixes #12\nEOF\n",
                        'gh pr create --title "Add x" --body-file missing.md',
                        'make-body | gh pr create --title "Add x" --body-file -'):
            with self.subTest(command=command):
                self.assertIsNone(self.gate(command), 'a body it reads, or one it cannot read, is no missing link')
        out = self.gate("cat > pr.md <<'EOF'\nAdds x.\nEOF\ngh pr create --title \"Add x\" --body-file pr.md")
        self.assertIn('`require_linked_issue: true`', out['message'])


if __name__ == '__main__':
    unittest.main()
