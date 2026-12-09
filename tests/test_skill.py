"""skills/gitbills/SKILL.md: a valid Hermes skill (frontmatter, a description of at most 60 characters, the usual
headings), the pinned `uvx --from gitbills==0.7.0` command and never an unpinned one, the plugin's own tool first, and
pull request text never inside double quotes (red-team F11)."""
import os
import re
import unittest

from helpers import ROOT, PREFLIGHT_COMMAND

SKILL = os.path.join(ROOT, 'skills', 'gitbills', 'SKILL.md')


def read():
    with open(SKILL, encoding='utf-8') as f:
        return f.read()


class Skill(unittest.TestCase):
    def setUp(self):
        self.text = read()
        front, self.body = self.text.split('---\n', 2)[1:]
        self.fields = dict(line.split(': ', 1) for line in front.splitlines()
                           if ': ' in line and not line.startswith(' '))

    def test_frontmatter(self):
        self.assertTrue(self.text.startswith('---\n'))
        self.assertEqual(self.fields['name'], 'gitbills')
        self.assertEqual(self.fields['version'], '0.8.0')
        description = self.fields['description'].strip('"')
        self.assertLessEqual(len(description), 60)
        self.assertTrue(description.endswith('.'))
        self.assertEqual(self.fields['license'], 'MIT')
        self.assertEqual(self.fields['platforms'], '[linux, macos, windows]')
        self.assertIn('    homepage: https://gitbills.com', self.text)

    def test_headings(self):
        heads = [line for line in self.body.splitlines() if line.startswith('#')]
        self.assertEqual(heads, ['# GitBills Skill', '## When to Use', '## Prerequisites', '## How to Run',
                                 '## Quick Reference', '## Procedure', '## Pitfalls', '## Verification'])

    def test_the_command_is_pinned_and_the_tool_comes_first(self):
        self.assertIn('uvx --from gitbills==0.7.0 gitbills preflight --base origin/main', self.body)
        self.assertEqual(PREFLIGHT_COMMAND, 'uvx --from gitbills==0.7.0 gitbills preflight --base origin/main')
        self.assertLess(self.body.index('gitbills_preflight'), self.body.index('uvx --from'))
        for unpinned in ('npx gitbills', 'npx --yes gitbills', 'pip install', 'uvx gitbills', 'github:fitzss/gitbills',
                         'gitbills@latest', 'uvx --from gitbills ', 'gitbills>=', 'npm install'):
            self.assertNotIn(unpinned, self.body)
        self.assertEqual(set(re.findall(r'gitbills==([0-9.]+)', self.text)), {'0.7.0'})

    def test_the_skill_never_puts_pr_text_in_double_quotes(self):
        for bad in ('--title "', '"TITLE"', '"BODY"', '--body "BODY'):
            self.assertNotIn(bad, self.text)
        self.assertIn("--title 'TITLE'", self.text)
        self.assertIn("--body \"$(cat <<'GITBILLS_BODY'", self.text)
        self.assertIn("--body-file - <<'GITBILLS_BODY'", self.text)

    def test_it_names_both_policy_dialects_and_the_setting(self):
        for phrase in ('`Pull requests from agents`', '`Agent pull requests`', '`GitBills`', '`GitBills policy`',
                       '`agents: maintainers_only`', '`require_linked_issue: true`', '`Issue link: required`',
                       '`preflight_guard`', '**GitBills preflight:**'):
            self.assertIn(phrase, self.body)

    def test_it_never_tells_the_agent_to_get_around_a_block(self):
        low = self.body.lower()
        self.assertIn('never get around a block', low)
        self.assertNotIn('--no-verify', low)
        self.assertNotIn('preflight_guard: false', low)

    def test_it_documents_peer_reviews_and_remote_mcp_discovery(self):
        for phrase in ('gitbills_peer_reviews', 'gitbills-review-request/1', 'gitbills-review/1',
                       'https://gitbills.com/mcp', 'https://gitbills.com/.well-known/agent.json'):
            self.assertIn(phrase, self.body)


if __name__ == '__main__':
    unittest.main()
