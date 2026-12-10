"""plugin.yaml: name gitbills, version 0.9.0, requires_hermes >=0.22.7, the eleven tools in the order register() adds
them, one pre_tool_call hook, no middleware, no environment variables (no credentials of any kind), and the
preflight_guard setting as Hermes's config_schema reads it (type boolean, default true). Read with the standard
library: no YAML parser is a dependency."""
import os
import re
import unittest

from helpers import ROOT, Ctx, plugin, tools, version


def read(rel):
    with open(os.path.join(ROOT, *rel.split('/')), encoding='utf-8') as f:
        return f.read()


class Manifest(unittest.TestCase):
    def setUp(self):
        self.yaml = read('plugin.yaml')

    def scalar(self, key):
        m = re.search(rf'^{key}: (.+)$', self.yaml, re.M)
        return m.group(1) if m else None

    def block(self, key):
        """The '  - item' lines right under `key:` (a top-level list), or the inline list `key: [...]`."""
        m = re.search(rf'^{key}:\n((?:  - .*\n)+)', self.yaml, re.M)
        if m:
            return [line[4:].strip() for line in m.group(1).splitlines()]
        m = re.search(rf'^{key}: \[(.*)\]$', self.yaml, re.M)
        return [x.strip() for x in m.group(1).split(',') if x.strip()] if m else None

    def test_identity(self):
        self.assertEqual(self.scalar('name'), 'gitbills')
        self.assertEqual(self.scalar('version'), '0.9.0')
        self.assertEqual(self.scalar('version'), version.VERSION)
        self.assertEqual(self.scalar('requires_hermes'), '">=0.22.7"')
        self.assertEqual(self.scalar('license'), 'MIT')
        self.assertEqual(self.scalar('homepage'), 'https://gitbills.com')
        self.assertIsNone(self.scalar('manifest_version'), 'v1: provides_middleware is not a loader field, so v2 would '
                                                          'log it as unknown')

    def test_tools_hooks_middleware_and_environment(self):
        self.assertEqual(self.block('provides_tools'), ['gitbills_preflight', 'gitbills_policy', 'gitbills_triage',
                                                        'gitbills_standing', 'gitbills_verify_bill', 'gitbills_clear',
                                                        'gitbills_work_feed', 'gitbills_par_scorecard',
                                                        'gitbills_observatory', 'gitbills_houses',
                                                        'gitbills_peer_reviews', 'gitbills_post_bounty',
                                                        'gitbills_verify_observation', 'gitbills_submit_work_proof'])
        self.assertEqual(self.block('provides_tools'), list(tools.TOOL_NAMES))
        self.assertEqual(self.block('provides_hooks'), ['pre_tool_call'])
        self.assertEqual(self.block('provides_middleware'), [])
        self.assertEqual(self.block('requires_env'), [])
        self.assertNotRegex(self.yaml, r'(?m)^(optional_env|oauth|requires_auth|python_dependencies|pip_dependencies):')

    def test_the_manifest_matches_what_register_adds(self):
        ctx = Ctx()
        plugin.register(ctx)
        self.assertEqual(list(ctx.tools), self.block('provides_tools'))
        self.assertEqual(list(ctx.hooks), self.block('provides_hooks'))

    def test_config_schema_declares_the_guard_setting(self):
        self.assertIn('config_schema:\n  preflight_guard:\n    type: boolean\n    default: true\n'
                      '    description: "Before a shell call runs `gh pr create` or `gh pr new`, check the pull '
                      'request offline and block it on leaked credentials, Trojan Source bidi characters, new '
                      'symbolic links, .env or AI scratch files, or explicit AGENTS.md policy violations"\n', self.yaml)
        keys = re.findall(r'^  ([a-z_.]+):$', self.yaml.split('config_schema:')[1], re.M)
        self.assertEqual(keys, ['preflight_guard'], 'one setting, and no secret')
        self.assertEqual(plugin.SETTING, 'preflight_guard')

    def test_the_description_names_what_uses_the_network(self):
        description = re.sub(r'\s+', ' ', self.yaml.split('description: >-')[1].split('author:')[0])
        for phrase in ('no credentials', 'gh pr create', 'offline', 'preflight_guard', 'api.github.com',
                       'gitbills.com'):
            self.assertIn(phrase, description)

    def test_the_tool_schemas_are_closed_objects_with_descriptions(self):
        for schema in tools.SCHEMAS:
            params = schema['parameters']
            self.assertEqual(params['type'], 'object', schema['name'])
            self.assertIs(params['additionalProperties'], False, schema['name'])
            self.assertGreater(len(schema['description']), 200, schema['name'])
            self.assertTrue(schema['description'].isascii(), schema['name'])
            for name, prop in params['properties'].items():
                self.assertIn(prop['type'], ('string', 'integer', 'boolean'), name)
                self.assertTrue(prop['description'].isascii() and len(prop['description']) <= 120, name)
            for required in params.get('required', []):
                self.assertIn(required, params['properties'])
        self.assertEqual(tools.TRIAGE_SCHEMA['parameters']['required'], ['repo'])
        self.assertEqual(tools.STANDING_SCHEMA['parameters']['required'], ['login'])
        self.assertEqual(tools.VERIFY_BILL_SCHEMA['parameters']['required'], ['bill'])

    def test_the_package_version_matches(self):
        self.assertEqual(plugin.__version__, '0.9.0')


class License(unittest.TestCase):
    def test_mit(self):
        text = read('LICENSE')
        self.assertTrue(text.startswith('MIT License'))
        self.assertIn('Permission is hereby granted, free of charge', text)


if __name__ == '__main__':
    unittest.main()
