"""Tests for the 14th Hermes tool gitbills_submit_work_proof."""
import io
import json
import unittest

from helpers import remote, tools


class _Resp:
    def __init__(self, status, body, headers=None):
        self.status = status
        self._buf = io.BytesIO(body if isinstance(body, bytes) else body.encode('utf-8'))
        self.headers = headers or {}

    def read(self, n=-1):
        return self._buf.read(n)

    def read1(self, n=-1):
        return self._buf.read(n)

    def close(self):
        self._buf.close()


class _FakeOpener:
    def __init__(self, fn):
        self.fn = fn
        self.calls = []

    def open(self, req, timeout=None):
        self.calls.append((req.get_method(), req.full_url, req.data))
        return self.fn(req)


class SubmitWorkProofTests(unittest.TestCase):
    def tearDown(self):
        remote.DEFAULT_OPENER = None

    def test_validation_rejects_bad_inputs_with_zero_network_calls(self):
        def boom(req):
            raise AssertionError('network must not be called')

        remote.DEFAULT_OPENER = _FakeOpener(boom)
        bad_cases = [
            {'pr_url': 'https://gitlab.com/a/b/pull/1', 'contributor_login': 'alice'},
            {'pr_url': 'https://github.com/a/b/issues/1', 'contributor_login': 'alice'},
            {'pr_url': 'a/b#0', 'contributor_login': 'alice'},
            {'pr_url': 'a/b#1', 'contributor_login': '-bad-login'},
            {'pr_url': 'a/b#1', 'contributor_login': 'bad--login'},
            {'pr_url': 'a/b#1', 'contributor_login': 'alice', 'bill_id': 'gbw_short'},
            {'pr_url': 'a/b#1', 'contributor_login': 'alice', 'bill_id': 'gbw_' + 'G' * 16},
            {'pr_url': 'a/b#1', 'contributor_login': 'alice', 'observation_id': 'obs_12345678'},
            {'pr_url': 'a/b#1', 'contributor_login': 'alice', 'commit_sha': 'abc123'},
            {'pr_url': 'a/b#1', 'contributor_login': 'alice', 'commit_sha': 'A' * 40},
            {'pr_url': 'a/b#1', 'contributor_login': 'alice', 'summary': 'bad\x07summary'},
            {'pr_url': 'a/b#1', 'contributor_login': 'alice', 'origin': 'http://evil.example.com'},
            {'pr_url': 'a/b#1', 'contributor_login': 'alice', 'origin': 'https://user:pass@gitbills.com'},
            {'pr_url': 'a/b#1', 'contributor_login': 'alice', 'origin': 'https://gitbills.com/extra'},
            {'pr_url': 'a/b#1', 'contributor_login': 'alice', 'dry_run': 'yes'},
        ]
        for args in bad_cases:
            res = tools.run('gitbills_submit_work_proof', args)
            self.assertFalse(res['ok'], args)
            self.assertEqual(res['error']['code'], 'bad_arguments', args)
        self.assertEqual(len(remote.DEFAULT_OPENER.calls), 0)

    def test_dry_run_preview_makes_zero_network_calls(self):
        def boom(req):
            raise AssertionError('network must not be called in dry_run')

        remote.DEFAULT_OPENER = _FakeOpener(boom)
        res = tools.run('gitbills_submit_work_proof', {
            'pr_url': 'fitzss/gitbills#42',
            'contributor_login': 'foredstudio',
            'bill_id': 'gbw_2fe06bc07c88e968',
            'observation_id': 'gbo_abcdef1234567890',
            'commit_sha': 'a' * 40,
            'summary': 'Add badge CLI and MCP tool',
            'origin': 'http://127.0.0.1:8787',
            'dry_run': True,
        })
        self.assertTrue(res['ok'], res)
        self.assertTrue(res['dry_run'])
        self.assertEqual(res['status'], 'dry_run')
        self.assertEqual(res['endpoint'], 'http://127.0.0.1:8787/pilot/v1/gitbills/work/submit')
        self.assertEqual(res['payload']['pr_url'], 'https://github.com/fitzss/gitbills/pull/42')
        self.assertEqual(res['passport_url'], 'http://127.0.0.1:8787/foredstudio')
        self.assertEqual(len(remote.DEFAULT_OPENER.calls), 0)

    def test_mocked_post_proven_and_proof_pending(self):
        def handler(req):
            body = json.loads(req.data.decode('utf-8'))
            if body.get('observation_id'):
                return _Resp(201, json.dumps({
                    'claim_id': 'gbc_1111222233334444',
                    'status': 'proven',
                    'tx_url': 'https://gitbills.com/tx/abc123',
                    'upstream_pr_markdown': '[![GitBills Verified Work](https://gitbills.com/badge/work/gbw_2fe06bc07c88e968.svg)](https://gitbills.com/work)',
                    'passport_url': 'https://gitbills.com/foredstudio',
                }))
            return _Resp(200, json.dumps({
                'claim_id': 'gbc_5555666677778888',
                'status': 'proof_pending',
                'tx_url': 'https://gitbills.com/tx/def456',
                'upstream_pr_markdown': 'Pending proof',
                'passport_url': 'https://gitbills.com/foredstudio',
            }))

        opener = _FakeOpener(handler)
        remote.DEFAULT_OPENER = opener

        r1 = tools.run('gitbills_submit_work_proof', {
            'pr_url': 'https://github.com/fitzss/hermes-plugin-gitbills/pull/6',
            'contributor_login': 'foredstudio',
            'bill_id': 'gbw_2fe06bc07c88e968',
            'observation_id': 'gbo_1234567890abcdef',
            'commit_sha': 'b' * 40,
            'summary': 'Verified proof',
        })
        self.assertTrue(r1['ok'], r1)
        self.assertFalse(r1['dry_run'])
        self.assertEqual(r1['claim_id'], 'gbc_1111222233334444')
        self.assertEqual(r1['status'], 'proven')
        self.assertEqual(r1['tx_url'], 'https://gitbills.com/tx/abc123')
        self.assertIn('GitBills Verified Work', r1['upstream_pr_markdown'])
        self.assertEqual(r1['passport_url'], 'https://gitbills.com/foredstudio')

        r2 = tools.run('gitbills_submit_work_proof', {
            'pr_url': 'fitzss/hermes-plugin-gitbills#6',
            'contributor_login': 'foredstudio',
        })
        self.assertTrue(r2['ok'], r2)
        self.assertEqual(r2['claim_id'], 'gbc_5555666677778888')
        self.assertEqual(r2['status'], 'proof_pending')
        self.assertEqual(len(opener.calls), 2)
        self.assertEqual(opener.calls[0][0], 'POST')
        self.assertEqual(opener.calls[0][1], 'https://gitbills.com/pilot/v1/gitbills/work/submit')

    def test_http_error_statuses_400_404_409_500_and_redirect(self):
        for code in (400, 404, 409, 500):
            remote.DEFAULT_OPENER = _FakeOpener(lambda req, c=code: _Resp(c, '{"ok":false}'))
            res = tools.run('gitbills_submit_work_proof', {
                'pr_url': 'fitzss/gitbills#42',
                'contributor_login': 'foredstudio',
            })
            self.assertFalse(res['ok'], code)
            if code == 404:
                self.assertEqual(res['error']['code'], 'not_found')
            elif code == 500:
                self.assertIn(res['error']['code'], ('unavailable', 'http_error'))
            else:
                self.assertIn(res['error']['code'], ('http_error', 'not_public', 'bad_arguments'))

        def redir(req):
            raise remote.GitBillsError('redirected', 'redirect refused')

        remote.DEFAULT_OPENER = _FakeOpener(redir)
        r_redir = tools.run('gitbills_submit_work_proof', {
            'pr_url': 'fitzss/gitbills#42',
            'contributor_login': 'foredstudio',
        })
        self.assertFalse(r_redir['ok'])
        self.assertEqual(r_redir['error']['code'], 'redirected')


if __name__ == '__main__':
    unittest.main()
