"""Tests for gitbills_post_bounty and offline gitbills_verify_observation tools."""
import io
import json
import unittest

from gb_core import observatory, schnorr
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


class PostBountyAndVerifyObsTests(unittest.TestCase):
    def tearDown(self):
        remote.DEFAULT_OPENER = None

    def test_post_bounty_offline_validation_zero_network(self):
        def boom(req):
            raise AssertionError('network must not be called')

        remote.DEFAULT_OPENER = _FakeOpener(boom)
        bad_cases = [
            {'issue_url': 'https://gitlab.com/a/b/issues/1'},
            {'issue_url': 'https://github.com/a/b/pull/1'},
            {'issue_url': 'https://github.com/a/b/issues/1', 'reward_credits': 0},
            {'issue_url': 'https://github.com/a/b/issues/1', 'reward_credits': 10001},
            {'issue_url': 'https://github.com/a/b/issues/1', 'reward_credits': True},
            {'issue_url': 'https://github.com/a/b/issues/1', 'ecosystem': 'cobol'},
            {'issue_url': 'https://github.com/a/b/issues/1', 'acceptance_cmd': 'bad\x07cmd'},
        ]
        for args in bad_cases:
            res = tools.run('gitbills_post_bounty', args)
            self.assertFalse(res['ok'], args)
            self.assertEqual(res['error']['code'], 'bad_arguments')
        self.assertEqual(len(remote.DEFAULT_OPENER.calls), 0)

    def test_post_bounty_201_200_404_and_redirect_refusal(self):
        def handler(req):
            body = json.loads(req.data.decode('utf-8'))
            if body.get('cmd') == 'redirect':
                raise remote.GitBillsError('redirected', 'redirect refused')
            if body.get('cmd') == 'missing':
                return _Resp(404, '{"ok":false}')
            if body.get('cmd') == 'exists':
                return _Resp(200, json.dumps({'bill_id': 'gbw_1234567890abcdef', 'status': 'registered',
                                              'already_exists': True}))
            return _Resp(201, json.dumps({'bill_id': 'gbw_abcdef1234567890', 'status': 'created'}))

        opener = _FakeOpener(handler)
        remote.DEFAULT_OPENER = opener
        r1 = tools.run('gitbills_post_bounty', {
            'issue_url': 'https://github.com/pallets/flask/issues/99',
            'reward_credits': 15,
            'acceptance_cmd': 'pytest -q',
            'ecosystem': 'python',
            'handle': 'foredstudio',
        })
        self.assertTrue(r1['ok'], r1)
        self.assertEqual(r1['bill_id'], 'gbw_abcdef1234567890')
        self.assertEqual(r1['status'], 'created')
        self.assertEqual(r1['reward_credits'], 15)
        self.assertFalse(r1['already_exists'])
        self.assertEqual(opener.calls[0][0], 'POST')
        self.assertTrue(opener.calls[0][1].endswith('/pilot/v1/gitbills/work/register'))

        r2 = tools.run('gitbills_post_bounty', {
            'issue_url': 'https://github.com/pallets/flask/issues/99',
            'acceptance_cmd': 'exists',
        })
        self.assertTrue(r2['ok'])
        self.assertTrue(r2['already_exists'])

        r3 = tools.run('gitbills_post_bounty', {
            'issue_url': 'https://github.com/pallets/flask/issues/99',
            'acceptance_cmd': 'missing',
        })
        self.assertFalse(r3['ok'])
        self.assertEqual(r3['error']['code'], 'not_found')

        r4 = tools.run('gitbills_post_bounty', {
            'issue_url': 'https://github.com/pallets/flask/issues/99',
            'acceptance_cmd': 'redirect',
        })
        self.assertFalse(r4['ok'])
        self.assertEqual(r4['error']['code'], 'redirected')

    def test_verify_observation_offline_valid_tampered_and_bad_invariants(self):
        import hashlib
        priv = '11' * 32
        pub = schnorr.derive_public_key(priv)
        test_files = ['tests/test_a.py']
        test_cmd = 'pytest -q'
        tf_sha = hashlib.sha256('\n'.join(test_files).encode('utf-8')).hexdigest()
        cmd_sha = hashlib.sha256(test_cmd.encode('utf-8')).hexdigest()
        obs = {
            'protocol': observatory.OBSERVATION_PROTOCOL,
            'network': 'gitbills-mainnet-pilot',
            'observation_id': 'gbo_0123456789abcdef',
            'observer_handle': 'foredstudio',
            'observer_pubkey': pub,
            'repo': 'fitzss/gitbills',
            'pr_number': 41,
            'base_sha': 'b' * 40,
            'head_sha': 'a' * 40,
            'diff_sha256': 'c' * 64,
            'test_files': test_files,
            'test_files_sha256': tf_sha,
            'test_command': test_cmd,
            'command_sha256': cmd_sha,
            'sandbox_mode': 'bwrap-no-net',
            'verdict': 'proven',
            'fail_before_exit': 1,
            'pass_after_exit': 0,
            'risk_grade': 'A',
            'created_at': '2026-12-10T16:00:00Z',
        }
        stmt = observatory.observation_statement(obs)
        obs['signature'] = schnorr.schnorr_sign(stmt, priv, deterministic=True)

        res = tools.run('gitbills_verify_observation', {'observation': json.dumps(obs)})
        self.assertTrue(res['ok'], res)
        self.assertEqual(res['verdict'], 'proven')

        tampered = dict(obs)
        tampered['pr_number'] = 999
        res_bad = tools.run('gitbills_verify_observation', {'observation': json.dumps(tampered)})
        self.assertFalse(res_bad['ok'])

        bad_json = tools.run('gitbills_verify_observation', {'observation': '{not-json'})
        self.assertFalse(bad_json['ok'])
        self.assertEqual(bad_json['error']['code'], 'bad_arguments')


if __name__ == '__main__':
    unittest.main()
