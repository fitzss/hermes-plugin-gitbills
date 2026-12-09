"""gb_core.remote over a real socket (a local HTTP server stands in for api.github.com): redirects are refused, every
answer is read up to its byte cap, one total deadline holds even when the server stalls mid-answer, no credential
header is ever sent, and only the GitHub API is reachable."""
import http.server
import json
import os
import threading
import time
import unittest
from unittest import mock

from helpers import remote, text


class _Handler(http.server.BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        _Handler.seen.append((self.path, dict(self.headers)))
        if self.path.startswith('/redirect'):
            self.send_response(301)
            self.send_header('Location', 'https://elsewhere.example/repos/o/r/contents/AGENTS.md')
            self.end_headers()
            return
        if self.path.startswith('/big'):
            body = b'[' + b'"x",' * 1_000_000 + b'"x"]'
        elif self.path.startswith('/stall'):
            self.send_response(200)
            self.send_header('Content-Length', '100')
            self.end_headers()
            self.wfile.write(b'{"partial": ')
            self.wfile.flush()
            time.sleep(5)
            return
        elif self.path.startswith('/limited'):
            body = json.dumps({'message': 'API rate limit exceeded for 198.51.100.4.'}).encode()
            self.send_response(403)
            self.send_header('X-RateLimit-Remaining', '0')
            self.send_header('X-RateLimit-Reset', '1765036800')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        elif self.path.startswith('/garbage'):
            body = b'<html>not json</html>'
        else:
            body = json.dumps({'ok': True, 'path': self.path}).encode()
        self.send_response(200)
        self.send_header('X-RateLimit-Remaining', '59')
        self.send_header('X-RateLimit-Limit', '60')
        self.send_header('X-RateLimit-Reset', '1765036800')
        self.send_header('X-RateLimit-Resource', 'core and more' if self.path.startswith('/odd') else 'core')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False


class OverASocket(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = _Server(('127.0.0.1', 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = 'http://127.0.0.1:%d' % cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _Handler.seen.clear()
        patches = [mock.patch.object(remote, 'GITHUB_API', self.base),
                   mock.patch.object(remote, 'GITBILLS_ORIGIN', self.base),
                   mock.patch.dict(os.environ, {'NO_PROXY': '127.0.0.1,localhost', 'no_proxy': '127.0.0.1,localhost'})]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_a_plain_answer_with_rate_headers_and_no_credentials_sent(self):
        gh = remote.GitHub()
        r = gh.get('/repos/o/r/contents/AGENTS.md')
        self.assertEqual((r['status'], r['json']['ok']), (200, True))
        self.assertEqual(gh.rate_limit(), {'limit': 60, 'remaining': 59, 'reset': 1765036800, 'resource': 'core'})
        self.assertEqual(gh.requests, 1)
        path, headers = _Handler.seen[0]
        lowered = {k.lower(): v for k, v in headers.items()}
        self.assertNotIn('authorization', lowered)
        self.assertNotIn('cookie', lowered)
        self.assertTrue(lowered['user-agent'].startswith('gitbills-hermes-plugin/'))
        self.assertEqual(lowered['x-github-api-version'], remote.API_VERSION)

    def test_redirects_are_refused(self):
        with self.assertRaises(text.GitBillsError) as e:
            remote.GitHub().get('/redirect')
        self.assertEqual(e.exception.code, 'redirected')
        self.assertIn('renamed or transferred', e.exception.message)
        self.assertEqual([p for p, _ in _Handler.seen], ['/redirect'], 'the new location is never fetched')

    def test_answers_over_the_cap_are_refused(self):
        with self.assertRaises(text.GitBillsError) as e:
            remote.GitHub().get('/big', max_bytes=100_000)
        self.assertEqual(e.exception.code, 'response_too_large')

    def test_a_stalled_answer_ends_at_the_deadline(self):
        t0 = time.monotonic()
        with self.assertRaises(text.GitBillsError) as e:
            remote.GitHub(budget_s=1.0).get('/stall')
        self.assertIn(e.exception.code, ('timeout', 'network_error'))
        self.assertLess(time.monotonic() - t0, 4.0)

    def test_a_spent_budget_sends_nothing(self):
        gh = remote.GitHub(budget_s=0)
        with self.assertRaises(text.GitBillsError) as e:
            gh.get('/repos/o/r')
        self.assertEqual(e.exception.code, 'timeout')
        self.assertEqual(_Handler.seen, [])

    def test_rate_limited_answers_are_named_never_echoed(self):
        r = remote.GitHub().get('/limited')
        with self.assertRaises(text.GitBillsError) as e:
            remote.http_fail(r, 'o/r')
        self.assertEqual(e.exception.code, 'rate_limited')
        self.assertIn('resets at', e.exception.message)
        self.assertNotIn('198.51.100.4', e.exception.message)

    def test_garbage_is_no_json_and_odd_headers_are_dropped(self):
        r = remote.GitHub().get('/garbage')
        self.assertIsNone(r['json'])
        gh = remote.GitHub()
        gh.get('/odd')
        self.assertNotIn('resource', gh.rate_limit() or {})

    def test_paths_must_be_plain_api_paths(self):
        gh = remote.GitHub()
        for path in ('repos/o/r', '//elsewhere.example/x', '/repos/../../x', '/repos/./x', '/a b', '/x#frag',
                     '/\u00e9', None, '/x\r\nHost: evil'):
            with self.assertRaises(text.GitBillsError, msg=path):
                gh.get(path)
        self.assertEqual(_Handler.seen, [])

    def test_connection_refused_is_a_network_error(self):
        with mock.patch.object(remote, 'GITHUB_API', 'http://127.0.0.1:9'):
            with self.assertRaises(text.GitBillsError) as e:
                remote.GitHub(budget_s=3).get('/repos/o/r')
        self.assertIn(e.exception.code, ('network_error', 'timeout'))


    def test_gitbills_site_reads_only_under_the_pilot_prefix_without_credentials(self):
        site = remote.GitBillsSite()
        r = site.get('/pilot/v1/gitbills/clearing')
        self.assertEqual((r['status'], r['json']['ok']), (200, True))
        self.assertEqual(site.requests, 1)
        _, headers = _Handler.seen[0]
        lowered = {k.lower(): v for k, v in headers.items()}
        self.assertNotIn('authorization', lowered)
        self.assertNotIn('cookie', lowered)
        self.assertNotIn('x-github-api-version', lowered)
        for bad in ('/repos/o/r', '/pilot/v1/other', '/pilot/v1/gitbills/../secret',
                    '/pilot/v1/gitbills/%2e%2e/x', '//elsewhere.example/pilot/v1/gitbills/clearing'):
            with self.assertRaises(text.GitBillsError, msg=bad):
                site.get(bad)


class TheHostIsFixed(unittest.TestCase):
    def test_the_api_is_github_over_https(self):
        self.assertEqual(remote.GITHUB_API, 'https://api.github.com')
        self.assertEqual(remote.GITBILLS_ORIGIN, 'https://gitbills.com')
        self.assertEqual(remote.GITBILLS_READ_PREFIX, '/pilot/v1/gitbills/')

    def test_no_tool_argument_names_a_host(self):
        from helpers import tools
        for schema in tools.SCHEMAS:
            for name in schema['parameters']['properties']:
                self.assertNotIn(name, ('url', 'host', 'api', 'origin', 'github_api', 'endpoint'), schema['name'])

    def test_the_client_reads_no_environment_variable_for_credentials(self):
        import ast
        with open(remote.__file__, encoding='utf-8') as f:
            tree = ast.parse(f.read())
        attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        self.assertNotIn('environ', attrs)
        self.assertNotIn('getenv', attrs)
        with open(remote.__file__, encoding='utf-8') as f:
            source = ' '.join(f.read().lower().split()).replace('no authorization header is sent', '')
        for word in ('authorization', 'bearer', 'gh_token', 'github_token'):
            self.assertNotIn(word, source, word)


if __name__ == '__main__':
    unittest.main()
