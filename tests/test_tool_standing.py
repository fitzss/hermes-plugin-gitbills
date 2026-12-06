"""gitbills_standing: three public GitHub searches (mocked here) of a login's pull requests to repositories it does not
own, and what gitbills 0.2.0 computes from them: external_merge_rate, recent_7d_prs, burst_warning, standing_tier."""
import datetime
import unittest
from unittest import mock

from helpers import FakeGitHub, merged_item, remote, routes, search_answer, standing, tools

NOW = datetime.datetime(2026, 12, 6, 15, 0, tzinfo=datetime.timezone.utc)


def table(login, merged, closed, recent, items=()):
    q = standing.queries(login, NOW)
    return {('search', q['merged']): (200, search_answer(merged, items), {'X-RateLimit-Remaining': '7',
                                                                        'X-RateLimit-Limit': '10',
                                                                        'X-RateLimit-Resource': 'search'}),
            ('search', q['closed_unmerged']): (200, search_answer(closed)),
            ('search', q['recent']): (200, search_answer(recent))}


def run(args, t):
    gh = FakeGitHub(routes(t))
    with mock.patch.object(remote, 'DEFAULT_OPENER', gh), mock.patch.object(standing, '_now', return_value=NOW):
        return tools.run('gitbills_standing', args), gh


class Tiers(unittest.TestCase):
    def test_merge_rate_rounds_half_up_to_four_places(self):
        self.assertIsNone(standing.merge_rate(0, 0))
        self.assertEqual(standing.merge_rate(1, 0), 1.0)
        self.assertEqual(standing.merge_rate(1, 2), 0.3333)
        self.assertEqual(standing.merge_rate(2, 1), 0.6667)
        self.assertEqual(standing.merge_rate(1, 7), 0.125)
        self.assertEqual(standing.merge_rate(5, 8), 0.3846)
        self.assertEqual(standing.merge_rate(57, 743), 0.0713, 'exactly 0.07125: half up, which floats miss')
        self.assertEqual(standing.merge_rate(1, 1999), 0.0005, '0.0005 exactly')
        for merged in range(0, 60):
            for closed in range(0, 60):
                if merged + closed:
                    want = int(merged * 10_000 / (merged + closed) + 0.5 + 1e-9) / 10_000
                    self.assertAlmostEqual(standing.merge_rate(merged, closed), want, places=9)

    def test_tiers_follow_gitbills_0_2_0(self):
        cases = [((5, 2, 0), 'proven_contributor'), ((5, 3, 0), 'emerging_contributor'),
                 ((50, 10, 40), 'proven_contributor'), ((1, 0, 0), 'emerging_contributor'),
                 ((4, 0, 3), 'emerging_contributor'),
                 ((0, 0, 0), 'newcomer'), ((0, 4, 0), 'newcomer'), ((0, 5, 0), 'high_volume_low_merge'),
                 ((1, 4, 15), 'high_volume_low_merge'), ((0, 0, 15), 'high_volume_low_merge'),
                 ((0, 0, 14), 'newcomer'), ((1, 3, 15), 'emerging_contributor'), ((1, 20, 0), 'emerging_contributor')]
        for (merged, closed, recent), want in cases:
            with self.subTest(merged=merged, closed=closed, recent=recent):
                self.assertEqual(standing.tier(merged, closed, recent), want)

    def test_burst_needs_15_recent_and_a_low_or_unknown_rate(self):
        self.assertTrue(standing.is_burst(15, None))
        self.assertTrue(standing.is_burst(40, 0.2499))
        self.assertFalse(standing.is_burst(40, 0.25))
        self.assertFalse(standing.is_burst(14, 0.0))

    def test_queries_name_external_pull_requests_and_the_window(self):
        q = standing.queries('octocat', NOW)
        self.assertEqual(q['merged'], 'is:pr is:merged author:octocat -user:octocat')
        self.assertEqual(q['closed_unmerged'], 'is:pr is:closed is:unmerged author:octocat -user:octocat')
        self.assertEqual(q['recent'], 'is:pr author:octocat -user:octocat created:>=2026-11-29')


class Tool(unittest.TestCase):
    def test_a_proven_contributor_with_samples_and_a_passport(self):
        items = [merged_item('python/cpython', 101), merged_item('python/cpython', 99), merged_item('pallets/flask', 5),
                 merged_item('octocat/own', 1), {'repository_url': 'https://evil.example/repos/a/b', 'number': 2},
                 merged_item('nodejs/node', 'x')]
        out, gh = run({'login': '@OctoCat'}, table('OctoCat', 42, 6, 3, items))
        self.assertTrue(out['ok'], out)
        self.assertEqual((out['external_merged_prs'], out['external_closed_unmerged_prs'], out['external_resolved_prs'],
                          out['external_merge_rate'], out['recent_7d_prs'], out['burst_warning'],
                          out['standing_tier']), (42, 6, 48, 0.875, 3, False, 'proven_contributor'))
        self.assertEqual(out['top_external_repos'], [{'repo': 'python/cpython', 'merged_prs_in_sample': 2},
                                                     {'repo': 'pallets/flask', 'merged_prs_in_sample': 1}])
        self.assertEqual([m['repo'] for m in out['recent_external_merges']], ['python/cpython', 'python/cpython',
                                                                             'pallets/flask'],
                         'its own repositories, other hosts and bad numbers are dropped')
        self.assertEqual(out['recent_external_merges'][0]['url'], 'https://github.com/python/cpython/pull/101')
        self.assertEqual(out['window_start'], '2026-11-29')
        self.assertEqual(out['github_requests'], 3)
        self.assertEqual(out['github_rate_limit'], {'limit': 10, 'remaining': 7, 'resource': 'search'})
        lines = out['markdown'].split('\n')
        self.assertEqual(len(lines), 2)
        self.assertIn('`OctoCat` is `proven_contributor`: 42 external pull request(s) merged (merge rate 87.5%)',
                      lines[0])
        self.assertIn('(https://gitbills.com/contributors/OctoCat)', lines[1])
        self.assertNotIn('@', out['markdown'], 'never an @mention')
        self.assertIn('never a verdict on a person', out['note'])

    def test_searches_are_made_one_after_another_without_credentials(self):
        out, gh = run({'login': 'octocat'}, table('octocat', 0, 0, 0))
        self.assertEqual(out['standing_tier'], 'newcomer')
        self.assertIsNone(out['external_merge_rate'])
        self.assertEqual(gh.paths(), ['/search/issues'] * 3)
        for req in gh.requests:
            self.assertNotIn('authorization', {k.lower() for k, _ in req.header_items()})
        self.assertIn('per_page=10', gh.requests[0].full_url)
        self.assertIn('per_page=1&', gh.requests[1].full_url)
        self.assertIn('no resolved external PR yet', out['markdown'])

    def test_a_burst_is_flagged(self):
        out, _ = run({'login': 'slopcannon'}, table('slopcannon', 1, 30, 60))
        self.assertEqual((out['burst_warning'], out['standing_tier']), (True, 'high_volume_low_merge'))

    def test_incomplete_results_are_named(self):
        q = standing.queries('octocat', NOW)
        t = table('octocat', 3, 1, 1)
        t[('search', q['closed_unmerged'])] = (200, search_answer(1, incomplete=True))
        out, _ = run({'login': 'octocat'}, t)
        self.assertTrue(out['incomplete_results'])

    def test_bad_logins_never_reach_the_network(self):
        for login in ('', '-x', 'x-', 'a--b', 'a' * 40, 'a b', 'a/b', 'author:x', '../x', 7, None):
            out, gh = run({'login': login}, {})
            self.assertEqual(out['error']['code'], 'bad_arguments' if not isinstance(login, str) else 'invalid_login',
                             login)
            self.assertEqual(gh.requests, [])

    def test_an_unknown_login_and_a_rate_limit(self):
        out, _ = run({'login': 'nobody-here'}, {})
        self.assertEqual(out['error']['code'], 'not_found')
        gh_answer = {}
        q = standing.queries('ghost', NOW)
        gh_answer[('search', q['merged'])] = (422, {'message': 'Validation Failed'})
        out, _ = run({'login': 'ghost'}, gh_answer)
        self.assertEqual(out['error']['code'], 'not_found')
        gh_answer[('search', q['merged'])] = (403, {'message': 'API rate limit exceeded'},
                                              {'X-RateLimit-Remaining': '0'})
        out, _ = run({'login': 'ghost'}, gh_answer)
        self.assertEqual(out['error']['code'], 'rate_limited')
        self.assertIn('10 searches a minute', out['error']['message'])

    def test_the_terminal_view(self):
        s = standing.compute_standing('octocat', search_answer(2, [merged_item('a/b', 1)]), search_answer(1),
                                      search_answer(0), NOW)
        text = standing.format_standing_terminal(s)
        self.assertIn('octocat (emerging_contributor)', text)
        self.assertIn('2 merged, 1 closed unmerged (merge rate 0.6667)', text)
        self.assertIn('a/b (1)', text)


if __name__ == '__main__':
    unittest.main()
