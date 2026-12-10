"""The plugin's pre_tool_call hook: registration, the preflight_guard setting (only false turns it off), it never raises
into Hermes, the session's folder falls back, and its time limits (red-team F2): the guard's 6 s budget, the hook's
12 s daemon-thread backstop under Hermes's 30 s hook timeout, and a cap on stalled checks."""
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

from helpers import GITHUB_TOKEN, SHELL_TOOLS, Ctx, guard, plugin, rmtree, tools, write


class Registration(unittest.TestCase):
    def test_register_adds_eleven_tools_one_hook_the_command_and_the_skill(self):
        ctx = Ctx()
        plugin.register(ctx)
        self.assertEqual(list(ctx.tools), ['gitbills_preflight', 'gitbills_policy', 'gitbills_triage',
                                           'gitbills_standing', 'gitbills_verify_bill', 'gitbills_clear',
                                           'gitbills_work_feed', 'gitbills_par_scorecard', 'gitbills_observatory',
                                           'gitbills_houses', 'gitbills_peer_reviews',
                                           'gitbills_post_bounty', 'gitbills_verify_observation'])
        self.assertEqual(list(ctx.hooks), ['pre_tool_call'])
        self.assertEqual(len(ctx.hooks['pre_tool_call']), 1)
        self.assertEqual(list(ctx.cli), ['gitbills'])
        self.assertEqual([(n, os.path.basename(p)) for n, p, _ in ctx.skills], [('gitbills', 'SKILL.md')])
        self.assertTrue(os.path.isfile(ctx.skills[0][1]))
        self.assertEqual(ctx.asked, [], 'register reads no setting')

    def test_registered_hook_and_handlers_work(self):
        ctx = Ctx()
        plugin.register(ctx)
        hook = ctx.hooks['pre_tool_call'][0]
        self.assertIsNone(hook(tool_name='terminal', args={'command': 'ls'}, task_id='t', session_id='s'))
        tmp = tempfile.mkdtemp(prefix='gbh')
        self.addCleanup(rmtree, tmp)
        out = hook('terminal', {'command': f'gh pr create -t T -b "{GITHUB_TOKEN}"', 'workdir': tmp})
        self.assertEqual(out['action'], 'block')
        answer = ctx.tools['gitbills_policy']({'text': '## GitBills\nagents: welcome\n'}, task_id='t')
        self.assertIn('"ok": true', answer)

    def test_a_context_without_register_skill_still_loads(self):
        class Old(Ctx):
            register_skill = None
        ctx = Old()
        plugin.register(ctx)
        self.assertEqual(len(ctx.tools), 13)

        class Refusing(Ctx):
            def register_skill(self, *args, **kwargs):
                raise ValueError('a skill of that name is registered')
        ctx = Refusing()
        plugin.register(ctx)
        self.assertEqual(len(ctx.tools), 13)

    def test_tools_have_no_check_fn_and_need_no_environment(self):
        calls = []

        class Recording(Ctx):
            def register_tool(self, name, toolset, schema, handler, **kwargs):
                calls.append((name, toolset, kwargs))
        plugin.register(Recording())
        self.assertEqual([c[1] for c in calls], ['gitbills'] * 13)
        for name, _, kwargs in calls:
            self.assertNotIn('check_fn', kwargs, name)
            self.assertNotIn('requires_env', kwargs, name)


class TheHook(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ggh')
        self.addCleanup(rmtree, self.tmp)
        self.bad = {'command': f'gh pr create -t T -b "{GITHUB_TOKEN}"', 'workdir': self.tmp}

    def test_every_shell_tool_is_guarded(self):
        for tool in SHELL_TOOLS:
            self.assertEqual(plugin._gate(Ctx(), tool, self.bad)['action'], 'block', tool)

    def test_only_false_turns_the_guard_off(self):
        self.assertIsNone(plugin._gate(Ctx(preflight_guard=False), 'terminal', self.bad))
        for value in (True, None, 'false', 'no', 0, ''):
            out = plugin._gate(Ctx(preflight_guard=value), 'terminal', self.bad)
            self.assertEqual(out['action'], 'block', value)
        self.assertEqual(plugin._gate(Ctx(raises=True), 'terminal', self.bad)['action'], 'block',
                         'settings that cannot be read keep the guard on')

    def test_the_setting_is_read_only_for_a_real_pull_request(self):
        ctx = Ctx()
        plugin._gate(ctx, 'terminal', self.bad)
        self.assertEqual(ctx.asked, ['preflight_guard'])

    def test_the_guard_never_raises_into_hermes(self):
        with mock.patch.object(guard, 'inspect_pre_pr_command', side_effect=RuntimeError('boom')):
            self.assertIsNone(plugin._gate(Ctx(), 'terminal', self.bad))
        with mock.patch.object(guard, 'parse_tool_call', side_effect=MemoryError()):
            self.assertIsNone(plugin._gate(Ctx(), 'terminal', self.bad))
        with mock.patch.object(guard, 'call_cwd', side_effect=ValueError('bad path')):
            self.assertIsNone(plugin._gate(Ctx(), 'terminal', self.bad))

    def test_it_never_approves_or_modifies(self):
        out = plugin._gate(Ctx(), 'terminal', self.bad)
        self.assertEqual(set(out), {'action', 'message'})
        self.assertEqual(out['action'], 'block')

    def test_a_session_folder_hermes_cannot_give_falls_back(self):
        class Broken(Ctx):
            def session_cwd(self):
                raise AttributeError('older Hermes')
        self.assertEqual(plugin._gate(Broken(), 'terminal', self.bad)['action'], 'block')
        self.assertIsNone(plugin._session_cwd(object()))
        self.assertIsNone(plugin._session_cwd(Ctx(session_cwd='   ')))
        self.assertEqual(plugin._session_cwd(Ctx(session_cwd=self.tmp)), self.tmp)


class F2TimeBudget(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ggb')
        self.addCleanup(rmtree, self.tmp)
        self.bad = {'command': f'gh pr create -t T -b "{GITHUB_TOKEN}"', 'workdir': self.tmp}
        deadline = time.monotonic() + 5
        while plugin._guard_threads and time.monotonic() < deadline:
            time.sleep(0.01)                              # threads an earlier test released are still ending

    def write(self, name, content):
        write(os.path.join(self.tmp, *name.split('/')), content)

    def test_the_backstop_waits_10_to_12_seconds_and_the_budgets_fit_inside(self):
        self.assertGreaterEqual(plugin.GUARD_BACKSTOP_S, 10.0)
        self.assertLessEqual(plugin.GUARD_BACKSTOP_S, 12.0)
        self.assertEqual(guard.TOTAL_BUDGET_S, 6.0)
        self.assertEqual(guard.GIT_TIMEOUT_S, 2.0)
        self.assertGreater(plugin.GUARD_BACKSTOP_S, guard.TOTAL_BUDGET_S + guard.GIT_TIMEOUT_S)
        self.assertLess(plugin.GUARD_BACKSTOP_S, 30.0, "under Hermes's hook timeout")

    def test_a_stalled_check_never_holds_the_hook(self):
        release, seen = threading.Event(), []

        def stalled(*args, **kwargs):
            seen.append(threading.current_thread())
            release.wait(30)
            return {'action': 'block', 'message': 'too late'}

        try:
            with mock.patch.object(plugin, 'GUARD_BACKSTOP_S', 0.3), \
                    mock.patch.object(guard, 'inspect_pre_pr_command', side_effect=stalled), \
                    self.assertLogs(plugin.logger, 'WARNING') as logs:
                t0 = time.monotonic()
                self.assertIsNone(plugin._gate(Ctx(), 'terminal', self.bad), 'past the backstop the call goes ahead')
                self.assertLess(time.monotonic() - t0, 3.0)
                self.assertIn('took longer than 0.3 s; the call is left alone', logs.output[0])
                self.assertTrue(seen and seen[0].daemon and seen[0] is not threading.current_thread())
                t0 = time.monotonic()
                self.assertIsNone(plugin._gate(Ctx(), 'terminal', {'command': 'ls'}))
                self.assertIsNone(plugin._gate(Ctx(), 'read_file', {'path': 'x'}))
                self.assertLess(time.monotonic() - t0, 0.5, 'every other tool answers at once meanwhile')
        finally:
            release.set()
        self.assertEqual(plugin._gate(Ctx(), 'terminal', self.bad)['action'], 'block', 'and the guard works again')

    def test_stalled_checks_are_capped_then_calls_go_ahead_unchecked(self):
        release, started = threading.Event(), []

        def stalled(*args, **kwargs):
            started.append(1)
            release.wait(30)

        try:
            with mock.patch.object(plugin, 'GUARD_BACKSTOP_S', 0.05), \
                    mock.patch.object(plugin, 'GUARD_THREADS_MAX', 2), \
                    mock.patch.object(guard, 'inspect_pre_pr_command', side_effect=stalled), \
                    self.assertLogs(plugin.logger, 'WARNING'):
                for _ in range(6):
                    self.assertIsNone(plugin._gate(Ctx(), 'terminal', self.bad))
                deadline = time.monotonic() + 2
                while len(started) < 2 and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(len(started), 2, 'no more checks running than the cap')
        finally:
            release.set()

    def test_checks_running_side_by_side_within_their_wait_are_never_dropped(self):
        """The cap counts only checks past their backstop: six parallel pull requests are all checked."""
        def slow(*args, **kwargs):
            time.sleep(0.3)
            return {'action': 'block', 'message': 'checked'}

        answers = []
        with mock.patch.object(plugin, 'GUARD_THREADS_MAX', 2), \
                mock.patch.object(guard, 'inspect_pre_pr_command', side_effect=slow):
            callers = [threading.Thread(target=lambda: answers.append(plugin._gate(Ctx(), 'terminal', self.bad)))
                       for _ in range(6)]
            for t in callers:
                t.start()
            for t in callers:
                t.join(10)
        self.assertEqual([a and a['message'] for a in answers], ['checked'] * 6)
        self.assertEqual(len(plugin._guard_threads), 0)

    def test_many_pathspecs_cost_linear_time(self):
        root = self.tmp
        names = [f'pkg{i % 50}/f{i:04d}.txt' for i in range(3000)]
        add = guard._Add(root)
        add.paths = [f'zz{i}/*.txt' if i % 2 else f'zz{i}' for i in range(30_000)]
        t0 = time.perf_counter()
        staged = guard._Staged(root, [add])
        self.assertEqual([n for n in names if staged(n)], [])
        self.assertLess(time.perf_counter() - t0, 1.0)
        add.paths = ['pkg7', 'pkg1/f0001.txt', 'pkg2/*.txt', './pkg3', '../outside', ':(glob)x']
        hits = {n for n in names if guard._Staged(root, [add])(n)}
        self.assertEqual(hits, {n for n in names if n.split('/')[0] in ('pkg7', 'pkg2', 'pkg3')} | {'pkg1/f0001.txt'})
        sub = guard._Add(os.path.join(root, 'pkg4'))
        sub.paths = ['.']
        self.assertEqual({n for n in names if guard._Staged(root, [sub])(n)},
                         {n for n in names if n.startswith('pkg4/')})
        for everything in (['.'], [':/']):
            top = guard._Add(root)
            top.paths = everything
            self.assertTrue(guard._Staged(root, [top])('any/path.txt'))
        late = guard._Add(root)
        late.paths = [f'zz{i}' for i in range(guard.MAX_PATHSPECS)] + ['pkg7']
        self.assertFalse(guard._Staged(root, [late])('pkg7/f0007.txt'), 'pathspecs past the cap are not followed')

    def test_many_calls_read_a_body_file_once(self):
        os.mkdir(os.path.join(self.tmp, '.git'))
        self.write('AGENTS.md', '## Pull requests from agents\nrequire_linked_issue: true\n')
        self.write('b.md', ('a.' * 50 + '/') * (65_536 // 101))
        command = 'gh pr create -t T -F b.md;' * 3000
        self.assertEqual(len(guard.parse_command(command).calls), 3000)
        with mock.patch.object(guard, '_read_regular', wraps=guard._read_regular) as read, \
                mock.patch.object(guard, '_repo_root', wraps=guard._repo_root) as repo_root:
            t0 = time.monotonic()
            out = guard.inspect_pre_pr_command(command, cwd=self.tmp)
            spent = time.monotonic() - t0
        self.assertIn('require_linked_issue', out['message'])
        self.assertLess(spent, 5.0)
        self.assertEqual([c.args[0] for c in read.call_args_list if c.args[0].endswith('b.md')],
                         [os.path.join(self.tmp, 'b.md')], 'one read of the body file, however often it is named')
        self.assertEqual(repo_root.call_count, 1, 'one look for the checkout of one folder')

    def test_past_the_deadline_nothing_is_read_or_run(self):
        self.write('b.md', f'token {GITHUB_TOKEN}\n')
        os.mkdir(os.path.join(self.tmp, '.git'))
        with mock.patch.object(guard, '_read_regular', wraps=guard._read_regular) as read, \
                mock.patch.object(guard, '_repo_root', wraps=guard._repo_root) as repo_root, \
                mock.patch.object(guard.subprocess, 'Popen') as popen:
            self.assertIsNone(guard.inspect_pre_pr_command('gh pr create -t T -F b.md', cwd=self.tmp, budget=0))
            out = guard.inspect_pre_pr_command(f'gh pr create -t T -b "{GITHUB_TOKEN}"', cwd=self.tmp, budget=0)
        self.assertEqual(out['action'], 'block', 'the command text is checked all the same')
        read.assert_not_called()
        repo_root.assert_not_called()
        popen.assert_not_called()

    def test_slow_reads_stop_at_the_deadline(self):
        for i in range(4):
            self.write(f'slow{i}.md', 'ok\n')
        real = os.lstat

        def slow_lstat(p, *args, **kwargs):
            if os.fspath(p).endswith('.md'):
                time.sleep(0.4)
            return real(p, *args, **kwargs)

        command = '; '.join([f'gh pr create -t T -F slow{i}.md' for i in range(4)]
                            + ['gh pr create -t T -F slow0.md'] * 4)
        with mock.patch.object(guard.os, 'lstat', side_effect=slow_lstat):
            t0 = time.monotonic()
            guard.inspect_pre_pr_command(command, cwd=self.tmp, budget=0.6)
            spent = time.monotonic() - t0
        self.assertLess(spent, 1.5, f'{spent:.1f} s: reads went on past the deadline (8 slow reads take 3.2 s)')


class ToolBackstop(unittest.TestCase):
    def test_a_stalled_tool_answers_a_timeout_and_never_hangs_the_agent(self):
        def stalled(*args, **kwargs):
            time.sleep(3)
            return {'ok': True}

        handler = tools.make_handlers()['gitbills_policy']
        with mock.patch.object(tools, 'TOOL_BACKSTOP_S', 0.2), mock.patch.object(tools, 'run', side_effect=stalled):
            t0 = time.monotonic()
            out = handler({'text': 'x'})
            self.assertLess(time.monotonic() - t0, 2.0)
        self.assertIn('"code": "timeout"', out)

    def test_the_backstop_covers_every_step_budget(self):
        self.assertGreater(tools.TOOL_BACKSTOP_S, tools.checkout.BUDGET_S)
        self.assertGreater(tools.TOOL_BACKSTOP_S, tools.remote.BUDGET_S)


class ToolsNeverReachTheShell(unittest.TestCase):
    def test_tool_modules_start_no_process_of_their_own(self):
        """Only the guard runs a program (git, through _run_git); the tools reach it only through checkout.py."""
        import ast
        for rel in ('tools.py', 'cli.py', '__init__.py', 'gb_core/remote.py', 'gb_core/triage.py',
                    'gb_core/standing.py', 'gb_core/preflight.py', 'gb_core/schnorr.py', 'gb_core/bill.py',
                    'gb_core/observatory.py', 'gb_core/houses.py', 'gb_core/reviews.py', 'checkout.py'):
            with open(os.path.join(os.path.dirname(tools.__file__), *rel.split('/')), encoding='utf-8') as f:
                tree = ast.parse(f.read())
            names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | \
                    {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
            for forbidden in ('subprocess', 'Popen', 'system', 'popen', 'exec', 'eval'):
                self.assertNotIn(forbidden, names, f'{rel}: {forbidden}')


if __name__ == '__main__':
    unittest.main()
