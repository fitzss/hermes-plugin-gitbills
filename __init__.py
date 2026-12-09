"""GitBills for Hermes Agent: a pre-PR guardrail and eleven read-only tools, with no credentials, no accounts and no
dependencies beyond the Python standard library.

register(ctx) adds:
  - the pre_tool_call hook (_gate): a shell tool call that really runs `gh pr create` (or `gh pr new`) is checked
    offline first (gitbills_guard.py) and blocked when the pull request would publish a confirmed credential, a Trojan
    Source character, a symbolic link, a new .env or AI scratch file, or break its checkout's explicit AGENTS.md
    policy (setting `preflight_guard`, on by default). Every other call is left alone without a subprocess or a file
    read. The hook never raises and never asks for approval: whatever goes wrong lets the call go ahead;
  - the tools gitbills_preflight, gitbills_verify_bill and gitbills_clear (offline), gitbills_policy (offline, or one
    public GitHub read), gitbills_triage and gitbills_standing (public GitHub reads, no credentials),
    gitbills_work_feed, gitbills_par_scorecard and gitbills_observatory (public gitbills.com reads, no credentials),
    gitbills_houses (public gitbills.com directory list or offline gitbills-house/1 verification), and
    gitbills_peer_reviews (public gitbills.com review request/review lists or offline peer review verification):
    tools.py;
  - the skill gitbills:gitbills (skills/gitbills/SKILL.md), where this Hermes can register plugin skills;
  - the command `hermes gitbills preflight|policy|triage|standing|verify-bill|clear|work-feed|par-scorecard|`
    `observatory|houses|peer-reviews|guard` and `status` (cli.py), read-only like the tools.
"""
import logging
import os
import threading

from . import cli, gitbills_guard, tools
from .gb_core.version import VERSION

__version__ = VERSION
logger = logging.getLogger(__name__)

TOOLSET = 'gitbills'
SKILL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'skills', 'gitbills', 'SKILL.md')
SETTING = 'preflight_guard'


def _guard_on(ctx):
    """The pre-PR guardrail runs (setting preflight_guard, default on). Only false turns it off; any other value, or a
    setting that cannot be read, keeps it on."""
    try:
        return ctx.get_config(SETTING, default=True) is not False
    except Exception:  # noqa: BLE001 - unreadable settings keep the guard on
        return True


def _session_cwd(ctx):
    """The calling session's folder as Hermes records it (PluginContext.session_cwd, never the gateway's own folder),
    or None where this Hermes cannot say."""
    fn = getattr(ctx, 'session_cwd', None)
    if not callable(fn):
        return None
    try:
        cwd = fn()
    except Exception:  # noqa: BLE001 - an older Hermes, or none: fall back to the process's folder
        return None
    return cwd if isinstance(cwd, str) and cwd.strip() else None


def _gate(ctx, tool_name, args):
    """pre_tool_call: the GitBills pre-PR guardrail. Before a shell tool (terminal, bash, shell, execute_command,
    run_command) runs a command that really opens a pull request with `gh pr create`, check offline what it would
    publish; any other call returns None at once, with no subprocess and no file read (comments, quoted text and
    `echo gh pr create` do not count). Only then is the preflight_guard setting read. Blocks when the title, body or
    command holds a confirmed credential or a Trojan Source character (always), or the change, read with the system
    git, adds one, or a symbolic link, a .env file or an AI scratch file, or breaks the checkout's explicit AGENTS.md
    policy. The check runs on a thread awaited at most GUARD_BACKSTOP_S (_inspect_with_backstop). Never raises:
    Hermes would block the call on a raise, so whatever goes wrong leaves the call alone (fail open); it never asks
    for approval and never approves."""
    try:
        parsed = gitbills_guard.parse_tool_call(tool_name, args)
        if parsed is None or not _guard_on(ctx):
            return None
        return _inspect_with_backstop(parsed, gitbills_guard.call_cwd(args, _session_cwd(ctx)))
    except Exception:  # noqa: BLE001 - a failing guard never blocks a call
        logger.debug('GitBills pre-PR guardrail failed; the call is left alone', exc_info=True)
        return None


# Hermes runs every pre_tool_call callback with a 30 s timeout (plugins.hook_callback_timeout) and fails the call
# closed past it. The guardrail keeps its own 6 s budget, and this backstop makes sure a file system that stalls inside
# one read can never hold the hook anywhere near that timeout.
GUARD_BACKSTOP_S = 12.0
GUARD_THREADS_MAX = 4                  # inspections past their backstop that may still be running; then fail open
_guard_threads = set()
_guard_threads_lock = threading.Lock()


def _inspect_with_backstop(parsed, cwd):
    """gitbills_guard.inspect_pre_pr_command on a daemon thread, awaited at most GUARD_BACKSTOP_S. None (the call goes
    ahead) when it is not done by then, or when GUARD_THREADS_MAX earlier inspections are still running past their own
    wait (checks running side by side within it do not count); a thread left running ends with its slow read, holds
    no lock and is never awaited again."""
    box = {}

    def run():
        try:
            box['answer'] = gitbills_guard.inspect_pre_pr_command(parsed.command, cwd=cwd, parsed=parsed)
        except Exception:  # noqa: BLE001 - a failing guard never blocks a call
            logger.debug('GitBills pre-PR guardrail failed; the call is left alone', exc_info=True)
        finally:
            with _guard_threads_lock:
                box['done'] = True
                _guard_threads.discard(threading.current_thread())

    with _guard_threads_lock:
        if len(_guard_threads) >= GUARD_THREADS_MAX:
            logger.debug('GitBills pre-PR guardrail: %d earlier checks still running; the call is left alone',
                         len(_guard_threads))
            return None
    worker = threading.Thread(target=run, name='gitbills-pre-pr-guard', daemon=True)
    try:
        worker.start()
    except RuntimeError:
        return None
    worker.join(GUARD_BACKSTOP_S)
    with _guard_threads_lock:
        if not box.get('done'):
            _guard_threads.add(worker)                    # overdue: counts against the cap until it ends
    if not box.get('done'):
        logger.warning('GitBills pre-PR guardrail took longer than %g s; the call is left alone', GUARD_BACKSTOP_S)
        return None
    answer = box.get('answer')
    return answer if isinstance(answer, dict) else None


def _register_skill(ctx):
    """The bundled skill as gitbills:gitbills, where this Hermes has ctx.register_skill (else `hermes skills install
    fitzss/hermes-plugin-gitbills/skills/gitbills` installs it)."""
    fn = getattr(ctx, 'register_skill', None)
    if not callable(fn):
        return
    try:
        fn('gitbills', SKILL_PATH, description='Check a branch offline before opening a pull request.')
    except Exception:  # noqa: BLE001 - a skill that cannot be registered never stops the plugin
        logger.debug('GitBills: the bundled skill was not registered', exc_info=True)


def register(ctx):
    handlers = tools.make_handlers(lambda: _session_cwd(ctx))
    for schema in tools.SCHEMAS:
        name = schema['name']
        ctx.register_tool(name=name, toolset=TOOLSET, schema=schema, handler=handlers[name])

    def gate(tool_name, args, **kwargs):
        return _gate(ctx, tool_name, args)

    ctx.register_hook('pre_tool_call', gate)
    ctx.register_cli_command(name='gitbills', help='GitBills: preflight, AGENTS.md policy, triage, standing and bill '
                                                   'verification (read-only)',
                             setup_fn=cli.setup, handler_fn=lambda args: cli.run(args, ctx))
    _register_skill(ctx)
