"""The GitBills engine for this plugin: standard library only, plain ASCII, nothing imported from Hermes.

Vendored from fitzss/gitbills python/gitbills 0.1.2 (commit 3844c1c, MIT):
  text, diff, slop, scan   unchanged but for provenance notes, one regex spelling in scan (see its docstring) and
                           slop.meta_reasons (a pull request's title and body alone, for triage);
  policy, preflight        policy without the `--init` block, plus has_issue_link and guard_rules; the preflight
                           receipt names this plugin as what checked the change;
  vouch                    `/gitbills vouch <sha>` only.
Written for the plugin:
  version                  this plugin's version and the pinned `uvx --from gitbills==0.2.0` command;
  remote                   public GitHub reads (api.github.com only, no credentials, no redirects, bounded);
  triage, standing         gitbills-triage/1 and gitbills-github-standing/1 from GitHub's public data.
"""
from .version import CLI_VERSION, ENGINE_SOURCE, PREFLIGHT_COMMAND, UVX_COMMAND, VERSION

__version__ = VERSION
__all__ = ['CLI_VERSION', 'ENGINE_SOURCE', 'PREFLIGHT_COMMAND', 'UVX_COMMAND', 'VERSION', '__version__']
