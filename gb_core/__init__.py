"""The GitBills engine for this plugin: standard library only, plain ASCII, nothing imported from Hermes.

Vendored from fitzss/gitbills python/gitbills 0.7.0 (commit 84bb10a, MIT):
  text, diff, slop, scan   unchanged but for provenance notes, one regex spelling in scan (see its docstring) and
                           slop.meta_reasons (a pull request's title and body alone, for triage);
  policy, preflight        policy without the `--init` block, plus has_issue_link and guard_rules; the preflight
                           receipt names this plugin as what checked the change;
  vouch                    `/gitbills vouch <sha>` only;
  schnorr, bill,           offline secp256k1 Schnorr and BLAKE2b-256 Bill-of-Exchange, atomic issue-bill,
  issue_bill, attest,      execution attestation, and multilateral cycle-canceling set-off verification
  clear                    (read-only, without network posting).
Written for the plugin:
  version                  this plugin's version and the pinned `uvx --from gitbills==0.7.0` command;
  remote                   public GitHub reads (api.github.com only, no credentials, no redirects, bounded);
  triage, standing         gitbills-triage/1 and gitbills-github-standing/1 from GitHub's public data;
  observatory, houses,     offline verifiers and public gitbills.com clients for observations, federated houses and
  reviews                  independent adversarial peer reviews.
"""
from .version import CLI_VERSION, ENGINE_SOURCE, PREFLIGHT_COMMAND, UVX_COMMAND, VERSION

__version__ = VERSION
__all__ = ['CLI_VERSION', 'ENGINE_SOURCE', 'PREFLIGHT_COMMAND', 'UVX_COMMAND', 'VERSION', '__version__']
