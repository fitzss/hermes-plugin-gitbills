"""Release constants: this plugin's version, the gitbills source the engine is vendored from, and the pinned gitbills
command line a person or an agent can run outside Hermes for the same check."""
VERSION = '0.7.0'                      # this plugin (plugin.yaml)
ENGINE_SOURCE = 'gitbills 0.7.0'       # fitzss/gitbills python/gitbills at 84bb10a, vendored as gb_core
CLI_VERSION = '0.7.0'                  # the gitbills release on PyPI that block messages and the skill name
UVX_COMMAND = 'uvx --from gitbills==%s gitbills' % CLI_VERSION
PREFLIGHT_COMMAND = '%s preflight --base origin/main' % UVX_COMMAND
USER_AGENT = 'gitbills-hermes-plugin/%s' % VERSION
