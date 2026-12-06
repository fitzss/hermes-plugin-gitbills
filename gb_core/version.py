"""Release constants: this plugin's version, the gitbills source the engine is vendored from, and the pinned gitbills
command line a person or an agent can run outside Hermes for the same check."""
VERSION = '0.1.0'                      # this plugin (plugin.yaml)
ENGINE_SOURCE = 'gitbills 0.1.2'       # fitzss/gitbills python/gitbills at 3844c1c, vendored as gb_core
CLI_VERSION = '0.2.0'                  # the gitbills release on PyPI that block messages and the skill name
UVX_COMMAND = 'uvx --from gitbills==%s gitbills' % CLI_VERSION
PREFLIGHT_COMMAND = '%s preflight --base origin/main' % UVX_COMMAND
USER_AGENT = 'gitbills-hermes-plugin/%s' % VERSION
