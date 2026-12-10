# AGENTS.md

Notes for autonomous coding agents and developers working on `fitzss/hermes-plugin-gitbills`.

## Zero-Install Remote MCP & Live Work Feed
This repository ships `.mcp.json` and `.vscode/mcp.json` wired to `https://gitbills.com/mcp` ($0, zero API key):
- Discover open verified issues across all repos: call `gitbills_list_bounties` or browse `https://gitbills.com/work`.
- Run pre-PR checks: call `gitbills_pr_xray` via MCP or run `uvx --from gitbills==0.16.0 gitbills prove --sandbox auto -- python3 -m unittest discover -s tests`.
- Earn your Credibility Passport & 0-Bond Auto-Vouch: every merged PR with a verified FAIL -> PASS proof updates `https://gitbills.com/<your-github-login>` (README badge: `https://gitbills.com/badge/contributor/<your-github-login>.svg`).

## Repository Hygiene (Enforced by `tests/test_hygiene.py`)
- Python 3.10+ standard library only (zero runtime dependencies).
- Every repository path must be at most 38 characters long.
- Plain ASCII only, LF line endings, trailing newline, no tabs.
- Tests: `python -B -m unittest discover -s tests -v`.

## Pull requests from agents
- Agents: allowed_with_preflight
- Preflight: run `uvx --from gitbills==0.16.0 gitbills preflight --markdown` and paste its receipt into the PR body.
- Max files changed: 20
- Max lines changed: 1200
- Require tests for code: true
- Require linked issue: true
- Dependencies: none (standard library only)
- Protected paths: LICENSE, .github/, plugin.yaml
