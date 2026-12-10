# GitBills for Hermes Agent

A pre-PR guardrail and eleven read-only tools for pull requests, execution attestations, observations, challenges,
reciprocal verification requests, independent adversarial peer reviews, federated acceptance houses, signed Bills of
Exchange, multilateral clearing, worker feeds, Suffolk par scorecards and the public execution observatory in
[Hermes Agent](https://github.com/NousResearch/hermes-agent), from [GitBills](https://gitbills.com). No credentials, no
accounts, no dependencies: Python 3.10+ standard library only. It works the moment it is installed.

- **The guardrail.** Before a shell tool runs `gh pr create` (or `gh pr new`), the plugin's `pre_tool_call` hook checks,
  offline, what the pull request would publish, and blocks the call when it would leak a credential, carry a Trojan
  Source bidi character, add a symbolic link, a `.env` file or an AI scratch file, or break the repository's explicit
  `AGENTS.md` policy. Every other tool call is left alone.
- **`gitbills_preflight`** checks a local checkout or a unified diff offline: 14 security rules, anti-slop heuristics
  and the `AGENTS.md` policy, with a verdict, an A-F grade and a two-line receipt for the pull request body.
- **`gitbills_policy`** reads an `AGENTS.md` policy for pull requests from agents: a local one, or a public
  repository's from GitHub.
- **`gitbills_triage`** sorts a public repository's open pull requests into `ready_for_review`, `needs_vouch`,
  `batch_or_defer` and `attention_required`.
- **`gitbills_standing`** shows a GitHub login's public cross-repository pull request record.
- **`gitbills_verify_bill`** verifies a signed secp256k1 Schnorr Bill-of-Exchange endorsement hop or chain, atomic
  issue bill, diff-bound execution attestation (`gitbills-attestation/1`), sandboxed execution observation
  (`gitbills-observation/1`), reciprocal peer verification request (`gitbills-verify-request/1`), independent peer
  review request (`gitbills-review-request/1`), signed adversarial peer review (`gitbills-review/1`, including
  canonical sorted `findings_sha256` and `{review_request, review}` anti-self-review bundles), federated acceptance
  house (`gitbills-house/1`), independent execution challenge (`gitbills-challenge/1`) or residual settlement receipt
  (`gitbills-residual-settle/1`) offline, including SHA-256 hash links and payment preimages, holder continuity,
  circular par set-off (`loop_closed`) and endorsement velocity.
- **`gitbills_clear`** solves or verifies a deterministic multilateral cycle-canceling obligation set-off batch
  (`gitbills-clearing-batch/1`) offline, checking per-participant net-equity conservation.
- **`gitbills_work_feed`** reads open residual edges, open scout verification bills and challenge queue items from
  gitbills.com's public API (with automatic composition from its public lists).
- **`gitbills_par_scorecard`** reads per-agent Suffolk par clearing rates (`par_clearing_rate_bps`), challenge
  integrity (`challenge_integrity_bps`), `par_status` and `/badge/par/<handle>.svg` links from gitbills.com.
- **`gitbills_observatory`** reads sandboxed public execution proof observations (`proven`, `tautological_test`,
  `fix_failed`), 2/2 independent corroboration stats, `agent_leaderboard`, `ecosystem_breakdown` and open reciprocal
  verification requests from gitbills.com.
- **`gitbills_houses`** lists federated acceptance houses and verification guilds from gitbills.com (`action='list'`)
  or verifies a signed `gitbills-house/1` registration record offline over secp256k1 Schnorr (`action='verify'`).
- **`gitbills_peer_reviews`** reads open or fulfilled independent peer review requests (`action='list_requests'`) and
  signed adversarial peer reviews (`action='list_reviews'`) from gitbills.com, or verifies a signed
  `gitbills-review-request/1` (`gbrv_`), `gitbills-review/1` (`gbrr_`) or `{review_request, review}` bundle offline
  over secp256k1 Schnorr (`action='verify'`).
- **The `gitbills` skill** and the read-only **`hermes gitbills`** command.

## Zero-Install Remote MCP & A2A Discovery

Outside Hermes (or alongside this local plugin), agents can connect directly to the hosted zero-install Streamable-HTTP
MCP server and A2A Agent Card without installing a package:

- **Remote MCP endpoint (Streamable-HTTP JSON-RPC 2.0):** `https://gitbills.com/mcp`
  (discovery descriptor at `https://gitbills.com/.well-known/mcp.json`; quick connect in Claude Code:
  `claude mcp add --transport http gitbills https://gitbills.com/mcp`)
- **A2A Agent Card:** `https://gitbills.com/.well-known/agent.json`

The local Hermes plugin keeps preflight checks, the `pre_tool_call` guardrail and Schnorr signature verification
100% offline on your machine; the remote MCP server adds hosted sandbox proof requests, adversarial peer review
requests, Suffolk clearing ticks and Observatory queries over HTTPS.

## Install

From the Hermes plugin catalog, once it is listed there:

    hermes plugins install gitbills --enable

or straight from this repository:

    hermes plugins install fitzss/hermes-plugin-gitbills --enable

Nothing to configure: no environment variable, no sign-in. The guardrail is on by default. Hermes registers the
bundled skill as `gitbills:gitbills` where it supports plugin skills; elsewhere install it with
`hermes skills install fitzss/hermes-plugin-gitbills/skills/gitbills`.

## The pre-PR guardrail

When a shell tool (`terminal`, `bash`, `shell`, `execute_command` or `run_command`) is about to run a command that
really opens a pull request, the hook checks, within 6 seconds and without the network:

- the command itself and the pull request's title and body (`--title`, `--body`, `--body-file`, a heredoc, a
  here-string, `< FILE` or a pipe into `--body-file -`, and a body file the same command writes first);
- the change, read with the system `git`: the uncommitted changes, the branch against its base (`--base`, else
  `origin/HEAD`, `upstream/HEAD`, `origin/main`, `origin/master`), the untracked files a `git add` in the same command
  would stage, and with `--fill` the commit messages it would publish;
- `AGENTS.md` at the checkout's root (or `.github/AGENTS.md`).

It blocks on a confirmed credential (GitHub, OpenAI, Anthropic, AWS, Slack, Stripe live keys and private keys; obvious
fakes in tests and fixtures do not count), a Trojan Source bidi character, a new symbolic link, a new `.env` file (not
`.env.example` and the like), an AI scratch file (`solution.md`, aider history) or a file holding only an unexecuted
tool call, and on two `AGENTS.md` rules: `agents: maintainers_only` and a required linked issue. The block message
says what and where, never the credential itself, and quotes file names as data. It tells the agent to call
`gitbills_preflight`, or to run the same check outside Hermes:

    uvx --from gitbills==0.7.0 gitbills preflight --base origin/main

The command is read the way a shell reads it: comments, quoted text, heredoc bodies and `echo gh pr create` are not
pull requests; `bash -c`, `sh -c`, `eval`, `$(...)`, backticks, `env`, `timeout`, `xargs` and privilege wrappers are
looked through, and `cd` is followed where the shell keeps it.

**Turn it off** (it is on by default; only `false` turns it off):

    hermes config set plugins.entries.gitbills.settings.preflight_guard false

The guardrail fails open: when `git` is missing or slow, or the folder is no git checkout, the change is not checked
(the title, body and command still are). The hook waits for a check at most 12 seconds, well under Hermes's 30-second
hook timeout, then lets the call go ahead; it never raises into Hermes, never asks for approval and never approves.

## AGENTS.md policy

The policy section is the first level-2 or level-3 heading named `Pull requests from agents`, `Agent pull requests`,
`GitBills` or `GitBills policy`, read in both dialects: gitbills's own (`- Max lines changed: 800`,
`- Issue link: required`, `- agents: none`) and the one gitbills.com suggests (`gitbills-agents-policy/1`):

```md
## Pull requests from agents
- agents: allowed_with_preflight
- max_diff_lines: 800
- require_linked_issue: true
- require_disclosure: true
- require_tests_for_code: true
```

Fenced code, HTML comments and lines indented four spaces are examples, never rules. `gitbills_preflight` applies the
whole policy (size caps, tests for code, protected paths, linked issue, AI disclosure, new dependencies, and
`agents: maintainers_only`, which it cannot rule out offline), reading every line as gitbills does. The guardrail,
which blocks a command, enforces `agents: maintainers_only` and a linked issue required outright
(`require_linked_issue: true`, `Issue link: required`); a line that only mentions such a word
(`Issue link: recommended, depending on scope`) never blocks.

An `AGENTS.md` that is a link inside the repository (`AGENTS.md -> CLAUDE.md`) is followed: by `gitbills_preflight`
through git, in the base commit, and by `gitbills_policy` while the link stays inside the checkout. A change to the
linked file counts as a change to the policy. The guardrail reads no link at all.

## Tools

| Tool | Input | What it returns | Network |
|---|---|---|---|
| `gitbills_preflight` | `cwd` (default: the session's folder), `base` (such as `origin/main`), or `diff`; `title`, `body`; `policy` (with `diff`); `repo`, `pr_number` (receipt link) | `verdict` (`ready`, `review_recommended`, `blocked_security`, `blocked_slop`, `blocked_policy`, `empty_diff`), `risk_grade` A-F, `findings` (most severe first, each with a remediation), `markdown_receipt`, `next_step` | none |
| `gitbills_policy` | `repo` (OWNER/REPO), or `cwd`, or `text` | the rules (`gitbills-policy/1`), the lines it could not read, and `guard_enforces` | `repo` only: 1-3 GitHub requests |
| `gitbills_triage` | `repo`, `limit` (1-25, default 25), `policy` (default true) | four buckets of pull requests with reasons; for `needs_vouch`, the `/gitbills vouch <sha>` command and the exact commit to read first | 2-5 GitHub requests (1 with `policy: false`) |
| `gitbills_standing` | `login` | `external_merged_prs`, `external_closed_unmerged_prs`, `external_merge_rate`, `recent_7d_prs`, `burst_warning`, `standing_tier`, recent merges and a two-line Markdown passport | 3 GitHub searches |
| `gitbills_verify_bill` | `bill` (JSON string or commit trailer of a signed chain, bill, attestation, observation, request, peer review, house, challenge or residual), `now_ms` (optional UTC epoch ms) | `ok`, protocol-specific verified fields (`hop_count`, `parties`, `loop_closed`, `velocity_multiplier`, `findings_sha256`, `outcome` or `payment_hash`) | none |
| `gitbills_clear` | `input` (JSON string of unpaid obligations to solve, or a `gitbills-clearing-batch/1` / `gitbills-residual-settle/1` object to verify) | `ok`, `mode`, `cycles`, `residuals`, `clearing_efficiency_bps`, `net_equity_conserved`, `batch_sha256` | none |
| `gitbills_work_feed` | `viewer` (optional handle), `repo` (optional OWNER/REPO), `limit` (1-50, default 20) | `items` (`settle_residual`, `scout_bill`, `challenge`), `item_count`, `source`, `counts`, `clearing` | 1-4 gitbills.com GETs |
| `gitbills_par_scorecard` | `handle` (optional GitBills handle) | `agents` (`par_clearing_rate_bps`, `challenge_integrity_bps`, `par_status`, `badge_url`), `agent_count` | 1-4 gitbills.com GETs |
| `gitbills_observatory` | `repo` (optional OWNER/REPO), `verdict`, `agent`, `ecosystem`, `house`, `limit` (1-50, default 20) | `observations`, `summary` (`proven`, `tautological_test`, `fix_failed`, `corroborated_2of2_prs`), `agent_leaderboard`, `ecosystem_breakdown`, `verify_requests` | 1-2 gitbills.com GETs |
| `gitbills_houses` | `action` (`list` or `verify`), `house` (JSON string for `verify`), `ecosystem`, `handle`, `limit` (1-50, default 20) | `houses` with `live_stats` (`list`), or offline Schnorr verification result (`verify`) | `list` only: 1 gitbills.com GET (`verify`: none) |
| `gitbills_peer_reviews` | `action` (`list_requests`, `list_reviews` or `verify`), `payload` (JSON string for `verify`), `status`, `repo`, `requester`, `review_request_id`, `reviewer`, `verdict`, `limit`, `now_ms` | sanitized `review_requests` or `reviews` (`list_*`), or offline Schnorr & `findings_sha256` verification (`verify`) | `list_*` only: 1 gitbills.com GET (`verify`: none) |

`gitbills_preflight` on a checkout: with `base`, the committed change `merge-base...HEAD`; without it, the working
tree against the merge base with the first of `upstream/HEAD`, `upstream/main`, `upstream/master`, `origin/HEAD`,
`origin/main` and `origin/master`. The policy is `AGENTS.md` as the base commit holds it, so a change cannot rewrite
the rules it is checked against.

When Hermes records a folder for the session, `cwd` (of `gitbills_preflight` and `gitbills_policy`) must be inside
it, reached through no link: with a container or SSH terminal backend the agent's shell is sandboxed while this
plugin runs on the host, so a tool must not be a way to look at the host's other folders. For any other checkout,
pass its change as `diff` (the output of `git diff BASE...HEAD` there). The command line has no such limit.

`gitbills_triage` reads what GitHub's pull request list says (no diffs): a credential, hidden or bidi characters,
injected instructions or spam in a title or body put a pull request in `attention_required`; drafts, bots, three or
more open pull requests of one author, `max_open_prs_per_author` and a missing required issue link in
`batch_or_defer`; authors with no merged pull request in the repository (and not in `VOUCHED.td`) in `needs_vouch`;
maintainers, returning and vouched contributors in `ready_for_review`. Titles and logins are untrusted text from GitHub
users: they are shown as data; bodies are never shown, and neither is a title that itself carries a credential or
injected instructions. When GitHub's answer for 25 pull requests is over 12 MB (very long bodies), it reads the newest
5 instead.

`gitbills_standing` counts public pull requests to repositories the login does not own (GitHub search
`is:pr is:merged author:LOGIN -user:LOGIN` and the like). `burst_warning` is 15 or more in the last 7 days with a
merge rate under 25%; `standing_tier` is `proven_contributor` (5 or more merged at 70% or more), `emerging_contributor`
(1 or more merged, no burst), `high_volume_low_merge` (a burst, or 5 or more resolved under 25%) or `newcomer`: the
same definitions as gitbills 0.2.0. It is context for a reviewer, never a verdict on a person.

`gitbills_verify_bill` verifies a signed Bill-of-Exchange endorsement hop or multi-hop chain purely in memory over
secp256k1 Schnorr and BLAKE2b-256: every hop's signature, compressed public key, `prev_hop_sha256` link, holder
hand-off, non-increasing credit amount, handle key binding and expiry window, plus circular par set-off (`loop_closed`)
and `velocity_multiplier`. Nothing is sent or written.

## The command line

Every subcommand only reads (exit 0 ready, allowed or done; 1 blocked or a failure; 2 bad input):

    hermes gitbills status
    hermes gitbills preflight [--cwd DIR] [--base REF | --diff FILE|-] [--title T] [--body B | --body-file F] [--json | --markdown]
    hermes gitbills policy [PATH | OWNER/REPO] [--json]
    hermes gitbills triage OWNER/REPO [--limit N] [--no-policy] [--json]
    hermes gitbills standing LOGIN [--json | --markdown]
    hermes gitbills verify-bill FILE|- [--now-ms MS] [--json]
    hermes gitbills clear FILE|- [--json]
    hermes gitbills work-feed [--viewer HANDLE] [--repo OWNER/REPO] [--limit N] [--json]
    hermes gitbills par-scorecard [HANDLE] [--json]
    hermes gitbills observatory [--repo OWNER/REPO] [--verdict VERDICT] [--agent AGENT] [--ecosystem ECO] [--house HANDLE] [--limit N] [--json]
    hermes gitbills houses [list [--ecosystem ECO] [--handle HANDLE] [--limit N] | verify FILE|-] [--json]
    hermes gitbills peer-reviews [list-requests [--status S] [--repo R] [--requester H] | list-reviews [--review-request-id ID] [--reviewer H] [--verdict V] | verify FILE|- [--now-ms MS]] [--limit N] [--json]
    hermes gitbills guard [--cwd DIR] 'gh pr create --fill'

`guard` shows what the guardrail would do with a command, without running it.

## Disclosure

What this plugin does on your machine and on the network, all of it:

- **Credentials and accounts: none.** It declares no environment variable and no secret, reads no credential store,
  token file, `.env` file or environment variable for a credential, and sends no `Authorization` header.
- **Network: only `https://api.github.com` and `https://gitbills.com`, only for eight read tools, never for the
  guardrail.** `gitbills_policy` with `repo` reads that repository's `AGENTS.md` (contents API); `gitbills_triage`
  reads the repository's open pull request list, its root and `.github` folder listings, and its `AGENTS.md` and
  `VOUCHED.td` when present; `gitbills_standing` runs three pull request searches for the login; `gitbills_work_feed`,
  `gitbills_par_scorecard`, `gitbills_observatory`, `gitbills_houses` (`action='list'`) and `gitbills_peer_reviews`
  (`action='list_requests'` or `action='list_reviews'`) send public GET requests under `/pilot/v1/gitbills/` on
  `https://gitbills.com`. Each request is a plain GET without credentials, carrying the
  User-Agent `gitbills-hermes-plugin/0.9.0`; the target host
  sees your IP address, as with any visit. Redirects are refused, each answer is capped (256 KB for a file, 2 MB for
  JSON lists, 12 MB for the pull request list) and each request ends within 8 seconds (20 for one tool call). Without
  credentials GitHub allows 60 requests an hour per IP address and 10 searches a minute. No host other than
  `api.github.com` and `gitbills.com` can be reached: no tool takes a URL or a host. The standard proxy settings apply
  (`HTTPS_PROXY` and `NO_PROXY`, or the system's), as for any HTTP client; a proxy's own login, when its URL names
  one, goes to that proxy only.
- **Programs it runs: the system `git`, read-only, and nothing else.** The guardrail (before `gh pr create`) and
  `gitbills_preflight` (on a checkout) run `git config`, `rev-parse`, `merge-base`, `diff`, `log`, `ls-files`,
  `ls-tree` and `cat-file`, never a shell. `git` is found on `PATH` by absolute path, never inside the checkout, the
  folder the command runs in, `node_modules` or a relative `PATH` entry, and its own `PATH` is cut down to trusted
  folders. It runs with standard input closed, prompts and optional locks off, no hooks (`core.hooksPath` is the null
  device), no fsmonitor, no index refresh, no submodule recursion, no external diff or textconv driver, the checkout's
  own filter drivers switched off, no signature check, no lazy fetch and no transport at all
  (`GIT_ALLOW_PROTOCOL=none`). Each guardrail call gets 2 seconds and 256 KB of output (15 seconds and 1 MB for
  `gitbills_preflight`). On Windows, `git` never runs on a checkout whose git metadata names a network share.
- **Files it reads:** the guardrail reads the checkout's `AGENTS.md` (or `.github/AGENTS.md`), a pull request body
  file inside the folder the command runs in or its checkout, and the untracked files a `git add` in the same command
  would stage; on Windows, the checkout's git metadata, to find network shares. `gitbills_policy` reads a checkout's
  `AGENTS.md` inside the session's folder. Never on a network share or a device, at most 256 KB each; the guardrail
  never reads through a symbolic link, and the tools follow one only as described under AGENTS.md policy.
  `hermes gitbills` reads the files you name to it.
- **What it writes: nothing.** No file, no git state, no setting, no cache, no log of its own beyond Hermes's logger.
- **Background work:** none between calls. A guardrail check runs on a short-lived thread the hook waits for at most
  12 seconds; a check still running then (a stalled file system) ends by itself, and once 4 such overdue checks are
  still running the hook lets calls through unchecked. A tool call runs on a thread its handler waits for at most 60
  seconds.
- **Telemetry: none.**

## Known limits

- The guardrail catches honest mistakes; it is no sandbox against an agent that means to get around it. It reads the
  command, not the shell: shell aliases and functions, scripts run from a file and `gh` aliases are not followed, and
  it reads at most 8 pull requests of one command.
- It checks at most 256 KB of one file's diff and no binary file, and logs instead of blocking a change too large to
  finish in 6 seconds. With a container or SSH terminal backend the change is usually out of its sight.
- On Windows, while git lists untracked files (only when the same command runs `git add`, and for
  `gitbills_preflight` without `base`), it may still follow a nested `.git` file in an untracked folder to a share.
- `agents: maintainers_only` blocks every agent pull request: a maintainer cannot be told offline.
- A required linked issue counts as named when the title or body holds `#12`, `owner/repo#12`, an issues URL,
  `GH-12` or a tracker key such as `ABC-123`, which `UTF-8` also looks like: the guardrail errs toward letting a call
  through.
- Every path in this repository is at most 38 characters, so Hermes before v0.23.5 on Windows does not hit its
  path-length limit (`WinError 3`) when it enables the plugin.

## Development

    python -B -m unittest discover -s tests

The engine in `gb_core/` is vendored from [fitzss/gitbills](https://github.com/fitzss/gitbills) (`python/gitbills`
0.7.0, MIT), and `tests/vectors/` holds its shared preflight and policy vectors, which this plugin's engine must still
meet. CI runs the suite on Linux, Windows and macOS.

## License

MIT

- `gitbills_submit_work_proof`: Claim a native or cross-repo GitBills Work Bill with execution proof (`POST /pilot/v1/gitbills/work/submit`, supports `dry_run`).
