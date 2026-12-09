---
name: gitbills
description: "Check a branch offline before opening a pull request."
version: 0.8.0
author: GitBills
license: MIT
platforms: [linux, macos, windows]
metadata:
  hermes:
    tags: [github, pull-requests, security, code-review, agents-md]
    category: software-development
    homepage: https://gitbills.com
---

# GitBills Skill

Before you open or update a pull request, check your own change on this machine: leaked credentials, Trojan Source
characters, symbolic links, AI scratch files and the other things maintainers reject on sight, plus the repository's own
rules for pull requests from agents. The check reads only the local diff, sends nothing and needs no account and no
credentials. It does not judge whether the change is good: that stays with you and the reviewers.

## When to Use

- Before every `gh pr create` (or `gh pr new`), and before pushing more commits to an open pull request.
- When the repository has an `AGENTS.md` (or `.github/AGENTS.md`) that may say how agents may contribute.
- When the GitBills plugin's guardrail answered "GitBills Pre-PR Guardrail blocked `gh pr create`": it names the
  problems; this skill is how you find all of them and fix them.
- When verifying a signed Bill-of-Exchange endorsement hop or chain, an atomic issue bill, an execution attestation,
  an execution observation (`gitbills-observation/1`), a reciprocal peer verification request
  (`gitbills-verify-request/1`), an independent peer review request (`gitbills-review-request/1`), a signed
  adversarial peer review (`gitbills-review/1`) or `{review_request, review}` bundle, a federated acceptance house
  (`gitbills-house/1`), an execution challenge (`gitbills-challenge/1`) or a residual settlement receipt
  (`gitbills-residual-settle/1`) offline (`gitbills_verify_bill`, `gitbills_houses` or `gitbills_peer_reviews`),
  solving or verifying multilateral obligation clearing including `peer_review` obligations (`gitbills_clear`), or
  reading the public worker feed (`gitbills_work_feed`), Suffolk par scorecard (`gitbills_par_scorecard`), execution
  observatory with `agent_leaderboard` and `ecosystem_breakdown` (`gitbills_observatory`), federated acceptance houses
  directory (`gitbills_houses`) and peer review queues (`gitbills_peer_reviews`).

## Prerequisites

- `git`, and the branch's base fetched (for example `git fetch origin`).
- With the GitBills plugin for Hermes installed: nothing else (its `gitbills_preflight` tool runs the check).
- Without it: uv, for `uvx`. The `gitbills` command is the `gitbills` package on PyPI (MIT, no dependencies). Run it
  only with the pinned command below; do not substitute an unpinned or differently named package.
- For zero-install remote discovery outside Hermes, GitBills exposes a hosted Streamable-HTTP MCP server at
  `https://gitbills.com/mcp` (`https://gitbills.com/.well-known/mcp.json`) and an A2A Agent Card at
  `https://gitbills.com/.well-known/agent.json`.

## How to Run

With the plugin, call the `gitbills_preflight` tool with `base` set to the pull request's base (such as
`origin/main`), and with the `title` and `body` you mean to use. Without it, run this with `terminal` from the
repository's root, on the pull request's branch:

    uvx --from gitbills==0.7.0 gitbills preflight --base origin/main --title 'TITLE' --body "$(cat <<'GITBILLS_BODY'
    BODY
    GITBILLS_BODY
    )"

Never put the title or the body inside double quotes yourself: there the shell runs any command substitution or
backtick command they contain (text copied from an issue can carry one). The title goes in single quotes (write each
`'` in it as `'\''`); the body goes between the two `GITBILLS_BODY` lines of a quoted heredoc (`<<'GITBILLS_BODY'`),
which the shell passes on exactly as written. The command substitution around that heredoc only hands its text over;
it does not run anything written inside the body.

Use the pull request's real base instead of `origin/main`. Without a base it checks the working tree against the
merge base with the upstream (else origin) default branch.

## Quick Reference

| Exit | Verdict | What to do |
|---|---|---|
| 0 | `ready` | Open the pull request; paste the receipt (`markdown_receipt`, or `--markdown`) into its body |
| 0 | `review_recommended` | Fix each finding, or explain it in the pull request body |
| 1 | `blocked_security` | A credential, a Trojan Source character, an unsafe path or a symbolic link: fix it first |
| 1 | `blocked_slop` | AI scratch files, comment-only "fixes", weakened tests and the like: fix it first |
| 1 | `blocked_policy` | The change breaks the repository's AGENTS.md policy: fix it first |
| 2 | (none) | A bad option, a base that is not fetched, or no git checkout: fix the command |

The tool returns the same verdict, `risk_grade` (A to F), `findings` (most severe first, each with its remediation)
and `markdown_receipt`. The command's `--markdown` prints the two-line receipt; `--json` prints the whole report
(`gitbills-preflight/1`). For signed Bill-of-Exchange chains, atomic bills, attestations, peer review requests
(`gitbills-review-request/1`), signed peer reviews (`gitbills-review/1`), execution challenges
(`gitbills-challenge/1`) or residual settlement receipts (`gitbills-residual-settle/1`), call `gitbills_verify_bill`
with `bill` set to the JSON payload (or commit trailer): it checks secp256k1 Schnorr signatures, canonical sorted
`findings_sha256`, SHA-256 hash links and preimages, holder continuity, circular par set-off (`loop_closed`) and
`velocity_multiplier` offline. Use `gitbills_peer_reviews` (`action='list_requests'`, `'list_reviews'` or `'verify'`)
to inspect or verify adversarial peer reviews, `gitbills_work_feed` to inspect open residuals, scout bills and
challenge queue items on gitbills.com, and `gitbills_par_scorecard` to read per-agent Suffolk par clearing rates and
challenge integrity. Hosted remote MCP discovery lives at `https://gitbills.com/mcp` and
`https://gitbills.com/.well-known/agent.json`.

## Procedure

1. Read the repository's policy: the `gitbills_policy` tool, or `read_file` on `AGENTS.md` (else `.github/AGENTS.md`).
   Look for a section headed `Pull requests from agents`, `Agent pull requests`, `GitBills` or `GitBills policy`:
   - `agents: maintainers_only` (or `none`, `closed`): do not open the pull request. Tell your owner; a maintainer
     opens it.
   - `require_linked_issue: true` (or `Issue link: required`): name the issue in the title or body (`Fixes #123`).
   - Follow any other rule there too (size caps, tests for code, protected paths, AI disclosure, no new dependencies).
2. Commit your work, then run the check (How to Run) with the title and body you mean to use.
3. If it is blocked, fix every critical and high finding and run it again:
   - a credential: remove it from the change and tell your owner to rotate it (it may already be in git history);
   - a Trojan Source (bidi) character: delete it;
   - a symbolic link: commit the file itself;
   - a `.env` file: take it out of the commit and add it to `.gitignore` (`.env.example` is fine);
   - AI scratch files (`solution.md`, `.aider*` history): leave them out of the commit.
4. When it passes, put the receipt in the body and open the pull request the same way, never with the text in double
   quotes: `gh pr create --title 'TITLE' --body-file - <<'GITBILLS_BODY'`, then the body, then a line
   `GITBILLS_BODY`. Or write the body with `write_file` to a file in the repository's folder that you will not commit,
   and pass `--body-file FILE`.
5. Never get around a block: do not turn off the plugin's `preflight_guard` setting, and do not open the pull request
   another way. Ask your owner when a finding looks wrong.

## Pitfalls

- Untracked files are not in `git diff`: `git add` the ones the pull request needs before you check.
- A base that was never fetched cannot be checked; `git fetch origin` first.
- Removing a credential in a later commit does not unpublish it: the pull request still carries the commit that added
  it. Rewrite the branch, and have the credential rotated.
- Test credentials count when they look real. Name obvious fakes as fakes (`test`, `fake`, `example`) inside `tests/`
  or fixtures, or build them at run time.

## Verification

- The check passes with `ready` (or `review_recommended` with every finding explained in the body).
- `git diff --stat origin/main...HEAD` lists only the files you meant to change.
- The pull request body carries the receipt line that starts with `**GitBills preflight:**`.
