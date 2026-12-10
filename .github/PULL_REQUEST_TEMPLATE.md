## Summary
- Closes #<issue-number>
- Short description of what changed and why.

## Verification (FAIL -> PASS Proof)
- [ ] `python -B -m unittest discover -s tests -v` passes (including `test_hygiene.py`)
- [ ] All paths <= 38 chars, plain ASCII, LF only, no tabs, stdlib only
- [ ] Ran `uvx --from gitbills==0.16.0 gitbills prove` or MCP `gitbills_pr_xray` (`https://gitbills.com/mcp`)

<!-- Paste gitbills preflight / prove receipt below (optional: add `GitBills-Clearing-Tx: <tx_id>` for $0 self-vouch) -->
