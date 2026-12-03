# Stop report / issuer disposition request: Close Issue937 Bash Arithmetic Command-Substitution Classifier Gap

- **Task:** `task_f0e47b9ccd18fbdd62d9d742a2b1a617` · **Date:** 2026-12-02 · **Task record updatedAt (Task Node):** 2026-10-18T12:42:12Z · **Source:** https://github.com/CorbanuCore/CorbanuTerminal/issues/937
- **Upstream main at capture:** `5c05a8bb80359f57f589a1b9a2b558147a075650` (2026-11-24T07:46:14Z) · raw readbacks in `raw/`, captured 2026-12-02T10:11:17Z

## Ownership and sequencing (sources)
- #937 filed 2026-10-16T12:52:34Z (@IridiumMaster). 2026-10-16T13:33:52Z: owner decision D33 queued (A/B/C).
- 2026-10-19T18:35:04Z: owner decision recorded on the issue — **D33 option B** (variables filled from command output or `read` in the same script are treated like `eval`).
- #986 (@IridiumMaster) opened 2026-10-19T21:29:43Z, merged **2026-10-20T08:22:17Z** as `f143d518ea9d78a0b4764e68b40dc84b421a96ca` (base `388e619a4a`), after owner sign-off D57(b)/D58. It adds `tainted_action/arithmetic.rs` (+2626), `arithmetic_tests.rs` (+767) and docs.
- Issue closed 2026-10-20T08:22:18Z; GraphQL `closedByPullRequestsReferences` and the CLOSED_EVENT closer both name **#986**. `raw/issue-937-closers.json`

## Actual blocker
The task's design-decision step was answered by the owner (D33 B) and the maintainer implemented, reviewed (5 rounds) and merged the fix (#986) on 2026-10-20. The issue is closed as completed. A citadelculture PR now would duplicate #986. The task's decision-packet branch applies only if the maintainer design decision is unavailable; it was available (D33 B), so that branch does not cover this closure.

## Work performed
- 2026-12-02: this source recheck of the issue, its comments, closing events, the PR search and the PR records/diffs listed above (`raw/`).
- No code, tests or PR were produced on this engineering side for this task. Earlier operator-side preparation referenced in the task record is not included here and is not claimed.
- Nothing here claims an implementation, a test result, or any part of the PRs named above.

## Proof limits
Upstream tests were not re-run. Ownership and dates come from the GitHub API records in `raw/`; the task contract (accepted on the Task Node) is not reproduced here.

## Requested issuer disposition
This is a request for issuer disposition, not a claim of contract completion. The accepted task contract requires an own PR/patch with executed evidence and contains no stop-report completion alternative; no amendment or hold release has been issued. The source evidence above shows the scope was absorbed upstream, so a new PR would duplicate merged work. Requested: the issuer either (a) amends/releases the task on this evidence, or (b) cancels it. No reward is claimed for the upstream fix.

## Replay
`./replay.sh` re-fetches the same GitHub API records (needs `gh` auth) into `replay-out/` for comparison with `raw/`.


_Corrected 2026-12-03: removed an earlier assertion that a stop/decision-packet clause permits this closure._
