# Stop report / issuer disposition request: Ship Issue1144 Recorded Borrowed-Account Refusal Diagnostic DCO PR

- **Task:** `task_2cf8cbffab3928e948ef2bc9c7b3025f` · **Date:** 2026-12-02 · **Task record updatedAt (Task Node):** 2026-10-21T01:51:09Z · **Source:** https://github.com/CorbanuCore/CorbanuTerminal/issues/1144
- **Upstream main at capture:** `5c05a8bb80359f57f589a1b9a2b558147a075650` (2026-11-24T07:46:14Z) · raw readbacks in `raw/`, captured 2026-12-02T10:11:17Z

## Ownership and sequencing (sources)
- #1144 filed 2026-10-20T20:35:50Z; bullet 1: top-level resume of a borrowed account is refused with an unclear "invalid account name" error.
- #1163 (@IridiumMaster) opened **2026-10-21T01:47:49Z** on base `522deafb85` (the same base this task names), merged **2026-10-21T02:40:32Z** as `fe4dc8762693f9c6811c8bdd7cdff2cd3ef32e24`. Its item 1 refuses the recorded borrowed account "with the account, its owner and the reason named, plus a recovery (`--account <provider>:default` …)" — the bullet-1 diagnostic this task describes. Files in `raw/pr-1163-files.json`.
- Issue closed 2026-10-21T02:40:34Z; GraphQL closer = **#1163**. `raw/issue-1144-closers.json`

## Actual blocker
The maintainer's #1163 (opened 2026-10-21T01:47:49Z, merged 2026-10-21T02:40:32Z) shipped the bullet-1 refusal diagnostic plus bullets 2–4. The issue is closed as completed. A citadelculture PR for the same diagnostic would duplicate merged work.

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
