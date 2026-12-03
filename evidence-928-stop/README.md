# Stop report / issuer disposition request: Ship Issue928 AppServerStartupLock Drop Unlock With Regression Tests

- **Task:** `task_35c36e4b5f60449065cb99f58ea6d65e` · **Date:** 2026-12-02 · **Task record updatedAt (Task Node):** 2026-10-19T22:18:28Z · **Source:** https://github.com/CorbanuCore/CorbanuTerminal/issues/928
- **Upstream main at capture:** `5c05a8bb80359f57f589a1b9a2b558147a075650` (2026-11-24T07:46:14Z) · raw readbacks in `raw/`, captured 2026-12-02T10:11:17Z

## Ownership and sequencing (sources)
- #928 filed 2026-10-16T11:55:18Z, listing `app-server-transport/src/transport/unix_socket.rs` among close-only locks.
- #991 (@bradsbots) opened **2026-10-19T22:22:50Z**, merged **2026-10-21T22:30:57Z** as `78e47e2eed65ce32bea553a81690f634c155a119`: adds `impl Drop for AppServerStartupLock { … let _ = self.file.unlock(); }` in `unix_socket.rs` (+12/−2) plus forked-child tests in `unix_socket_tests.rs` (+61). Diff in `raw/pr-991-files.json`.
- Follow-up tests by the same author: #1225 (merged 2026-10-21T17:43:35Z, `9d89679e2b`) and #1272 (merged 2026-10-22T02:31:58Z, `ef963649a7`).
- Issue closed manually 2026-10-28T05:41:10Z by @IridiumMaster; closing comment 2026-10-28T05:41:09Z says every item is done. GraphQL lists no closing PR (manual close). `raw/issue-928-closers.json`
- citadelculture's credited #928 work covered *other* locks (#950, #994→#1444, #995→#1445, Spool `a527effa66`). None of that is claimed for this task.

## Actual blocker
The exact deliverable — a best-effort unlock in the `AppServerStartupLock` guard's `Drop` with actual-helper tests — was opened by another contributor (#991, 2026-10-19T22:22:50Z) and merged 2026-10-21T22:30:57Z. The issue is closed as completed. A second PR for the same `Drop` would be a duplicate of merged work.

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
