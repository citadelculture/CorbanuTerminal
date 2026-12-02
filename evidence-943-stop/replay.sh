#!/bin/sh
set -e
R=CorbanuCore/CorbanuTerminal; O=replay-out; mkdir -p $O
gh api repos/$R/issues/943 --jq '{state,state_reason,closed_at}' > $O/issue-943.json
gh api "repos/$R/issues/943/comments?per_page=100" --jq '[.[]|{user:.user.login,created_at,html_url}]' > $O/comments.json
gh api repos/$R/pulls/1502 --jq '{user:.user.login,created_at,merged_at,merge_commit_sha}' > $O/pr-1502.json
gh api repos/$R/pulls/1503 --jq '{user:.user.login,created_at,merged_at,merge_commit_sha}' > $O/pr-1503.json
gh api repos/$R/pulls/1510 --jq '{user:.user.login,created_at,merged_at,merge_commit_sha}' > $O/pr-1510.json
gh api repos/$R/pulls/1551 --jq '{user:.user.login,created_at,merged_at,merge_commit_sha}' > $O/pr-1551.json
cat $O/*.json
