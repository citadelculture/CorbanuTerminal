#!/bin/sh
set -e
R=CorbanuCore/CorbanuTerminal; O=replay-out; mkdir -p $O
gh api repos/$R/issues/928 --jq '{state,state_reason,closed_at}' > $O/issue-928.json
gh api "repos/$R/issues/928/comments?per_page=100" --jq '[.[]|{user:.user.login,created_at,html_url}]' > $O/comments.json
gh api repos/$R/pulls/991 --jq '{user:.user.login,created_at,merged_at,merge_commit_sha}' > $O/pr-991.json
gh api repos/$R/pulls/1225 --jq '{user:.user.login,created_at,merged_at,merge_commit_sha}' > $O/pr-1225.json
gh api repos/$R/pulls/1272 --jq '{user:.user.login,created_at,merged_at,merge_commit_sha}' > $O/pr-1272.json
cat $O/*.json
