#!/bin/sh
set -e
R=CorbanuCore/CorbanuTerminal; O=replay-out; mkdir -p $O
gh api repos/$R/issues/1448 --jq '{state,state_reason,closed_at}' > $O/issue-1448.json
gh api "repos/$R/issues/1448/comments?per_page=100" --jq '[.[]|{user:.user.login,created_at,html_url}]' > $O/comments.json
gh api repos/$R/pulls/1457 --jq '{user:.user.login,created_at,merged_at,merge_commit_sha}' > $O/pr-1457.json
gh api repos/$R/pulls/1634 --jq '{user:.user.login,created_at,merged_at,merge_commit_sha}' > $O/pr-1634.json
cat $O/*.json
