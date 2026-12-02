#!/bin/sh
set -e
R=CorbanuCore/CorbanuTerminal; O=replay-out; mkdir -p $O
gh api repos/$R/issues/937 --jq '{state,state_reason,closed_at}' > $O/issue-937.json
gh api "repos/$R/issues/937/comments?per_page=100" --jq '[.[]|{user:.user.login,created_at,html_url}]' > $O/comments.json
gh api repos/$R/pulls/986 --jq '{user:.user.login,created_at,merged_at,merge_commit_sha}' > $O/pr-986.json
cat $O/*.json
