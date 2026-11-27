#!/usr/bin/env bash
# Open (or comment on) the automation-failure issue. Needs GH_TOKEN with issues: write, GH_REPO,
# RUN_URL, WORKFLOW_LABEL. Inputs come from env only; nothing is interpolated by the workflow.
set -euo pipefail
gh label create automation-failure --color B60205 --description "Scheduled job failed" 2>/dev/null || true
body="${WORKFLOW_LABEL} failed at $(date -u +%FT%TZ). Run: ${RUN_URL}"
existing=$(gh issue list --label automation-failure --state open --json number --jq '.[0].number // empty')
if [ -n "$existing" ]; then
  gh issue comment "$existing" --body "$body"
else
  gh issue create --title "Scheduled monitoring failed" --label automation-failure \
    --assignee "$GITHUB_REPOSITORY_OWNER" \
    --body "$body"$'\n\n'"Close this issue once fixed; the next failure opens a new one."
fi
