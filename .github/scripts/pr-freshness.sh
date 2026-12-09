#!/usr/bin/env bash
# Set the "pr-freshness" commit status on every open PR into BASE: failure once
# the PR head is PR_BEHIND_LIMIT or more commits behind BASE, success otherwise.
# Statuses are written only when they change. DRY_RUN=1 prints instead.
set -euo pipefail

REPO="${GITHUB_REPOSITORY:?set GITHUB_REPOSITORY to owner/name}"
BASE="${PR_FRESHNESS_BASE:-master}"
LIMIT="${PR_BEHIND_LIMIT:-}"
CONTEXT="pr-freshness"
DRY_RUN="${DRY_RUN:-0}"
TARGET_URL="${GITHUB_SERVER_URL:-https://github.com}/${REPO}/actions/runs/${GITHUB_RUN_ID:-0}"
REMOTE="${PR_FRESHNESS_REMOTE:-https://github.com/$REPO}"
WORK="${RUNNER_TEMP:-$(mktemp -d)}/pr-freshness.git"

if [[ ! "$LIMIT" =~ ^[1-9][0-9]*$ ]]; then
    echo "::error::Set the PR_BEHIND_LIMIT repository secret to a positive whole number (Settings > Secrets and variables > Actions)"
    exit 2
fi

# shellcheck disable=SC2016 # GraphQL variables, not shell
prs=$(gh api graphql --paginate \
    -f owner="${REPO%/*}" -f name="${REPO#*/}" -f base="$BASE" -f ctx="$CONTEXT" \
    -f query='
query($owner: String!, $name: String!, $base: String!, $ctx: String!, $endCursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(states: OPEN, baseRefName: $base, first: 100, after: $endCursor) {
      pageInfo { hasNextPage endCursor }
      nodes {
        number
        headRefOid
        commits(last: 1) { nodes { commit { oid status { context(name: $ctx) { state } } } } }
      }
    }
  }
}' \
    --jq '.data.repository.pullRequests.nodes[]
          | [.number, .headRefOid, (.commits.nodes[0].commit.oid // ""),
             ((.commits.nodes[0].commit.status.context.state // "none") | ascii_downcase)]
          | @tsv')

rm -rf "$WORK"
git clone -q --bare --filter=tree:0 --single-branch --branch "$BASE" --no-tags \
    "$REMOTE" "$WORK"
base_sha=$(git -C "$WORK" rev-parse "refs/heads/$BASE")

refspecs=()
while IFS=$'\t' read -r num _; do
    if [ -n "$num" ]; then
        refspecs+=("+refs/pull/$num/head:refs/pr/$num")
    fi
done <<< "$prs"
if [ "${#refspecs[@]}" -gt 0 ]; then
    git -C "$WORK" fetch -q --no-tags origin "${refspecs[@]}"
fi

checked=0
stale=0
posted=0
failed=0
while IFS=$'\t' read -r num head status_oid state; do
    if [ -z "$num" ]; then
        continue
    fi
    sha=$(git -C "$WORK" rev-parse -q --verify "refs/pr/$num^{commit}") || continue
    # A push landed after the query; that push's own run handles the new head.
    if [ "$sha" != "$head" ]; then
        continue
    fi
    current="$state"
    if [ "$status_oid" != "$head" ]; then
        current="none"
    fi
    behind=$(git -C "$WORK" rev-list --count "$sha..$base_sha")
    checked=$((checked + 1))
    if [ "$behind" -ge "$LIMIT" ]; then
        want="failure"
        desc="$LIMIT or more commits behind $BASE: rebase or merge $BASE"
        stale=$((stale + 1))
        echo "PR #$num: $behind behind"
    else
        want="success"
        desc="Fewer than $LIMIT commits behind $BASE"
    fi
    if [ "$current" = "$want" ]; then
        continue
    fi
    if [ "$DRY_RUN" = "1" ]; then
        echo "would set PR #$num $head: $current -> $want"
        continue
    fi
    if gh api -X POST "repos/$REPO/statuses/$head" -f state="$want" \
            -f context="$CONTEXT" -f description="$desc" \
            -f target_url="$TARGET_URL" > /dev/null; then
        posted=$((posted + 1))
        echo "PR #$num: $current -> $want"
    else
        failed=$((failed + 1))
        echo "::warning::could not set $CONTEXT on PR #$num"
    fi
    # Stay under GitHub's secondary rate limit on content creation.
    sleep 1
done <<< "$prs"

echo "Checked $checked open PRs into $BASE ($base_sha): $stale at or over the limit, $posted statuses updated."
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    echo "Checked $checked open PRs: $stale are PR_BEHIND_LIMIT or more commits behind \`$BASE\`, $posted statuses updated." \
        >> "$GITHUB_STEP_SUMMARY"
fi
if [ "$failed" -gt 0 ]; then
    exit 1
fi
