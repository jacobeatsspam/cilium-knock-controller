#!/usr/bin/env bash
set -euo pipefail

api="repos/$GITHUB_REPOSITORY/actions"
run="$api/runs/$GITHUB_RUN_ID"
metadata=$(gh api "$run/artifacts?name=candidate")
if [[ ${1:-} == retry ]] && jq -e '.total_count == 0' <<<"$metadata" >/dev/null; then
	# A retry can build only if no earlier attempt could have published.
	gh api --paginate "$run/jobs?filter=all&per_page=100" |
		jq -se --argjson attempt "$GITHUB_RUN_ATTEMPT" '
			all(.[].jobs[]; .name != "registry" or .run_attempt >= $attempt or .conclusion == "skipped")
		' >/dev/null
	exit 0
fi
artifact=$(jq -er '.artifacts | select(length == 1) | .[0] | select(.expired == false) |
	[.id,.digest] | @tsv' <<<"$metadata")
read -r id digest <<<"$artifact"
[[ $id =~ ^[0-9]+$ && $digest =~ ^sha256:[a-f0-9]{64}$ ]]
if [[ -n ${CANDIDATE_ID:-} ]]; then test "$id" = "$CANDIDATE_ID"; fi
zip="$RUNNER_TEMP/candidate.zip"
gh api "$api/artifacts/$id/zip" >"$zip"
echo "${digest#sha256:}  $zip" | sha256sum -c -
mkdir -p dist
unzip -p "$zip" candidate.tar | tar -xf - -C dist
echo "id=$id" >>"$GITHUB_OUTPUT"
