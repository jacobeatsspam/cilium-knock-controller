#!/usr/bin/env bash
set -euo pipefail

[[ $GITHUB_REPOSITORY == jacobeatsspam/cilium-knock-controller && $GITHUB_EVENT_NAME == push ]]
api="repos/$GITHUB_REPOSITORY"
image="ghcr.io/$GITHUB_REPOSITORY"
layout=dist/candidate/image
digest=$(jq -er '.manifests[0].digest' "$layout/index.json")
tip() {
	gh api "$api/commits/$GITHUB_REF" --jq .sha
}

# Compare every existing asset before adding anything to a partial draft.
inspect_release() {
	release=$(gh api --paginate "$api/releases?per_page=100" |
		jq -cs --arg tag "$GITHUB_REF_NAME" 'flatten | map(select(.tag_name == $tag)) |
			if length > 1 then error("duplicate releases") else .[0] end')
	missing=()
	if [[ $release == null ]]; then return; fi
	jq -e --arg title "$title" --arg marker "$marker" '
		.name == $title and .target_commitish == env.GITHUB_SHA and (.prerelease | not) and
		(.body | contains($marker)) and all(.assets[]; .state == "uploaded")
	' <<<"$release" >/dev/null
	for file in "${files[@]}"; do
		got=$(jq -r --arg name "${file##*/}" '.assets[] | select(.name == $name).digest' <<<"$release")
		if [[ -z $got ]]; then
			missing+=("$file")
		elif [[ $got != "sha256:$(sha256sum "$file" | cut -d' ' -f1)" ]]; then
			echo "Conflicting release asset $file" >&2
			exit 1
		fi
	done
	[[ $(jq '.assets | length' <<<"$release") == $((4 - ${#missing[@]})) ]]
	if ((${#missing[@]})); then jq -e .draft <<<"$release" >/dev/null; fi
}

# Check all immutable destinations before writing any of them.
pending=()
declare -A sources
check_target() {
	local ref=$1 source=$2 current
	if current=$(oras resolve "$ref" 2>&1); then
		[[ $current == "${source##*@}" ]] || {
			echo "Conflicting artifact $ref" >&2
			exit 1
		}
	elif [[ $current == *": not found" || $current == *"404 Not Found"* ]]; then
		pending+=("$ref")
		sources[$ref]=$source
	else
		echo "Cannot inspect $ref: $current" >&2
		exit 1
	fi
}

if [[ $GITHUB_REF == refs/heads/main && $VERSION == dev ]]; then
	check_target "$image:sha-$GITHUB_SHA" "$layout@$digest"
else
	[[ $GITHUB_REF == "refs/tags/v$VERSION" && $(tip) == "$GITHUB_SHA" ]]
	title="Cilium Knock Controller $GITHUB_REF_NAME"
	marker="<!-- candidate $GITHUB_RUN_ID/$CANDIDATE_ID $digest -->"
	base="dist/candidate/files/cilium-knock-controller-$VERSION"
	files=("$base-linux-amd64" "$base-linux-arm64" "$base.tgz" dist/candidate/files/SHA256SUMS)
	(cd dist/candidate/files && sha256sum -c SHA256SUMS)
	inspect_release
	chart_digest=$(oras resolve --oci-layout "dist/candidate/helm:$VERSION")
	check_target "$image:$VERSION" "$layout@$digest"
	check_target "$image:v$VERSION" "$layout@$digest"
	check_target "$image/helm:$VERSION" "dist/candidate/helm@$chart_digest"
fi

if [[ $1 == registry ]]; then
	for ref in "${pending[@]}"; do
		oras cp --from-oci-layout "${sources[$ref]}" "$ref"
		test "$(oras resolve "$ref")" = "${sources[$ref]##*@}"
	done
	if [[ $VERSION == dev ]]; then
		head=$(tip)
		if [[ $head != "$GITHUB_SHA" ]]; then
			echo "Skipping latest because main now points to $head."
			exit 0
		fi
		oras cp --from-oci-layout "$layout@$digest" "$image:latest"
		test "$(oras resolve "$image:latest")" = "$digest"
		head=$(tip)
		if [[ $head != "$GITHUB_SHA" ]]; then
			echo "::warning::main advanced during promotion. The next validated run will refresh latest."
		fi
	fi
	exit 0
fi

[[ $1 == release && $VERSION != dev && ${#pending[@]} == 0 ]]
if [[ $release == null ]]; then
	gh release create "$GITHUB_REF_NAME" --verify-tag --draft --target "$GITHUB_SHA" \
		--title "$title" --generate-notes --notes "$marker"
	inspect_release
fi
if ((${#missing[@]})); then
	gh release upload "$GITHUB_REF_NAME" "${missing[@]}"
	inspect_release
fi
[[ $release != null && ${#missing[@]} == 0 && $(tip) == "$GITHUB_SHA" ]]
if jq -e .draft <<<"$release" >/dev/null; then
	gh release edit "$GITHUB_REF_NAME" --draft=false --verify-tag
	inspect_release
	jq -e '.draft == false' <<<"$release" >/dev/null
fi
