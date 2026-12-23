#!/usr/bin/env bash
# Exercise the publication guards without a registry or GitHub credentials.
set -euo pipefail
script="$PWD/.github/scripts/publish.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir -p dist/candidate/{image,files}
export GITHUB_REPOSITORY=jacobeatsspam/cilium-knock-controller GITHUB_EVENT_NAME=push
export GITHUB_SHA=abc GITHUB_RUN_ID=123 CANDIDATE_ID=456
export GITHUB_REF=refs/heads/main VERSION=dev
echo '{"manifests":[{"digest":"sha256:test"}]}' >dist/candidate/image/index.json

gh() {
	case "$*" in
	api*/commits/*) echo "${TIP:-abc}" ;;
	api*/releases*) cat releases.json ;;
	"release upload "*)
		shift 3
		for file in "$@"; do
			echo "${file##*/}" >>writes
			jq --arg name "${file##*/}" --arg digest "sha256:$(sha256sum "$file" | cut -d' ' -f1)" \
				'.[0].assets += [{name:$name, state:"uploaded", digest:$digest}]' releases.json >next.json
			mv next.json releases.json
		done
		;;
	"release edit "*)
		echo published >>writes
		jq '.[0].draft=false' releases.json >next.json
		mv next.json releases.json
		;;
	*)
		echo "Unexpected GitHub write" >>writes
		return 1
		;;
	esac
}
oras() {
	local ref=${!#} tag
	tag=${ref##*:}
	if [[ $ref == "ghcr.io/$GITHUB_REPOSITORY/helm:"* ]]; then tag="helm-$tag"; fi
	case "$1" in
	resolve)
		if [[ $2 == --oci-layout ]]; then
			[[ $ref == "dist/candidate/helm:$VERSION" ]] || return 1
			echo sha256:chart
		elif [[ -f $tag ]]; then
			cat "$tag"
		else
			echo "manifest: not found" >&2
			return 1
		fi
		;;
	cp)
		echo "$tag" >>writes
		echo "${3##*@}" >"$tag"
		;;
	*) return 1 ;;
	esac
}
export -f gh oras

TIP=new bash "$script" registry
test "$(cat writes)" = sha-abc
bash "$script" registry
test "$(cat writes)" = $'sha-abc\nlatest'

export GITHUB_REF_NAME=v1.2.3 GITHUB_REF=refs/tags/v1.2.3 VERSION=1.2.3
(
	cd dist/candidate/files
	touch cilium-knock-controller-1.2.3{.tgz,-linux-amd64,-linux-arm64}
	sha256sum cilium-* >SHA256SUMS
)
: >writes
echo '[]' >releases.json
if TIP=moved bash "$script" registry; then exit 1; fi
echo sha256:conflict >v1.2.3
if bash "$script" registry; then exit 1; fi
test ! -s writes
echo sha256:test >v1.2.3
echo sha256:conflict >helm-1.2.3
if bash "$script" registry; then exit 1; fi
test ! -s writes
mv helm-1.2.3 conflict
if bash "$script" release; then exit 1; fi
bash "$script" registry
bash "$script" registry
test "$(cat writes)" = $'1.2.3\nhelm-1.2.3'
test "$(cat helm-1.2.3)" = sha256:chart

: >writes
echo '[{"tag_name":"v1.2.3","name":"Cilium Knock Controller v1.2.3","target_commitish":"abc",
 "body":"<!-- candidate 123/456 sha256:test -->","draft":true,
 "assets":[{"name":"SHA256SUMS","state":"uploaded","digest":"sha256:conflict"}]}]' >releases.json
if bash "$script" release; then exit 1; fi
test ! -s writes

# Resume a draft with one correct asset, then retry the completed release.
hash=$(sha256sum dist/candidate/files/SHA256SUMS | cut -d' ' -f1)
sed -i "s/sha256:conflict/sha256:$hash/" releases.json
: >writes
bash "$script" release
bash "$script" release
printf '%s\n' cilium-knock-controller-1.2.3{-linux-amd64,-linux-arm64,.tgz} published | diff -u - writes

# Only an explicit prune may publish an empty catalog.
root=${script%/.github/scripts/publish.sh}
ln -s "$root/internal" internal
ln -s "$root/.github" .github
curl() {
	printf '%s\n' 'entries: {cilium-knock-controller: [{version: 0.1.3, digest: old, urls: [old.tgz]}]}' >"${!#}"
}
export -f curl
export GITHUB_REF_TYPE=branch
if PRUNE=false bash .github/scripts/catalog.sh <<<'[]'; then exit 1; fi
mv dist/site refused
PRUNE=true bash .github/scripts/catalog.sh <<<'[]'
yq -e '.entries | length == 0' dist/site/index.yaml
if grep -Fq '.tgz' dist/site/index.html; then exit 1; fi
