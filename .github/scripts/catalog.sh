#!/usr/bin/env bash
set -euo pipefail

repo=jacobeatsspam/cilium-knock-controller
name=cilium-knock-controller
site=dist/site
mkdir -p dist
mkdir "$site"
cp internal/knock/logo.svg "$site/"
curl --retry 3 -fsS https://jacobeatsspam.github.io/cilium-knock-controller/index.yaml -o dist/prior.yaml

# Read all pages of GitHub release metadata. Only numeric, published releases qualify.
jq -sr 'if length == 0 or any(.[]; type != "array") then error("missing release list") else . end |
	.[][] | select(.draft == false and .prerelease == false) | .tag_name |
	select(test("^v(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$")) | .[1:]' |
	sort -Vr >dist/versions
if [[ ${PRUNE:-false} != true ]]; then test -s dist/versions; fi
if [[ ${GITHUB_REF_TYPE:-} == tag ]]; then grep -Fxq "${GITHUB_REF_NAME#v}" dist/versions; fi

: >dist/downloads
while read -r version; do
	file="$name-$version.tgz"
	url="https://github.com/$repo/releases/download/v$version"
	curl --retry 3 -fsSL "$url/$file" -o "$site/$file"
	curl --retry 3 -fsSL "$url/SHA256SUMS" -o dist/SHA256SUMS
	(cd "$site" && sha256sum "$file") | grep -Fx -f - dist/SHA256SUMS
	helm show chart "$site/$file" | VERSION="$version" yq -e '
		.name == "cilium-knock-controller" and .version == strenv(VERSION) and .appVersion == strenv(VERSION)' - >/dev/null
	helm template check "$site/$file" | IMAGE="ghcr.io/$repo:$version" yq eval-all -e '
		select(.kind == "Deployment") | .spec.template.spec.containers[0].image == strenv(IMAGE)' - >/dev/null
	printf '<li><a href="%s">%s</a> · <a href="https://github.com/%s/releases/tag/v%s">Notes and checksums</a></li>\n' \
		"$file" "$file" "$repo" "$version" >>dist/downloads
done <dist/versions

helm repo index "$site"
sed '/<!-- downloads -->/r dist/downloads' .github/helm/index.html >"$site/index.html"
# Pruning only permits missing versions. Retained archives must still match.
for index in dist/prior.yaml "$site/index.yaml"; do
	yq -o=json "$index" | jq -r '
		if (.entries | type) != "object" then error("invalid Helm index") else .entries end |
		(."cilium-knock-controller" // [])[] | [.version, .digest, .urls[0]] | @tsv' |
		sort -Vr >"dist/${index##*/}.tsv"
done
cut -f1 dist/index.yaml.tsv | diff -u dist/versions -
while read -r entry; do
	version=${entry%%$'\t'*}
	if [[ ${PRUNE:-false} == true ]] && ! grep -Fxq "$version" dist/versions; then continue; fi
	grep -Fxq "$entry" dist/index.yaml.tsv || {
		echo "Missing or changed chart $version" >&2
		exit 1
	}
done <dist/prior.yaml.tsv
