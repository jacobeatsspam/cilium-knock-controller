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
jq -r '.[] | select(.draft == false and .prerelease == false) | .tag_name |
	select(test("^v(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$")) | .[1:]' |
	sort -Vr >dist/versions
test -s dist/versions
if [[ ${GITHUB_REF_TYPE:-} == tag ]]; then grep -Fxq "${GITHUB_REF_NAME#v}" dist/versions; fi

while read -r version; do
	file="$name-$version.tgz"
	url="https://github.com/$repo/releases/download/v$version"
	curl --retry 3 -fsSL "$url/$file" -o "$site/$file"
	curl --retry 3 -fsSL "$url/SHA256SUMS" -o dist/SHA256SUMS
	(cd "$site" && sha256sum "$file") | grep -Fx -f - dist/SHA256SUMS
	helm show chart "$site/$file" | VERSION="$version" yq -e '
		.name == "cilium-knock-controller" and .version == strenv(VERSION) and .appVersion == strenv(VERSION)' - >/dev/null
	# Published archives retain the image path used at release time.
	case "$version" in
	0.1.1) image=ghcr.io/jacobeatsspam/docker/cilium-knock-controller ;;
	0.1.2 | 0.1.3) image="ghcr.io/$repo/docker" ;;
	*) image="ghcr.io/$repo" ;;
	esac
	helm template check "$site/$file" | IMAGE="$image:$version" yq eval-all -e '
		select(.kind == "Deployment") | .spec.template.spec.containers[0].image == strenv(IMAGE)' - >/dev/null
	printf '<li><a href="%s">%s</a> · <a href="https://github.com/%s/releases/tag/v%s">Notes and checksums</a></li>\n' \
		"$file" "$file" "$repo" "$version" >>dist/downloads
done <dist/versions

helm repo index "$site"
sed '/<!-- downloads -->/r dist/downloads' .github/helm/index.html >"$site/index.html"
# Refuse to drop an existing URL or silently change its archive.
for index in dist/prior.yaml "$site/index.yaml"; do
	yq -er '.entries."cilium-knock-controller"[] | [.version, .digest, .urls[0]] | @tsv' "$index" |
		sort -Vr >"dist/${index##*/}.tsv"
done
grep -Fx -f dist/prior.yaml.tsv dist/index.yaml.tsv | diff -u dist/prior.yaml.tsv -
cut -f1 dist/index.yaml.tsv | diff -u dist/versions -
