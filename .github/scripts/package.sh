#!/usr/bin/env bash
set -euo pipefail

name=cilium-knock-controller
out=dist/candidate/files
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R deploy/helm "$work/chart"
cp LICENSE "$work/chart/"
helm package "$work/chart" --version "$VERSION" --app-version "$VERSION" -d "$out"
chart="$out/$name-$VERSION.tgz"
helm lint --strict "$chart"
tar -xOzf "$chart" "$name/LICENSE" | cmp - LICENSE
helm template check "$chart" | yq eval-all -e '
	select(.kind == "Deployment") | .spec.template.spec.containers[0].image ==
	("ghcr.io/jacobeatsspam/cilium-knock-controller:" + strenv(VERSION))' -

cd "$out"
# Stage the exact archive once. Helm push would append the chart name to /helm.
file="$name-$VERSION.tgz"
helm show chart "$file" | yq -o=json >"$work/chart.json"
oras push --oci-layout "../helm:$VERSION" \
	--config "$work/chart.json:application/vnd.cncf.helm.config.v1+json" \
	--annotation "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
	--annotation "org.opencontainers.image.description=Helm chart. Use helm pull oci://ghcr.io/$GITHUB_REPOSITORY/helm --version $VERSION" \
	"$file:application/vnd.cncf.helm.chart.content.v1.tar+gzip"

for arch in amd64 arm64; do
	cp "../fs/linux_$arch/controller" "$name-$VERSION-linux-$arch"
done
sha256sum "$name-$VERSION-linux-"{amd64,arm64} "$file" >SHA256SUMS
sha256sum -c SHA256SUMS
