#!/usr/bin/env bash
set -euo pipefail

cd dist/candidate
blob() {
	[[ $1 =~ ^sha256:[a-f0-9]{64}$ ]] || exit 1
	local path="image/blobs/sha256/${1#sha256:}"
	echo "${1#sha256:}  $path" | sha256sum --check --status || exit 1
	echo "$path"
}

index=$(blob "$(jq -er '.manifests | select(length == 1) | .[0].digest' image/index.json)")
jq -e '[.manifests[] | select(.annotations["vnd.docker.reference.type"] != "attestation-manifest")
	| .platform | .os + "/" + .architecture] | sort == ["linux/amd64","linux/arm64"]' "$index" >/dev/null
for arch in amd64 arm64; do
	binary="fs/linux_$arch/controller"
	test -x "$binary"
	go version -m -json "$binary" | jq -e --arg arch "$arch" '
		.Settings | from_entries | .GOOS == "linux" and .GOARCH == $arch and .CGO_ENABLED == "0"
	' >/dev/null
	manifest=$(blob "$(jq -er --arg a "$arch" '.manifests[] | select(.platform.architecture == $a).digest' "$index")")
	config=$(blob "$(jq -er '.config.digest' "$manifest")")
	jq -e --arg arch "$arch" '
		.os == "linux" and .architecture == $arch and .config.User == "65532:65532" and
		.config.Entrypoint == ["/controller"] and (.config.Labels |
			.["org.opencontainers.image.title"] == "cilium-knock-controller" and
			.["org.opencontainers.image.version"] == env.VERSION and
			.["org.opencontainers.image.revision"] == env.REVISION and
			.["org.opencontainers.image.source"] == "https://github.com/jacobeatsspam/cilium-knock-controller" and
			.["org.opencontainers.image.licenses"] == "MIT")
	' "$config" >/dev/null
	# The scratch image has one COPY layer per file.
	license=$(blob "$(jq -er '.layers | select(length == 2) | .[0].digest' "$manifest")")
	controller=$(blob "$(jq -er '.layers[1].digest' "$manifest")")
	tar -xOzf "$license" LICENSE | cmp - ../../LICENSE
	tar -xOzf "$controller" controller | cmp - "$binary"
done
