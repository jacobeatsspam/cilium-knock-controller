#!/usr/bin/env bash
set -euo pipefail

helm lint --strict deploy/helm
if output=$(helm template team.one deploy/helm 2>&1); then
	echo "Expected Helm to reject the dotted release name"
	exit 1
fi
grep -Fq 'release name must not contain dots' <<<"$output"
image=ghcr.io/jacobeatsspam/cilium-knock-controller
helm template team-one deploy/helm --set-string nameOverride=team-one |
	IMAGE="$image:latest" yq eval-all -e 'select(.kind == "Deployment") |
		(.metadata.name == "team-one" and .spec.selector.matchLabels."app.kubernetes.io/name" == "team-one"
		and .spec.template.spec.containers[0].image == strenv(IMAGE))' -
helm template team-one deploy/helm --namespace 123 \
	--set-string config.gatewayClassConfigNamespace=456 |
	yq eval-all -e '
		[.. | select(has("namespace")) | .namespace] |
		(all_c(tag == "!!str") and any_c(. == "123") and any_c(. == "456"))
	' -

pin="$image@sha256:$(printf '%064d' 0)"
helm template check deploy/helm --set-string image.repository="$pin",image.tag=ignored |
	grep -F "image: \"$pin\""
if helm template check deploy/helm --set-string image.repository="$image@sha256:bad" >/dev/null 2>&1; then
	echo 'Malformed image digest accepted' >&2
	exit 1
fi

for path in deploy/kustomize deploy/overlays/cross-namespace deploy/overlays/local; do
	expected="$image:latest"
	policy=Always
	if [[ $path == deploy/overlays/local ]]; then
		expected=cilium-knock-controller:local
		policy=Never
	fi
	kubectl kustomize "$path" | IMAGE="$expected" POLICY="$policy" yq eval-all -e '
		select(.kind == "Deployment") | .spec.template.spec.containers[0] |
		(.image == strenv(IMAGE) and .imagePullPolicy == strenv(POLICY))' -
done
KNOCK_PROXY_SECRET=validate-compose-config docker compose --env-file deploy/compose/.env.example \
	-f deploy/compose/compose.yaml config --quiet
