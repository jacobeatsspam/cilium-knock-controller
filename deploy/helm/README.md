# Install Cilium Knock Controller with Helm

Complete the
[one-time cluster bootstrap](https://github.com/jacobeatsspam/cilium-knock-controller/blob/main/README.md#bootstrap-the-cluster-once)
and create the
[proxy Secret](https://github.com/jacobeatsspam/cilium-knock-controller/blob/main/README.md#authorization-proxy)
in the release namespace. The controller uses the `knock-grants` ConfigMap there.
The chart manages the controller, Service and RBAC. The grant store and
protected class are provisioned separately so their live contents survive
upgrades and uninstalls.

The source chart uses `ghcr.io/jacobeatsspam/cilium-knock-controller:latest`.
Published charts use the matching release image. Save any overrides in a
values file outside the checkout.

```yaml
existingSecret: knock-proxy-auth
config:
  gatewayClass: protected
  grantDurations: [1d, 3d, 2w]
  redirectURLs:
    knock.example.org: https://app.example.org/
```

Set `config.gatewayClassConfigName` and `config.gatewayClassConfigNamespace`
when the class's `parametersRef` differs from the class name and release
namespace. These values scope RBAC to the referenced object. To pin an image
by digest, set `image.repository` to the full reference including `@sha256:`
and 64 lowercase hex digits. A digest takes precedence over `image.tag`.
For a private registry, set `imagePullSecrets[0].name` to a pull Secret
in the release namespace.

For Authentik's embedded outpost, configure the
[gateway header filter and access restrictions](https://github.com/jacobeatsspam/cilium-knock-controller/blob/main/README.md#authorization-proxy)
before setting `config.xffMode` to `client-only`. Omit `gatewayCIDRs` from the
Secret. OAuth2 Proxy uses the default `append` mode.

## Install a published version

Choose a release name without dots, such as `team-one`. The chart uses the
release name in the Kubernetes Service name. Keep the same release name and
namespace when switching chart sources.
Replace `1.2.3` with the version you want, without the leading `v`.

To install from GHCR, use the OCI chart path directly.

```sh
helm upgrade --install cilium-knock-controller \
  oci://ghcr.io/jacobeatsspam/cilium-knock-controller/helm \
  --version 1.2.3 --namespace default -f /path/to/values.yaml --wait
```

The [Helm repository](https://jacobeatsspam.github.io/cilium-knock-controller/)
serves the same chart archive.

```sh
helm repo add knock https://jacobeatsspam.github.io/cilium-knock-controller/
helm repo update knock
helm search repo knock/cilium-knock-controller --versions
helm upgrade --install cilium-knock-controller knock/cilium-knock-controller \
  --version 1.2.3 --namespace default -f /path/to/values.yaml --wait
```

To install the same archive directly from GitHub Releases, use a clean directory.

```sh
set -eu
V=1.2.3
file=cilium-knock-controller-$V.tgz
gh release download "v$V" -R jacobeatsspam/cilium-knock-controller -p "$file" -p SHA256SUMS
grep -Fx "$(sha256sum "$file")" SHA256SUMS
helm upgrade --install cilium-knock-controller "./$file" \
  --namespace default -f /path/to/values.yaml --wait
```

## Install from source

To install from the checkout, run this from the repository root.

```sh
helm upgrade --install cilium-knock-controller deploy/helm \
  --namespace default -f /path/to/values.yaml --wait
```

For a local image already loaded on the nodes, set `image.repository` to
`cilium-knock-controller`, `image.tag` to `local`, and `image.pullPolicy` to
`Never`.

Point your authorization proxy at the Service address printed after installation.
The chart runs one replica with the Recreate strategy. Stop any existing
controller for this grant store before switching deployment methods.
See [values.yaml](https://github.com/jacobeatsspam/cilium-knock-controller/blob/main/deploy/helm/values.yaml)
for all options.
