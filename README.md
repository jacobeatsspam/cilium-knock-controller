<p align="center">
  <img src="internal/knock/logo.svg" width="96" height="96" alt="">
</p>

# Cilium Knock Controller

A knock is an authenticated HTTPS POST that temporarily adds the caller's
observed IP to the allowlist for a dedicated Cilium GatewayClass. The admin
chooses which services, ports, and protocols to expose there. One grant covers
them all, and each service keeps its own authentication.

Traditional port knocking uses a sequence of packets to trigger an
admin-defined firewall rule. Here, signing in and knocking serves the same
purpose. Each signed-in user has a separate grant for each IP they knock from.
The IP stays on the allowlist while anyone has an active grant for it.
[knockd manual](https://manpages.debian.org/bookworm/knockd/knockd.1.en.html)

## Grant form and redirects

After sign-in, check the displayed IP and select **Grant access**. The grant
covers only the source IP observed for that knock. On a dual-stack client,
knocking over IPv4 leaves IPv6 access unchanged, and vice versa. The controller
doesn't probe the client for other addresses.

The default grant lasts 14 days. To offer a duration menu or redirect to an
application after a grant, set either or both of these environment variables.

```yaml
env:
  - name: KNOCK_GRANT_DURATIONS
    value: "1d,2d,3d,1w,2w,1mo,6mo"
  - name: KNOCK_REDIRECT_URLS
    value: |
      {
        "knock.example.org": "https://home.example.org/",
        "knock.example.net": "https://portal.example.net/welcome"
      }
```

`KNOCK_GRANT_DURATIONS` lists positive whole days (`d`), weeks (`w`), or
calendar months (`mo`) in display order. For a calendar month, the controller
uses the same day in the destination month, or its last day if that month is
shorter.

Opening the knock page leaves all grants unchanged. If you have an active
grant, the page shows its expiry. Select **Renew access** or **Renew and
continue** to renew from now using the original duration. Editing the menu
affects future selections. Grants without a recorded duration use 336 hours
when renewed. Ordinary application traffic leaves the deadline unchanged.

After a successful browser grant or renewal, the controller returns HTTP 302
with the configured destination in `Location`. Hosts without a destination
show an HTTP 200 confirmation page. JSON clients never receive this redirect.

Configure each proxy to preserve the original HTTP Host. Use
`KNOCK_REDIRECT_URLS` to map each exact knock hostname to an absolute HTTPS URL.

### Revocation

Visit `/revoke` from any network to see your active IPs and their expiries.
Choose an IP to revoke your grant. Opening the page leaves all grants intact.
Addresses covered by `KNOCK_ALWAYS_ALLOWED_CIDRS` are excluded. For example, if
Alice and Bob both knock from a hotel, Alice can revoke her hotel grant from
home. The hotel IP keeps access until Bob's grant also ends.
While it remains allowed, anyone using that public IP can reach the protected
services, including Alice if she returns.

Cilium applies source range changes asynchronously. To revoke every user's
grant for one IP, an operator can delete that IP's entry from
`data["grants.json"]` in the `knock-grants` ConfigMap.

### Scripts and CSRF protection

GET is read-only. Use POST to grant or renew access. All POST and DELETE
requests require a CSRF token, the matching session cookie, and a same-origin
HTTPS request.

1. Send an authenticated GET to `/` with `Accept: application/json`. The
   response reports your observed `ip`, whether your own grant is `active`,
   and `expiresAt` if active. Another user's grant can allow the same IP.
2. Keep the `__Host-knock-csrf` cookie and copy the `X-CSRF-Token` response
   header. GET `/revoke` also supplies these, even when policy publication is
   pending.
3. Send both back with your authentication and the matching `Origin`, such as
   `https://knock.example.org`. Use `application/x-www-form-urlencoded` for
   POST. Send the token once, in `X-CSRF-Token` or the POST field `csrf`.
   Browser forms include the field automatically.

| Request | Form data | Result |
| --- | --- | --- |
| POST `/` (no menu) | `action=grant` | Create a default grant or renew |
| POST `/` (menu) | `duration=2d` | Grant two days or keep the current expiry |
| POST `/` (either) | `action=renew` | Renew or return HTTP 409 if inactive |
| DELETE `/` | None | Revoke your current IP grant and return HTTP 204 |
| POST `/revoke` | `ip=192.0.2.8` | Revoke your grant and redirect (HTTP 303) |

For POST `/`, JSON clients receive `ip` and `expiresAt` with HTTP 201 for a
new grant or HTTP 200 for an existing grant. This example requests two days
from a menu that includes `2d`. Set `jar` to the path of a private curl cookie
jar containing your proxy session.

```sh
origin=https://knock.example.org
token=$(curl -fsS -b "$jar" -c "$jar" -H 'Accept: application/json' \
  -o /dev/null -w '%header{x-csrf-token}' "$origin/") &&
  test -n "$token" &&
  curl -fsS -b "$jar" -H 'Accept: application/json' -H "Origin: $origin" \
    -H "X-CSRF-Token: $token" --data 'duration=2d' "$origin/"
```

The proxy must forward cookies, the CSRF headers, and the original Host.
The controller binds the token to the cookie, user, host, and observed IP.
A missing or mismatched token returns HTTP 403. If you change networks,
load the form again and verify the new IP before submitting.

## Gateway configuration

Use separate destination IPs for public authentication and protected services.
Attach protected routes to Gateways in the dedicated class. The source filter
applies to their LoadBalancer frontends. For example, an HTTPS dashboard and a
UDP game server exposed through that class share the same IP grants. Cilium
handles routing for the listener protocols supported by your installation.

Expose public routes on a separate public Gateway. For example, to make an
HTTP route public, add the public Gateway to its `HTTPRoute.spec.parentRefs`
and point its public hostname at that Gateway. To remove the exception, remove
the public parent reference.

Set `GATEWAY_CLASS` to the dedicated class (`protected` in the supplied
manifests). All Gateways using that class share one source filter across
namespaces. The controller reads the name and namespace of the
`CiliumGatewayClassConfig` from the class's `spec.parametersRef` and refuses
to publish if another class shares that config. Scope the controller's config
read and patch permissions to the referenced name and namespace.

The controller reads, watches and updates the `knock-grants` ConfigMap in
`POD_NAMESPACE`. Kubernetes sets this to the pod's namespace. Compose takes
it from `.env` and defaults to `default`. For a gateway config in another
namespace, place its RBAC rules there and bind them to the controller's
ServiceAccount.

The controller needs cluster-wide `list` access to GatewayClasses, `get`,
`watch`, and `update` on the named grant store, and `get` and `patch` on the
class config.

Use Cilium Gateway API in LoadBalancer mode for protected services. Enabling
`gatewayAPI.hostNetwork.enabled=true` disables LoadBalancer mode. Direct
host-network listeners are outside the knock allowlist’s protection.
[Cilium host-network documentation](https://github.com/cilium/cilium/blob/v1.20.5/Documentation/network/servicemesh/gateway-api/host-network-mode.rst)

## Deployment

Choose one controller per grant store and protected class. Compose runs the
controller outside Kubernetes. Helm and Kustomize run it inside the cluster.
All three require an authorization proxy.

### Cilium prerequisites

The protected GatewayClass requires **Cilium 1.18 or later** for
[per-class source range policies](https://github.com/cilium/cilium/discussions/40784)
in `CiliumGatewayClassConfig`. If you use `TCPRoute` or `UDPRoute`, you need
[Cilium 1.20 or later](https://github.com/cilium/cilium/discussions/47586).

Enable `kubeProxyReplacement=true` and `gatewayAPI.enabled=true`. Install the
Gateway API CRDs for your Cilium version and check the other
[Cilium Gateway API prerequisites](https://docs.cilium.io/en/stable/network/servicemesh/gateway-api/gateway-api/#prerequisites).

The [end-to-end tests](test/e2e/run.sh) run on Kubernetes 1.35.0 with
Cilium 1.20.5 and Gateway API 1.6.3. CI does not test earlier Cilium versions.

### Images and releases

After the tests pass, the [CI workflow](.github/workflows/ci.yml) publishes
these artifacts for each release.

| Artifact | Download |
| --- | --- |
| Go binary | [GitHub Releases](https://github.com/jacobeatsspam/cilium-knock-controller/releases) for Linux AMD64 and ARM64, with `SHA256SUMS` |
| Helm chart | `oci://ghcr.io/jacobeatsspam/cilium-knock-controller/helm`, [Helm repository](https://jacobeatsspam.github.io/cilium-knock-controller/) or [GitHub Releases](https://github.com/jacobeatsspam/cilium-knock-controller/releases) |
| Docker image | `ghcr.io/jacobeatsspam/cilium-knock-controller` for Linux AMD64 and ARM64 |

When upgrading from 0.1.3, remove the `/docker` suffix from image overrides.
The [OCI chart path](deploy/helm/README.md) stays the same.

To verify a standalone download, run this in an empty directory. Replace
`1.2.3` with the release version and choose `amd64` or `arm64`.

```sh
set -eu
V=1.2.3
arch=amd64
file=cilium-knock-controller-$V-linux-$arch
gh release download "v$V" -R jacobeatsspam/cilium-knock-controller -p "$file" -p SHA256SUMS
grep -Fx "$(sha256sum "$file")" SHA256SUMS
chmod 0755 "$file"
"./$file" --version
```

Compare the reported version and commit to the tag before supplying credentials.

### Publishing and recovery

- A push to `main` publishes `sha-<full-commit-sha>`. The workflow updates
  `latest` only if that commit is still at the tip of `main`, including on reruns.
- A new `vMAJOR.MINOR.PATCH` tag publishes the tested image with and without
  the leading `v` and the OCI chart at the numeric version. CI then publishes
  the GitHub release and Pages catalog using the same chart archive. Release tags
  leave `latest` alone. Moved tags and conflicting assets fail publication.
- Pull requests, manual runs, and other branch pushes run tests only.

Rerun failed jobs on the original Actions run within 30 days. CI restores
the verified candidate, skips matching tags and resumes incomplete drafts.
Use a new version if the original artifact expired or the contents changed.
To refresh just the Helm repository, run **Helm catalog** from `main`.
It checks each published chart against its release checksum and preserves
the versions and digests in the live index.
After intentionally deleting releases, select **prune** on that manual run
to remove their charts from Pages. This can publish an empty Helm repository.

Protect release tags against changes. Allow 31 days of artifact retention,
enable GitHub Actions as the Pages source, and allow the `github-pages`
environment to deploy from release tags and `main`. Check that both GHCR
packages allow public pulls.

### Local builds

The source chart and Kustomize base use `latest`. To build for your host, run
`docker build -t cilium-knock-controller:local .` and load the image onto
matching nodes. Add `--platform linux/arm64` to cross-compile for ARM64.
Use `deploy/overlays/local` or the [local Helm settings](deploy/helm/README.md).
With Buildx, Bash, jq and Go, `make candidate` builds both Linux platforms in
one pass and checks the executables against the image layers in `dist/candidate`.

To build the binary locally, run `make build`. The Dockerfile uses the same
target. Run `bin/cilium-knock-controller --version` or
`docker run --rm cilium-knock-controller:local --version` to print the
version and commit without cluster credentials. Local builds default to
`dev` and `unknown`. CI sets the Docker build arguments `VERSION` and `REVISION`
to the version without the leading `v` (`dev` for `main`) and the full commit SHA.

### Bootstrap the cluster once

For a new installation using the `default` namespace, run these commands before
attaching protected Gateways. The class starts with blocked LoadBalancer
frontends and LoadBalancer NodePorts disabled.

```sh
kubectl -n default create -f deploy/kustomize/bootstrap/protected-class.yaml
kubectl -n default create -f deploy/kustomize/bootstrap/initial-grants.yaml
```

For another namespace, create the grant store in the controller's namespace.
In a copy of `protected-class.yaml`, set the GatewayClass's
`spec.parametersRef.namespace` to the namespace where you create the
`CiliumGatewayClassConfig`. The controller owns the live grants and source
ranges. Exclude these bootstrap files from recurring Helm, Kustomize, and
GitOps syncs.

### Kustomize

Create the proxy Secret in the controller namespace as described under
[Authorization proxy](#authorization-proxy). Run this command from the
repository root.

```sh
kubectl apply -k deploy/kustomize
kubectl rollout status deployment/knock-controller
```

Send authorized knocks to `http://knock-controller:8080`. Use an overlay for
namespace, image, or environment overrides. For a local image on every node,
apply `deploy/overlays/local` in place of the base. It uses
`cilium-knock-controller:local` with `imagePullPolicy: Never`. To pin a published
image in your own overlay, set `images[].name` to
`ghcr.io/jacobeatsspam/cilium-knock-controller` and set `newTag` or `digest`.

For a controller in `knock-system` and a `CiliumGatewayClassConfig` in
`networking`, use the
[cross-namespace overlay](deploy/overlays/cross-namespace/kustomization.yaml)
in place of the base. Create both namespaces first. Follow the bootstrap
instructions above with the grant store and proxy Secret in `knock-system`,
the class config in `networking`, and `spec.parametersRef.namespace` set to
`networking`.

```sh
kubectl apply -k deploy/overlays/cross-namespace
```

The `knock-controller` Role and RoleBinding stay with the grant store.
Only the `knock-controller-config` Role and RoleBinding move to `networking`.
Both bind the ServiceAccount in `knock-system`. To use other namespaces,
edit the two patch values in the overlay.

### Helm

Create the same proxy Secret. To install the chart from the checkout, run

```sh
helm upgrade --install cilium-knock-controller deploy/helm --namespace default --wait
```

Helm prints the Service address for your authorization proxy. Image, proxy
Secret, grant durations, redirects, and class settings are configurable.
See the [chart installation guide](deploy/helm/README.md).

### Compose

Apply the controller RBAC to the target cluster, then prepare the Compose
environment.

```sh
kubectl apply -f deploy/kustomize/rbac.yaml
cd deploy/compose
cp .env.example .env
chmod 600 .env
```

Set `KNOCK_KUBE_DIR` to a dedicated directory containing a file named
`kubeconfig`. Use credentials for the `knock-controller` ServiceAccount
created above, or bind the same roles to a dedicated identity. Use an HTTPS API
address reachable from the container, include the cluster CA, and make the files
readable by UID 65532. For rotating ServiceAccount tokens, set the kubeconfig
user's `tokenFile` to `/run/kube/token`. Write a token issued by
`kubectl -n default create token knock-controller` to `$KNOCK_KUBE_DIR/token`
and refresh it before expiry.

Set `KNOCK_PROXY_SECRET` in `.env` to the secret used by your authorization
proxy. Set `POD_NAMESPACE` to the grant store's namespace. Start the controller
from `deploy/compose`.

```sh
docker compose up -d --build --wait
```

The proxy can reach the controller at `127.0.0.1:8080` on the Docker host or
at `knock-controller:8080` on a shared Compose network.
Compose builds from source. To use a published image, save an override as
`published.yaml` alongside `compose.yaml` and substitute your release version.

```yaml
services:
  knock-controller:
    image: ghcr.io/jacobeatsspam/cilium-knock-controller:1.2.3
```

```sh
docker compose -f compose.yaml -f published.yaml pull knock-controller
docker compose -f compose.yaml -f published.yaml up --no-build --wait
```

### Permanent exceptions

Set the optional controller environment variable `KNOCK_ALWAYS_ALLOWED_CIDRS` to
a comma-separated list of source networks, for example
`192.0.2.8/32,2001:db8:1234::/48`. Use network addresses with an explicit prefix
length. The controller publishes these ranges alongside active grants on every
protected Gateway. Matching clients keep access after grant expiry or
revocation, including when the grant store is empty. To change a permanent
exception, update the environment and roll the controller. An unset or empty
value uses grants alone.

## Authorization proxy

Both Authentik and Kanidm use the same controller binary. The external proxy
decides who can knock. After authorization, it replaces the upstream HTTP Basic
credentials with the user's identity and a secret shared only with the
controller. Use a private, protected transport for this hop.

The Basic username identifies the grant owner across all proxies sharing the
grant store. If issuers can assign the same subject ID, prefix the immutable
subject with a stable, unique issuer alias, for example `authentik|8b27` and
`kanidm|8b27`. [HTTP Basic](https://www.rfc-editor.org/rfc/rfc7617#section-2)
uses the first colon to separate the username from the password. Keep colons
out of the entire username, including the issuer prefix. A raw `https://`
issuer URL will break authentication. Never reassign an ID to another user,
who would inherit access to the previous owner's active grant list.

Choose one `KNOCK_XFF_MODE` for every proxy sharing the controller. Both modes
require upstream Basic authentication. The controller never guesses the mode
from the length of an incoming `X-Forwarded-For` header.

- `append` (default) covers OAuth2 Proxy. Both the gateway and the proxy
  append the IP of their immediate peer to `X-Forwarded-For`.
  The controller requires at least two addresses and grants the second-to-last.
  Set `KNOCK_TRUSTED_GATEWAY_IPS` to verify the final address against the gateway
  allowlist. Omit it only if access to the proxy is restricted to trusted ingress.
- `client-only` covers Authentik's embedded outpost in full proxy mode.
  The gateway must **overwrite** the header with the client IP it observes.
  Authentik 2026.5.6 forwards that IP once and 2026.11.0 repeats it. The
  controller accepts one IP or two identical IPs and rejects other chains.
  The gateway address is absent, so configuring `KNOCK_TRUSTED_GATEWAY_IPS`
  prevents startup. Omit the `gatewayCIDRs` Secret key in this mode.

For `client-only`, restrict the outpost to trusted ingress and the controller
to the outpost. Direct access to the outpost could let a signed-in caller
supply an arbitrary address. With clients connecting directly to a Cilium
Gateway, set this filter on the knock HTTPRoute rule that targets Authentik.

```yaml
filters:
  - type: RequestHeaderModifier
    requestHeaderModifier:
      set:
        - name: X-Forwarded-For
          value: '%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT%'
```

This [Envoy formatter](https://www.envoyproxy.io/docs/envoy/latest/configuration/advanced/substitution_formatter)
uses the connection peer. Verify that the knock page shows the individual
client IP before granting access. If an upstream load balancer hides client
addresses, this configuration could grant access to all its users.

Generate the shared password once, outside the checkout. This writes 32 random
bytes as 64 hex characters without a trailing newline. The subshell refuses
to overwrite an existing file.

```sh
proxy_dir="$HOME/.config/cilium-knock-controller"
(
  set -eC
  umask 077
  mkdir -p "$proxy_dir"
  password=$(openssl rand -hex 32)
  printf '%s' "$password" > "$proxy_dir/secret"
)
```

Configure the proxy with the exact contents of `$proxy_dir/secret`. The test
proxy uses `OAUTH2_PROXY_BASIC_AUTH_PASSWORD` for the upstream password.

To enable `KNOCK_TRUSTED_GATEWAY_IPS`, put the gateway peer addresses in
`$proxy_dir/gatewayCIDRs` as comma-separated IPv4 /32 or IPv6 /128 prefixes.
To skip the check, omit the last `--from-file` argument. Create the Secret in
the controller namespace.

```sh
kubectl -n default create secret generic knock-proxy-auth \
  --from-file="secret=$proxy_dir/secret" \
  --from-file="gatewayCIDRs=$proxy_dir/gatewayCIDRs"
```

## Enforcement and recovery

The `knock-grants` ConfigMap stores one entry per IP in `grants.json`. Each
entry must map at least one nonblank user ID to a record containing `expiresAt`
and an optional `duration`. Anyone with read access to this ConfigMap can see
those associations.

```json
{
  "192.0.2.8": {
    "authentik|8b27": {"expiresAt": "2030-01-02T12:00:00Z", "duration": "1d"},
    "kanidm|9fc1": {"expiresAt": "2030-01-15T12:00:00Z"}
  }
}
```

When editing `grants.json`, list each owner once per IP and each field once per
grant. Owner IDs are case-sensitive. Field names are case-insensitive, so
`duration` and `Duration` count as the same field.

The controller writes IPv6 addresses in compressed form. For example,
`2001:db8::1` and `2001:0db8::1` refer to the same address. If an IP, owner,
or field is duplicated, or a grant lacks an owner, the controller leaves the
ConfigMap untouched and attempts to withdraw all temporary grants until you
correct the data.

The controller saves knocks and revocations in the ConfigMap before waiting
for any in-progress GatewayClass update. It rereads the ConfigMap before each
publication. If a request times out waiting for publication, it returns HTTP
503 and the controller retries in the background. A saved revocation survives
a restart, but the address may still have access until Cilium applies the change.

If Kubernetes rejects a grant write, the request returns HTTP 503 and existing
grants keep their published access.
Expired grants still drop out of the allowlist if writing their cleanup fails.
If the cleanup response differs from the requested data, the controller rereads
the ConfigMap once and publishes only unexpired grants. If the reread fails,
it attempts to withdraw all temporary grants. Cleanup retries in the background.
If cleanup exhausts its retries on a ConfigMap conflict, the controller skips
publication and rereads the grant store on the next reconciliation.
Missing, unreadable, or invalid grant state triggers an attempt to publish an
empty grant set. The controller logs publication failures and retries.

The controller loads the grant store on startup and schedules the earliest
expiry. It watches the named ConfigMap for operator edits and reconciles the
GatewayClass configuration at least once a minute while healthy. It retries
pending changes. Cilium handles protected connections locally. Serving application
traffic produces no controller API requests or grant writes.

A successful grant or revocation means the controller saved the grant state
and the Kubernetes API accepted the desired source ranges on the
`CiliumGatewayClassConfig` (or the ranges already matched). The controller
checks each write response. If Kubernetes changes the grant data, source
ranges, policy, or ownership annotation during a write, the controller returns
HTTP 503 and reconciles from stored state.

Cilium reconciles the generated Services and programs the nodes. A browser
redirect can arrive before a new grant takes effect. The kubelet probes
`/readyz`, which returns HTTP 204 when the controller is serving requests.
During a class publication outage, the Service stays reachable so revocations
can still be saved to the grant ConfigMap. The controller logs publication
errors and retries. A request that times out waiting for publication returns
HTTP 503.

By default, Cilium applies the source filter only to external traffic reaching
the LoadBalancer frontend. The filter does not restrict connections from pods
or host processes inside the cluster. If NodePorts or ClusterIPs are reachable
from outside the cluster, they can provide another path to the Service.
Cluster admins can extend the filter to those external connections with
Cilium's Helm value `bpf.lbSourceRangeAllTypes=true` (agent setting
`bpf-lb-source-range-all-types`). This works with or without L2 announcements.
[Cilium source range documentation](https://docs.cilium.io/en/stable/network/kubernetes/kubeproxy-free/#loadbalancer-source-ranges-checks)

The supplied GatewayClass disables NodePort allocation. When reusing a Service,
check that `spec.allocateLoadBalancerNodePorts` is `false` and that no entry
in `spec.ports` has a `nodePort`. Disabling allocation
[leaves existing NodePorts in place](https://kubernetes.io/docs/concepts/services-networking/service/#disabling-load-balancer-nodeport-allocation).

The controller removes expired grants during reconciliation. Cilium can still
admit connections between expiry and the next filter update. Cilium stores
source ranges without deadlines. If the controller is down or a gateway is
disconnected, that gateway can retain its last filter beyond expiry. Once
Cilium applies the updated filter, new connections that relied on the expired
grant are blocked. Established connections follow Cilium's normal behavior.

## Tests

Run `make test` to run race tests and `go vet` for both Go modules. It writes
controller coverage to `coverage.out`. CI uploads AMD64 coverage as the `coverage` artifact.
Run `bash test/deployment.sh` to check Helm, Kustomize and Compose with yq v4.
Run `bash test/publication.sh` to exercise publication guards offline.

The end-to-end suites use a separate Go module under `test/e2e`. Bash provisions
the fixtures, Go checks the network and API, and Playwright Go drives Chromium.
To run them, install Make, Go, Bash, Docker, kind, kubectl, Helm, jq, and OpenSSL on a
host with Linux containers and cgroup v2.

Unit tests cover IPv4 and IPv6 address handling and allowlist generation.
The end-to-end suites verify live Cilium enforcement over IPv4 only.

- `make e2e` tests the gateway using the shipped GatewayClass. Before the
  controller starts, the test checks that the protected Service disables
  NodePort allocation and has no NodePorts. It then verifies that public HTTPS
  responds and protected HTTPS and UDP time out.
  After a grant, both protocols work for that client while a second client
  stays blocked. The test submits a revocation through the Service during a
  class publication outage, checks both protocols after recovery, and exercises
  HTTPS through two Cilium nodes.
- `make e2e SUITE=providers-form` exercises Authentik and Kanidm with both
  the default grant and the duration menu. It checks read-only status,
  explicit renewal, CSRF protection, redirects, and revocation. A second user
  signs in successfully, but the knock proxy denies access. The suite checks
  that this user's IP has no grant and cannot reach either protected app.
  The suite also switches the Authentik knock route to the embedded outpost
  and repeats the default flow with a client-supplied address prefix.
  Use `E2E_AUTHENTIK_VERSION=2026.5.6 make e2e SUITE=providers` to exercise
  the single-address outpost without the duration menu.
- CI runs the gateway suite with Helm on Linux AMD64 and ARM64 and the provider
  suites with the local Kustomize overlay on AMD64. All use the same candidate.
  Local suites build for the host by default. To reuse a default `make candidate`
  build, install Skopeo and run `CANDIDATE="$PWD/dist/candidate" make e2e`.

## License

[MIT](LICENSE)
