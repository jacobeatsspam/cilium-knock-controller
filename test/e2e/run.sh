#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mode=${1:-gateway}
case "$mode" in
gateway | providers | providers-form) ;;
*)
	echo "Usage: bash test/e2e/run.sh [gateway|providers|providers-form]" >&2
	exit 2
	;;
esac
work=$(mktemp -d)
cluster="knock-e2e-$(basename "$work" | tr '[:upper:].' '[:lower:]-')"
export KUBECONFIG="$work/kubeconfig"
export KIND_EXPERIMENTAL_PROVIDER=docker
export KIND_EXPERIMENTAL_DOCKER_NETWORK="$cluster"
clients=()
controller_image=
export E2E_FIXTURE_IMAGE="knock-e2e-fixture:$cluster"
cleanup() {
	set +e
	for client in "${clients[@]}"; do docker rm -f "$client" >/dev/null; done
	while read -r container; do
		docker rm -fv "$container" >/dev/null
	done < <(docker ps -aq --filter "label=knock.e2e=$cluster")
	while read -r volume; do
		docker volume rm "$volume" >/dev/null
	done < <(docker volume ls -q --filter "label=knock.e2e=$cluster")
	kind delete cluster --name "$cluster"
	docker network rm "$cluster" >/dev/null
	if [[ -n $controller_image ]]; then docker image rm "$controller_image" >/dev/null; fi
	if [[ $mode == providers* ]] && docker image inspect "knock-e2e-browser:$cluster" >/dev/null 2>&1; then
		docker image rm "knock-e2e-browser:$cluster" >/dev/null
	fi
	docker image rm "$E2E_FIXTURE_IMAGE" >/dev/null
	rm -rf "$work"
}

docker network create "$cluster" >/dev/null
trap cleanup EXIT
kind_config=kind.yaml
if [[ $mode == gateway ]]; then kind_config=kind-gateway.yaml; fi
kind create cluster --name "$cluster" --config "$kind_config" --kubeconfig "$KUBECONFIG"
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.3/standard-install.yaml

network_ip() {
	docker inspect --format "{{(index .NetworkSettings.Networks \"$cluster\").IPAddress}}" "$1"
}
node_ip=$(network_ip "$cluster-control-plane")

export E2E_RUN="$cluster" E2E_WORK="$work" E2E_NODE_IP="$node_ip"
mkdir -p "$work/bin"
CGO_ENABLED=0 GOOS=linux GOARCH="$(docker version --format '{{.Server.Arch}}')" go build -o "$work/bin/fixture" ./fixture
docker build -t "$E2E_FIXTURE_IMAGE" -f fixture/Dockerfile "$work/bin"

install_controller() {
	kubectl create secret generic knock-proxy-auth \
		--from-file="secret=$work/knock.secret" --from-literal="gatewayCIDRs=$node_ip/32"
	kubectl create -f ../../deploy/kustomize/bootstrap/initial-grants.yaml
	controller_image="cilium-knock-controller:$cluster"
	if [[ -n ${CANDIDATE:-} ]]; then
		skopeo copy "oci:$CANDIDATE/image" "docker-archive:$work/controller.tar:$controller_image"
		docker load -i "$work/controller.tar"
		local expected="cilium-knock-controller ${VERSION:-dev} (commit ${REVISION:-unknown})"
		[[ $("$CANDIDATE/fs/linux_$(go env GOARCH)/controller" --version) == "$expected" ]]
		[[ $(docker run --rm --network none "$controller_image" --version) == "$expected" ]]
	else
		docker build --provenance=false --tag "$controller_image" ../..
	fi
	kind load docker-image "$controller_image" --name "$cluster"
	if [[ $mode == gateway ]]; then
		local chart=../../deploy/helm
		if [[ -n ${CANDIDATE:-} && ${VERSION:-dev} != dev ]]; then
			chart="$CANDIDATE/files/cilium-knock-controller-$VERSION.tgz"
		fi
		helm install knock-controller "$chart" --set nameOverride=knock-controller \
			--set image.repository=cilium-knock-controller,image.tag="$cluster",image.pullPolicy=Never
	else
		kubectl kustomize ../../deploy/overlays/local |
			sed "s|cilium-knock-controller:local|$controller_image|" |
			kubectl apply -f -
	fi
	if ! kubectl rollout status deployment/knock-controller --timeout=3m; then
		kubectl logs deployment/knock-controller --tail=30 >&2
		return 1
	fi
}

# HTTP proxies and the controller both read the exact bytes in this file.
(
	umask 077
	openssl rand -hex 32 | tr -d '\n' >"$work/knock.secret"
)

kind get kubeconfig --name "$cluster" --internal >"$work/internal-kubeconfig"
docker run --rm --network "$cluster" -v "$work/internal-kubeconfig:/kubeconfig:ro" \
	alpine/helm:3.19.0 --kubeconfig /kubeconfig \
	install cilium https://helm.cilium.io/cilium-1.20.5.tgz --namespace kube-system \
	--set ipam.mode=kubernetes --set kubeProxyReplacement=true \
	--set k8sServiceHost="$node_ip" --set k8sServicePort=6443 \
	--set gatewayAPI.enabled=true --set operator.replicas=1 --wait --timeout 8m
kubectl rollout status -n kube-system deployment/cilium-operator --timeout=3m
for crd in ciliumloadbalancerippools ciliumgatewayclassconfigs; do
	kubectl wait --for=create "crd/$crd.cilium.io" --timeout=2m
	kubectl wait --for=condition=Established "crd/$crd.cilium.io" --timeout=1m
done

if [[ $mode == providers* ]]; then
	# shellcheck source=test/e2e/network.sh
	source ./network.sh
	run_provider_network "$cluster" "$work" "$node_ip" "$mode"
	exit
fi

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=public.test \
	-addext 'subjectAltName=DNS:public.test,DNS:protected.test' \
	-keyout "$work/key" -out "$work/cert" 2>"$work/openssl.log"
kubectl create secret tls test-tls --cert="$work/cert" --key="$work/key"
kubectl create -f ../../deploy/kustomize/bootstrap/protected-class.yaml
kubectl apply -f backend.yaml
for name in public protected; do
	vip=192.0.2.10
	class=cilium
	if [[ $name == protected ]]; then
		vip=192.0.2.11
		class=protected
	fi
	sed -e "s/NAME/$name/g" -e "s/VIP/$vip/g" -e "s/CLASS/$class/g" gateway.yaml.in | kubectl apply -f -
done
kubectl patch gateway protected --type=json \
	-p '[{"op":"add","path":"/spec/listeners/-","value":{"name":"udp-echo","protocol":"UDP","port":9000}}]'
kind load docker-image "$E2E_FIXTURE_IMAGE" --name "$cluster"
sed "s|knock-e2e-fixture:local|$E2E_FIXTURE_IMAGE|" udp-echo.yaml | kubectl apply -f -
kubectl wait --for=condition=Ready pod/udp-echo --timeout=3m
kubectl rollout status deployment/echo --timeout=3m
kubectl wait --for=condition=Programmed gateway/public gateway/protected --timeout=3m
kubectl wait service/cilium-gateway-protected \
	--for='jsonpath={.status.loadBalancer.ingress[0].ip}=192.0.2.11' --timeout=3m

for name in a b; do
	client=$(docker run -d --network "$cluster" --name "$cluster-$name" --label "knock.e2e=$cluster" --cap-add NET_ADMIN \
		--add-host public.test:192.0.2.10 --add-host protected.test:192.0.2.11 \
		-e SSL_CERT_FILE=/tmp/test.crt "$E2E_FIXTURE_IMAGE" sleep 1800)
	clients+=("$client")
	docker exec "$client" ip route add 192.0.2.10/31 via "$node_ip"
	docker cp "$work/cert" "$client:/tmp/test.crt"
done

go test -count=1 -v -run '^TestGatewayBootstrap$' .

install_controller
go test -count=1 -v -run '^TestGatewayGrants$' .
