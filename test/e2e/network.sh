#!/usr/bin/env bash
# Sourced by run.sh after Cilium is ready in the disposable cluster.

create_provider_certificates() {
	openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=knock-e2e-ca \
		-addext 'basicConstraints=critical,CA:TRUE' \
		-addext 'keyUsage=critical,keyCertSign,cRLSign' \
		-keyout "$E2E_WORK/ca.key" -out "$E2E_CA_CERT"
	openssl req -new -newkey rsa:2048 -nodes -subj /CN=knock-authentik.test \
		-keyout "$E2E_TLS_KEY" -out "$E2E_WORK/server.csr"
	local name ip class sans='DNS:idp-authentik.test,DNS:idp-kanidm.test'
	while read -r name ip class; do
		sans+=",DNS:$name.test"
	done <listeners.tsv
	openssl x509 -req -in "$E2E_WORK/server.csr" -CA "$E2E_CA_CERT" -CAkey "$E2E_WORK/ca.key" \
		-CAcreateserial -days 2 -out "$E2E_TLS_CERT" -extfile /dev/stdin <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=$sans
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
}

run_provider_network() {
	local cluster=$1 work=$2 node_ip=$3 mode=${4:-providers}
	export E2E_NETWORK="$cluster" E2E_RUN="$cluster" E2E_WORK="$work" E2E_NODE_IP="$node_ip"
	export E2E_CA_CERT="$work/ca.crt" E2E_TLS_CERT="$work/tls.crt" E2E_TLS_KEY="$work/tls.key"
	create_provider_certificates 2>"$work/openssl.log" || {
		cat "$work/openssl.log" >&2
		return 1
	}
	kubectl create secret tls test-tls --cert="$E2E_TLS_CERT" --key="$E2E_TLS_KEY"
	kubectl apply -f backend.yaml
	kubectl patch ciliumloadbalancerippool test-listeners --type=json \
		-p '[{"op":"replace","path":"/spec/blocks/0/stop","value":"192.0.2.13"}]'
	kubectl apply -f provider-services.yaml
	kubectl rollout status deployment/echo --timeout=3m

	local name vip class client ip proxy_ip
	local docker_hosts=()
	while read -r name vip class; do
		docker_hosts+=(--add-host "$name.test:$vip")
		sed -e "s/NAME/$name/g" -e "s/VIP/$vip/g" -e "s/CLASS/$class/g" gateway.yaml.in | kubectl apply -f -
		kubectl wait --for=condition=Programmed "gateway/$name" --timeout=3m
	done <listeners.tsv

	# Exercise the actual gateways from two external addresses before requiring a grant.
	for name in a b; do
		client=$(docker run -d --network "$cluster" --label "knock.e2e=$cluster" --cap-add NET_ADMIN "${docker_hosts[@]}" \
			-e SSL_CERT_FILE=/tmp/test.crt "$E2E_FIXTURE_IMAGE" sleep 3600)
		clients+=("$client")
		docker exec "$client" ip route add 192.0.2.8/29 via "$node_ip"
		docker cp "$E2E_CA_CERT" "$client:/tmp/test.crt"
		ip=$(network_ip "$client")
		while read -r name vip class; do
			docker exec "$client" fixture https "$name.test" "$ip"
		done <listeners.tsv
	done

	bash providers/run.sh setup
	while read -r name vip class; do
		proxy_ip=$(<"$work/$name.ip")
		sed -e "s/NAME/$name/g" -e "s/PROXY_IP/$proxy_ip/g" proxy-endpoint.yaml.in | kubectl apply -f -
		kubectl patch httproute "$name" --type=merge \
			-p "{\"spec\":{\"rules\":[{\"backendRefs\":[{\"name\":\"$name-proxy\",\"port\":4180}]}]}}"
		docker exec "${clients[0]}" fixture oauth "$name.test" "idp-${name#*-}.test"
	done <listeners.tsv
	install_controller
	docker exec "${clients[0]}" fixture anonymous "$node_ip"
	if [[ $mode == providers-form ]]; then
		export E2E_FORM_TARGET=https://app-kanidm.test/
		kubectl set env deployment/knock-controller KNOCK_GRANT_DURATIONS=1d,2d,3d,1w,2w,1mo,6mo \
			"KNOCK_REDIRECT_URLS={\"knock-authentik.test\":\"$E2E_FORM_TARGET\"}"
		kubectl rollout status deployment/knock-controller --timeout=3m
		bash providers/run.sh form
		kubectl set env deployment/knock-controller KNOCK_GRANT_DURATIONS-
		kubectl rollout status deployment/knock-controller --timeout=3m
	fi
	bash providers/run.sh test

	# Give the outpost only the address Envoy observed. Authentik releases
	# differ in whether they repeat this address when forwarding the request.
	docker stop "$cluster-knock-authentik" "$cluster-knock-kanidm" >/dev/null
	kubectl patch httproute knock-authentik --type=json -p '[
		{"op":"add","path":"/spec/rules/0/filters","value":[
			{"type":"RequestHeaderModifier","requestHeaderModifier":{"set":[
				{"name":"X-Forwarded-For","value":"%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT%"}
			]}}
		]}]'
	local E2E_KNOCK_SECRET
	E2E_KNOCK_SECRET=$(<"$work/knock.secret")
	export E2E_KNOCK_SECRET
	docker exec -i -e E2E_KNOCK_SECRET -e E2E_NODE_IP "$cluster-authentik-worker" \
		ak shell -c 'exec(__import__("sys").stdin.read())' <providers/authentik/outpost.py 2>&1 | tail -3
	unset E2E_KNOCK_SECRET
	kubectl patch endpointslice knock-authentik-proxy --type=json -p "[
		{\"op\":\"replace\",\"path\":\"/endpoints/0/addresses/0\",\"value\":\"$(network_ip "$cluster-authentik")\"},
		{\"op\":\"replace\",\"path\":\"/ports/0/port\",\"value\":9000}]"
	kubectl set env deployment/knock-controller KNOCK_TRUSTED_GATEWAY_IPS- KNOCK_XFF_MODE=client-only
	kubectl rollout status deployment/knock-controller --timeout=3m
	docker exec "${clients[0]}" fixture outpost knock-authentik.test idp-authentik.test
	bash providers/run.sh outpost
}
