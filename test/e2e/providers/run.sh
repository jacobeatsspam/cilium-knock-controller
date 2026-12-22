#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

providers=(authentik kanidm)

start_proxies() {
    local provider=$1
    local route host upstream proxy email_domain
    local -a knock_auth
    for route in knock app; do
        host="$route-$provider"
        upstream="http://$E2E_NODE_IP:30080"
        email_domain='*'
        knock_auth=()
        if [[ $route == knock ]]; then
            upstream="http://$E2E_NODE_IP:30081"
            email_domain=example.test
            OAUTH2_PROXY_BASIC_AUTH_PASSWORD=$(<"$E2E_WORK/knock.secret")
            export OAUTH2_PROXY_BASIC_AUTH_PASSWORD
            knock_auth=(-e OAUTH2_PROXY_BASIC_AUTH_PASSWORD)
        fi
        OAUTH2_PROXY_CLIENT_SECRET=$(<"$E2E_WORK/$provider.secret")
        OAUTH2_PROXY_COOKIE_SECRET=$(openssl rand -hex 16)
        export OAUTH2_PROXY_CLIENT_SECRET OAUTH2_PROXY_COOKIE_SECRET
        proxy=$(docker run -d --name "$E2E_RUN-$host" --network "$E2E_NETWORK" \
            --label "knock.e2e=$E2E_RUN" -v "$E2E_CA_CERT:/fixture-ca.crt:ro" \
            -e OAUTH2_PROXY_CLIENT_SECRET -e OAUTH2_PROXY_COOKIE_SECRET "${knock_auth[@]}" \
            quay.io/oauth2-proxy/oauth2-proxy:v7.13.0 \
            --provider=oidc --provider-ca-file=/fixture-ca.crt \
            --oidc-issuer-url="$(<"$E2E_WORK/$provider.issuer")" --client-id=knock-e2e \
            --code-challenge-method=S256 --scope='openid profile email' --email-domain="$email_domain" \
            --skip-provider-button=true --reverse-proxy=true --request-logging=false \
            --http-address=0.0.0.0:4180 --redirect-url="https://$host.test/oauth2/callback" \
            --upstream="$upstream")
        docker inspect --format "{{(index .NetworkSettings.Networks \"$E2E_NETWORK\").IPAddress}}" \
            "$proxy" > "$E2E_WORK/$host.ip"
    done
}

start_client() {
    local name=$1
    local host vip
    local mappings=()
    while read -r host vip _; do mappings+=(--add-host "$host.test:$vip"); done < ../listeners.tsv
    docker run -d --name "$name" --hostname "$name" --label "knock.e2e=$E2E_RUN" --network "$E2E_NETWORK" \
        --init --shm-size=256m --cap-add NET_ADMIN \
        "${mappings[@]}" \
        -v "$E2E_CA_CERT:/fixture-ca.crt:ro" -e SSL_CERT_FILE=/fixture-ca.crt \
        "knock-e2e-browser:$E2E_RUN" sleep infinity >/dev/null
    docker exec "$name" ip route add 192.0.2.8/29 via "$E2E_NODE_IP"
    docker exec "$name" mkdir -p /root/.pki/nssdb
    docker exec "$name" certutil -N --empty-password -d sql:/root/.pki/nssdb
    docker exec "$name" certutil -A -d sql:/root/.pki/nssdb -t 'C,,' -n knock-test-ca -i /fixture-ca.crt
}

case "${1:-}" in
    setup)
        arch=$(docker version --format '{{.Server.Arch}}')
        CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go -C .. test -c -o "$E2E_WORK/bin/browser.test" ./browser
        CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go -C .. build -o "$E2E_WORK/bin/playwright" github.com/mxschmitt/playwright-go/cmd/playwright
        docker build -t "knock-e2e-browser:$E2E_RUN" -f browser/Dockerfile "$E2E_WORK/bin"
        pids=()
        for provider in "${providers[@]}"; do
            bash "$provider/setup.sh" &
            pids+=("$!")
        done
        status=0
        for pid in "${pids[@]}"; do wait "$pid" || status=1; done
        if (( status )); then exit 2; fi
        for provider in "${providers[@]}"; do start_proxies "$provider"; done
        ;;
    test|form|outpost)
        if [[ $1 == outpost ]]; then providers=(authentik); fi
        result=0
        for provider in "${providers[@]}"; do
            echo "Testing $provider ($1)"
            # Keep each pair alive until cleanup so Docker cannot reuse a granted address.
            start_client "$E2E_RUN-$1-$provider-client"
            start_client "$E2E_RUN-$1-$provider-control"
            E2E_PROVIDER="$provider" E2E_FLOW="$1" go -C .. test -count=1 -v -run '^TestProvider$' . || result=1
        done
        exit "$result"
        ;;
    *) echo "Usage: $0 {setup|test|form|outpost}" >&2; exit 2 ;;
esac
