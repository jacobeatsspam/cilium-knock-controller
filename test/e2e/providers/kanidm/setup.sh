#!/usr/bin/env bash
set -euo pipefail
umask 077

cd "$(dirname "$0")"
server="$E2E_RUN-kanidm"
label="knock.e2e=$E2E_RUN"
origin=https://idp-kanidm.test
version=1.12.3

docker run --detach --name "$server" --label "$label" \
    --network "$E2E_NETWORK" --network-alias idp-kanidm.test \
    --tmpfs /data \
    --volume "$PWD/server.toml:/data/server.toml:ro" \
    --volume "$E2E_TLS_CERT:/data/chain.pem:ro" \
    --volume "$E2E_TLS_KEY:/data/key.pem:ro" \
    "kanidm/server:$version" >/dev/null

recover_password() {
    docker exec "$server" kanidmd scripting recover-account "$1" |
        jq -er 'select(.status == "ok") | .output | strings | select(length > 0)'
}

deadline=$((SECONDS + 120))
until KANIDM_PASSWORD=$(recover_password idm_admin 2>/dev/null); do
    if [[ $(docker inspect -f '{{.State.Running}}' "$server") != true || $SECONDS -ge $deadline ]]; then
        docker logs --tail 30 "$server" >&2
        exit 1
    fi
    sleep 1
done
export KANIDM_PASSWORD
docker run --rm --interactive --label "$label" --network "$E2E_NETWORK" \
    --volume "$E2E_CA_CERT:/tmp/e2e-ca.pem:ro" \
    --env KANIDM_PASSWORD --env KANIDM_NAME=idm_admin --env KANIDM_URL="$origin" \
    --env KANIDM_CA_PATH=/tmp/e2e-ca.pem --entrypoint /bin/sh "kanidm/tools:$version" \
    < provision.sh > "$E2E_WORK/kanidm.secret"
unset KANIDM_PASSWORD
recover_password knock-user > "$E2E_WORK/kanidm.password"
recover_password knock-denied > "$E2E_WORK/kanidm.denied.password"
printf '%s\n' "$origin/oauth2/openid/knock-e2e" > "$E2E_WORK/kanidm.issuer"
