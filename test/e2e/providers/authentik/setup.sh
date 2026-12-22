#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077

image=ghcr.io/goauthentik/server:${E2E_AUTHENTIK_VERSION:-2026.11.0}
server="$E2E_RUN-authentik"
options=(--detach --rm --network "$E2E_NETWORK" --label "knock.e2e=$E2E_RUN")

openssl rand -hex 32 > "$E2E_WORK/authentik.secret"
openssl rand -hex 24 > "$E2E_WORK/authentik.password"
openssl rand -hex 24 > "$E2E_WORK/authentik.denied.password"
export POSTGRES_PASSWORD AUTHENTIK_BOOTSTRAP_TOKEN AUTHENTIK_SECRET_KEY
POSTGRES_PASSWORD=$(openssl rand -hex 24)
AUTHENTIK_BOOTSTRAP_TOKEN=$(openssl rand -hex 32)
AUTHENTIK_SECRET_KEY=$(openssl rand -hex 48)
docker run "${options[@]}" --name "$server-db" \
    --tmpfs /var/lib/postgresql/data:rw,size=512m \
    -e POSTGRES_PASSWORD -e POSTGRES_DB=authentik -e POSTGRES_USER=authentik \
    postgres:16.10-alpine >/dev/null

settings=(--shm-size 256m -e AUTHENTIK_SECRET_KEY
    -e "AUTHENTIK_POSTGRESQL__PASSWORD=$POSTGRES_PASSWORD"
    -e "AUTHENTIK_POSTGRESQL__HOST=$server-db"
    -e AUTHENTIK_POSTGRESQL__USER=authentik -e AUTHENTIK_POSTGRESQL__NAME=authentik
    -e AUTHENTIK_WEB__BASE_URL=https://idp-authentik.test
    -e AUTHENTIK_WEB__WORKERS=1 -e AUTHENTIK_WORKER__PROCESSES=1)
docker run "${options[@]}" --name "$server" "${settings[@]}" \
    -e SSL_CERT_FILE=/tmp/e2e-ca.pem \
    -v "$E2E_CA_CERT:/tmp/e2e-ca.pem:ro" -v "$E2E_WORK/bin/fixture:/tmp/fixture:ro" "$image" server >/dev/null
docker run "${options[@]}" --name "$server-worker" "${settings[@]}" \
    -e AUTHENTIK_BOOTSTRAP_TOKEN "$image" worker >/dev/null
docker run "${options[@]}" --name "$server-https" --network-alias idp-authentik.test \
    -e "AK_UPSTREAM=$server:9000" \
    -v "$PWD/tls.conf.template:/etc/nginx/templates/default.conf.template:ro" \
    -v "$E2E_TLS_CERT:/etc/nginx/test.crt:ro" -v "$E2E_TLS_KEY:/etc/nginx/test.key:ro" \
    nginx:1.28.0-alpine >/dev/null

export E2E_USER_PASSWORD E2E_DENIED_PASSWORD E2E_CLIENT_SECRET
E2E_USER_PASSWORD=$(< "$E2E_WORK/authentik.password")
E2E_DENIED_PASSWORD=$(< "$E2E_WORK/authentik.denied.password")
E2E_CLIENT_SECRET=$(< "$E2E_WORK/authentik.secret")
docker exec -e AUTHENTIK_BOOTSTRAP_TOKEN -e E2E_USER_PASSWORD -e E2E_DENIED_PASSWORD -e E2E_CLIENT_SECRET \
    -e SSL_CERT_FILE=/tmp/e2e-ca.pem "$server" /tmp/fixture provision-authentik
echo 'https://idp-authentik.test/application/o/knock-e2e/' > "$E2E_WORK/authentik.issuer"
