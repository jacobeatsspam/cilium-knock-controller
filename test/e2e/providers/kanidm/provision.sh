#!/bin/sh
set -eu

# Keep stdout reserved for the client secret consumed by the test harness.
{
    kanidm login
    kanidm person create knock-user "Knock Test User"
    kanidm person update knock-user --mail knock-user@example.test
    kanidm person create knock-denied "Denied Knock User"
    kanidm person update knock-denied --mail knock-denied@outside.test
    # Both accounts can sign in. The knock proxy authorizes their email domain.
    kanidm group create oidc-users
    kanidm group add-members oidc-users knock-user knock-denied
    kanidm system oauth2 create knock-e2e "Knock Test" https://knock-kanidm.test
    for host in knock-kanidm.test app-kanidm.test; do
        kanidm system oauth2 add-redirect-url knock-e2e "https://$host/oauth2/callback"
    done
    kanidm system oauth2 update-scope-map knock-e2e oidc-users openid profile email
} >&2
kanidm system oauth2 show-basic-secret knock-e2e
