"""Configure the real embedded outpost inside the disposable Authentik worker."""
import os
from dataclasses import replace

from authentik.core.models import Application, User
from authentik.flows.models import Flow
from authentik.outposts.models import Outpost
from authentik.policies.models import PolicyBinding
from authentik.providers.oauth2.models import ScopeMapping
from authentik.providers.proxy.models import ProxyProvider
from django.db import transaction

with transaction.atomic():
    provider = ProxyProvider.objects.create(
        name="Knock outpost",
        mode="proxy",
        external_host="https://knock-authentik.test",
        internal_host=f"http://{os.environ['E2E_NODE_IP']}:30081",
        authorization_flow=Flow.objects.get(slug="default-provider-authorization-implicit-consent"),
        invalidation_flow=Flow.objects.get(slug="default-provider-invalidation-flow"),
        basic_auth_enabled=True,
        basic_auth_user_attribute="owner",
        basic_auth_password_attribute="credential",
        intercept_header_auth=False,
    )
    provider.set_oauth_defaults()
    provider.save()
    provider.property_mappings.remove(ScopeMapping.objects.get(managed="goauthentik.io/providers/proxy/scope-proxy"))
    provider.property_mappings.add(ScopeMapping.objects.create(
        name="Knock test credentials",
        scope_name="ak_proxy",
        expression='return {"ak_proxy": {"user_attributes": {"owner": request.user.uid, "credential": %r}}}'
                   % os.environ["E2E_KNOCK_SECRET"],
    ))
    app = Application.objects.create(name="Knock outpost", slug="knock-outpost", provider=provider)
    PolicyBinding.objects.create(target=app, user=User.objects.get(username="knock-user"), order=0)
    outpost = Outpost.objects.get(name="authentik Embedded Outpost")
    outpost.config = replace(outpost.config, authentik_host="https://idp-authentik.test")
    outpost.providers.add(provider)
    outpost.save()
