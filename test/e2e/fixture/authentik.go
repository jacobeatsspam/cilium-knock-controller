package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"cilium-knock-controller/test/e2e/internal/probe"
)

var adminClient = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func adminAPI(path string, payload any, result any) error {
	method := http.MethodGet
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		method, body = http.MethodPost, bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, "http://127.0.0.1:9000/api/v3/"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("AUTHENTIK_BOOTSTRAP_TOKEN"))
	req.Header.Set("Content-Type", "application/json")
	resp, err := adminClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("Authentik %s %s: HTTP %d", method, path, resp.StatusCode)
	}
	if result == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(result)
}

type object struct {
	PK    json.RawMessage `json:"pk"`
	Name  string          `json:"name"`
	Slug  string          `json:"slug"`
	Scope string          `json:"scope_name"`
}

func list(path string) ([]object, error) {
	var page struct{ Results []object }
	err := adminAPI(path, nil, &page)
	return page.Results, err
}

func provisionAuthentik() error {
	var auth, logout, key json.RawMessage
	var scopes []json.RawMessage
	err := probe.Until(4*time.Minute, func() error {
		flows, err := list("flows/instances/")
		if err != nil {
			return err
		}
		for _, f := range flows {
			switch f.Slug {
			case "default-provider-authorization-implicit-consent":
				auth = f.PK
			case "default-provider-invalidation-flow":
				logout = f.PK
			}
		}
		keys, err := list("crypto/certificatekeypairs/?has_key=true")
		if err != nil {
			return err
		}
		for _, k := range keys {
			if k.Name == "authentik Self-signed Certificate" {
				key = k.PK
			}
		}
		mappings, err := list("propertymappings/provider/scope/")
		if err != nil {
			return err
		}
		scopes = nil
		for _, m := range mappings {
			if m.Scope == "openid" || m.Scope == "profile" {
				scopes = append(scopes, m.PK)
			}
		}
		if auth == nil || logout == nil || key == nil || len(scopes) != 2 {
			return errors.New("waiting for Authentik default flows, signing key and scopes")
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, u := range []struct{ name, email, passwordEnv string }{
		{"knock-user", "visitor@example.test", "E2E_USER_PASSWORD"},
		{"knock-denied", "visitor@outside.test", "E2E_DENIED_PASSWORD"},
	} {
		var user struct{ PK int }
		err := adminAPI("core/users/", map[string]any{"username": u.name, "name": u.name, "email": u.email, "is_active": true, "attributes": map[string]bool{"email_verified": true}}, &user)
		if err != nil {
			return err
		}
		if err := adminAPI(fmt.Sprintf("core/users/%d/set_password/", user.PK), map[string]string{"password": os.Getenv(u.passwordEnv)}, nil); err != nil {
			return err
		}
	}
	var email, provider object
	if err := adminAPI("propertymappings/provider/scope/", map[string]string{
		"name": "Knock test email", "scope_name": "email",
		"expression": `return {"email": request.user.email, "email_verified": request.user.attributes.get("email_verified", False)}`,
	}, &email); err != nil {
		return err
	}
	if err := adminAPI("providers/oauth2/", map[string]any{
		"name": "knock-e2e", "authorization_flow": auth, "invalidation_flow": logout, "client_type": "confidential",
		"grant_types": []string{"authorization_code"}, "client_id": "knock-e2e", "client_secret": os.Getenv("E2E_CLIENT_SECRET"),
		"signing_key": key, "property_mappings": append(scopes, email.PK),
		"redirect_uris": []map[string]string{
			{"matching_mode": "strict", "url": "https://knock-authentik.test/oauth2/callback"},
			{"matching_mode": "strict", "url": "https://app-authentik.test/oauth2/callback"},
		},
	}, &provider); err != nil {
		return err
	}
	if err := adminAPI("core/applications/", map[string]any{"name": "Knock E2E", "slug": "knock-e2e", "provider": provider.PK}, nil); err != nil {
		return err
	}
	const issuer = "https://idp-authentik.test/application/o/knock-e2e/"
	resp, err := adminClient.Get(issuer + ".well-known/openid-configuration")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var discovery struct{ Issuer string }
	if err := json.NewDecoder(resp.Body).Decode(&discovery); err != nil {
		return err
	}
	if resp.StatusCode != 200 || discovery.Issuer != issuer {
		return errors.New("Authentik published an unexpected issuer")
	}
	return nil
}
