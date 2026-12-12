package activation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var errKeycloakNotFound = errors.New("Keycloak resource not found")

var errClientExists = errors.New("Keycloak client already exists")

type keycloakProvisioner struct {
	issuer, audience, clientsURL, usersURL, clientID, secret string
	client                                                   http.Client
}

func newKeycloakProvisioner(issuer, audience, clientID, secret string) (*keycloakProvisioner, error) {
	if clientID == "" && secret == "" {
		return nil, nil
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()))) ||
		clientID == "" || secret == "" {
		return nil, errors.New("invalid Keycloak provisioning configuration")
	}
	prefix, realm, ok := strings.Cut(strings.TrimRight(u.Path, "/"), "/realms/")
	if !ok || realm == "" || strings.Contains(realm, "/") {
		return nil, errors.New("Keycloak issuer must identify a single realm")
	}
	u.Path, u.RawPath = prefix, ""
	return &keycloakProvisioner{
		issuer: strings.TrimRight(issuer, "/"), audience: audience, clientID: clientID, secret: secret,
		usersURL:   u.JoinPath("admin", "realms", realm, "users").String(),
		clientsURL: u.JoinPath("admin", "realms", realm, "clients").String(),
		client: http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}, nil
}

func (k *keycloakProvisioner) token(ctx context.Context) (string, error) {
	form := url.Values{"grant_type": {"client_credentials"}}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, k.issuer+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	r.SetBasicAuth(k.clientID, k.secret)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var result struct {
		Token string `json:"access_token"`
	}
	if err := k.send(r, http.StatusOK, &result); err != nil {
		return "", err
	}
	if result.Token == "" {
		return "", errors.New("Keycloak did not return a provisioning token")
	}
	return result.Token, nil
}

func (k *keycloakProvisioner) create(ctx context.Context, token, id, clientID, secret string) error {
	return k.admin(ctx, http.MethodPost, k.clientsURL, token, http.StatusCreated, map[string]any{
		"id": id, "clientId": clientID, "secret": secret, "protocol": "openid-connect",
		"enabled": true, "publicClient": false, "fullScopeAllowed": false,
		"serviceAccountsEnabled": true, "standardFlowEnabled": false,
		"implicitFlowEnabled": false, "directAccessGrantsEnabled": false,
		"protocolMappers": []map[string]any{{
			"name": "SignBird API audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
			"config": map[string]string{"included.custom.audience": k.audience, "access.token.claim": "true", "id.token.claim": "false"},
		}},
	}, nil)
}

func (k *keycloakProvisioner) assignCSCServiceScope(ctx context.Context, token, id string) error {
	var scopes []struct {
		ID         string            `json:"id"`
		Name       string            `json:"name"`
		Protocol   string            `json:"protocol"`
		Attributes map[string]string `json:"attributes"`
	}
	scopesURL := strings.TrimSuffix(k.clientsURL, "/clients") + "/client-scopes"
	if err := k.admin(ctx, http.MethodGet, scopesURL, token, http.StatusOK, nil, &scopes); err != nil {
		return err
	}
	for _, scope := range scopes {
		if scope.Name == "service" && scope.Protocol == "openid-connect" && scope.Attributes["include.in.token.scope"] == "true" {
			return k.admin(ctx, http.MethodPut, k.clientsURL+"/"+id+"/optional-client-scopes/"+url.PathEscape(scope.ID),
				token, http.StatusNoContent, nil, nil)
		}
	}
	// Operators can configure the scope and enable CSC for this client after provisioning.
	return nil
}

func (k *keycloakProvisioner) subject(ctx context.Context, token, id string) (string, error) {
	var user struct {
		ID string `json:"id"`
	}
	if err := k.admin(ctx, http.MethodGet, k.clientsURL+"/"+id+"/service-account-user", token, http.StatusOK, nil, &user); err != nil {
		return "", err
	}
	if user.ID == "" {
		return "", errors.New("Keycloak did not return a service account identity")
	}
	return user.ID, nil
}

func (k *keycloakProvisioner) admin(ctx context.Context, method, address, token string, status int, body, result any) error {
	var input io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		input = bytes.NewReader(data)
	}
	r, err := http.NewRequestWithContext(ctx, method, address, input)
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	return k.send(r, status, result)
}

func (k *keycloakProvisioner) send(r *http.Request, status int, result any) error {
	resp, err := k.client.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict && r.Method == http.MethodPost {
		return errClientExists
	}
	if resp.StatusCode == http.StatusNotFound {
		return errKeycloakNotFound
	}
	if resp.StatusCode != status {
		return fmt.Errorf("Keycloak returned HTTP %d", resp.StatusCode)
	}
	if result != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(result)
	}
	return nil
}
