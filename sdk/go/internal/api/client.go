package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	baseURL *url.URL
	token   func(context.Context) (string, error)
	http    http.Client
}

type Certificate struct {
	CredentialID   string `json:"credentialId"`
	CertificatePEM string `json:"certificatePem"`
	ChainPEM       string `json:"chainPem"`
}

func New(baseURL string, token func(context.Context) (string, error), client *http.Client) (*Client, error) {
	base, err := url.Parse(baseURL)
	if err != nil || base == nil || base.Hostname() == "" || (base.Scheme != "https" && base.Scheme != "http") ||
		base.User != nil || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" {
		return nil, errors.New("invalid SignBird base URL")
	}
	if token == nil {
		return nil, errors.New("an access token provider is required")
	}
	var configured http.Client
	if client != nil {
		configured = *client
	}
	if configured.Timeout == 0 {
		configured.Timeout = 30 * time.Second
	}
	configured.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{baseURL: base, token: token, http: configured}, nil
}

func (c *Client) Certificate(ctx context.Context, keyID, credentialID string) (Certificate, error) {
	var key struct {
		Certificates []Certificate `json:"certificates"`
	}
	if err := c.call(ctx, http.MethodGet, c.baseURL.JoinPath("v1", "keys", keyID), "", nil, &key); err != nil {
		return Certificate{}, err
	}
	for _, certificate := range key.Certificates {
		if certificate.CredentialID == credentialID {
			return certificate, nil
		}
	}
	return Certificate{}, errors.New("credential not found on the selected key")
}

func (c *Client) AutomaticCertificate(ctx context.Context, keyID, credentialID string) (Certificate, error) {
	var result struct {
		Certificate
		KeyID string `json:"keyId"`
	}
	if err := c.call(ctx, http.MethodGet, c.baseURL.JoinPath("v1", "signing-credentials", credentialID, "certificate"), "", nil, &result); err != nil {
		return Certificate{}, err
	}
	if result.KeyID != keyID || result.CredentialID != credentialID {
		return Certificate{}, errors.New("credential not found on the selected key")
	}
	return result.Certificate, nil
}

func (c *Client) Sign(ctx context.Context, credentialID, scheme, otp string, digest []byte) ([]byte, error) {
	request := struct {
		CredentialID string `json:"credentialId"`
		Digest       []byte `json:"digest"`
		Algorithm    string `json:"hashAlgorithm"`
		Scheme       string `json:"signatureScheme"`
	}{credentialID, digest, "SHA-256", scheme}
	var response struct {
		Signature []byte `json:"signature"`
	}
	err := c.call(ctx, http.MethodPost, c.baseURL.JoinPath("v1", "signatures", "digest"), otp, request, &response)
	return response.Signature, err
}

func (c *Client) call(ctx context.Context, method string, endpoint *url.URL, otp string, body, result any) error {
	var input io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		input = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), input)
	if err != nil {
		return err
	}
	token, err := c.token(ctx)
	if err != nil {
		return fmt.Errorf("get access token: %w", err)
	}
	if strings.TrimSpace(token) == "" {
		return errors.New("access token is empty")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if otp != "" {
		request.Header.Set("X-TOTP-Code", otp)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("SignBird API returned HTTP %d", response.StatusCode)
	}
	const maxResponse = 16 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil {
		return err
	}
	if len(data) > maxResponse {
		return errors.New("SignBird API response is too large")
	}
	return json.Unmarshal(data, result)
}
