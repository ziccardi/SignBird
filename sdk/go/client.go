// Package signbird creates attached CAdES signatures using SignBird's remote signing service.
package signbird

import (
	"context"
	"net/http"

	"github.com/ziccardi/SignBird/sdk/go/internal/api"
)

// Config configures a SignBird signing client.
type Config struct {
	BaseURL     string
	AccessToken func(context.Context) (string, error)
	HTTPClient  *http.Client
}

// Client signs local content through SignBird.
type Client struct {
	api *api.Client
}

// NewClient creates a client. AccessToken is called before each API request.
func NewClient(config Config) (*Client, error) {
	client, err := api.New(config.BaseURL, config.AccessToken, config.HTTPClient)
	if err != nil {
		return nil, err
	}
	return &Client{api: client}, nil
}

// Credential identifies a usable signing credential and its certificate subject.
type Credential struct {
	ID        string
	SubjectDN string
}

// ListCredentials returns the credentials available to the authenticated CSC user.
func (c *Client) ListCredentials(ctx context.Context) ([]Credential, error) {
	entries, err := c.api.ListCredentials(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]Credential, 0, len(entries))
	for _, entry := range entries {
		result = append(result, Credential{ID: entry.ID, SubjectDN: entry.Cert.SubjectDN})
	}
	return result, nil
}
