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
