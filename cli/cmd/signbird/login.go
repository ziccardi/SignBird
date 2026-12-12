package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

const (
	defaultAPIURL = "http://127.0.0.1:5173"
	defaultIssuer = "http://localhost:8180/realms/signbird"
	callbackAddr  = "127.0.0.1:58743"
	callbackPath  = "/callback"
)

func login(args []string) error {
	flags := flag.NewFlagSet("signbird login", flag.ContinueOnError)
	apiURL := flags.String("url", defaultAPIURL, "SignBird base URL")
	issuer := flags.String("issuer", defaultIssuer, "Keycloak realm issuer URL")
	clientID := flags.String("client-id", "signbird-cli", "Keycloak client ID")
	service := flags.Bool("client-credentials", false, "authenticate as a service account without a browser")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *clientID == "" {
		return errors.New("login requires a client ID and accepts no positional arguments")
	}
	api, err := endpoint(*apiURL)
	if err != nil {
		return fmt.Errorf("invalid SignBird URL: %w", err)
	}
	realm, err := endpoint(*issuer)
	if err != nil {
		return fmt.Errorf("invalid Keycloak issuer: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	config := oauth2.Config{
		ClientID: *clientID,
		Scopes:   []string{"openid", "service"},
		Endpoint: oauth2.Endpoint{
			AuthURL:   realm + "/protocol/openid-connect/auth",
			TokenURL:  realm + "/protocol/openid-connect/token",
			AuthStyle: oauth2.AuthStyleInParams,
		},
		RedirectURL: "http://" + callbackAddr + callbackPath,
	}
	var token *oauth2.Token
	if *service {
		secret := os.Getenv("SIGNBIRD_CLIENT_SECRET")
		if secret == "" || *clientID == "signbird-cli" {
			return errors.New("client credentials require a dedicated -client-id and SIGNBIRD_CLIENT_SECRET")
		}
		token, err = serviceToken(ctx, config.ClientID, config.Endpoint.TokenURL, secret)
	} else {
		token, err = authorize(ctx, config, openBrowser)
	}
	if err != nil {
		return err
	}
	if token.AccessToken == "" || token.Expiry.IsZero() || !token.Expiry.After(time.Now()) || !strings.EqualFold(token.TokenType, "Bearer") {
		return errors.New("Keycloak did not return a valid bearer token with an expiration")
	}
	if err := saveSession(session{APIURL: api, Token: token.AccessToken, ExpiresAt: token.Expiry}); err != nil {
		return fmt.Errorf("save login: %w", err)
	}
	fmt.Fprintln(os.Stdout, "Signed in to", api)
	return nil
}

func serviceToken(ctx context.Context, clientID, tokenURL, secret string) (*oauth2.Token, error) {
	config := clientcredentials.Config{
		ClientID: clientID, ClientSecret: secret, TokenURL: tokenURL,
		Scopes:    []string{"service"},
		AuthStyle: oauth2.AuthStyleInHeader,
	}
	token, err := config.Token(tokenContext(ctx))
	if err != nil {
		return nil, errors.New("could not authenticate the service account with Keycloak")
	}
	return token, nil
}

func tokenContext(ctx context.Context) context.Context {
	// Token requests carry credentials and must stay on the configured issuer.
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return context.WithValue(ctx, oauth2.HTTPClient, client)
}

func authorize(ctx context.Context, config oauth2.Config, open func(string)) (*oauth2.Token, error) {
	listener, err := net.Listen("tcp4", callbackAddr)
	if err != nil {
		return nil, fmt.Errorf("listen for login callback: %w", err)
	}
	state, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	type callback struct {
		code string
		err  error
	}
	result := make(chan callback, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+callbackPath, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if q.Get("state") != state {
			http.Error(w, "Invalid login state.", http.StatusBadRequest)
			return
		}
		outcome := callback{code: q.Get("code")}
		if outcome.code == "" || q.Get("error") != "" {
			outcome.err = errors.New("Keycloak login was denied or canceled")
		}
		select {
		case result <- outcome:
			fmt.Fprintln(w, "Return to the SignBird terminal to finish signing in.")
		default:
			http.Error(w, "Login callback already received.", http.StatusConflict)
		}
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	defer server.Close()
	serverErrors := make(chan error, 1)
	go func() { serverErrors <- server.Serve(listener) }()
	open(config.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier)))

	select {
	case response := <-result:
		if response.err != nil {
			return nil, response.err
		}
		token, err := config.Exchange(tokenContext(ctx), response.code, oauth2.VerifierOption(verifier))
		if err != nil {
			return nil, errors.New("could not exchange the authorization code with Keycloak")
		}
		return token, nil
	case err := <-serverErrors:
		return nil, err
	case <-ctx.Done():
		return nil, fmt.Errorf("waiting for login: %w", ctx.Err())
	}
}

func endpoint(value string) (string, error) {
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("expected an absolute URL without credentials, query, or fragment")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || ip.IsLoopback())) {
		return "", errors.New("HTTPS is required outside loopback")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func openBrowser(address string) {
	fmt.Fprintln(os.Stderr, "Open this URL in your browser if it does not open automatically:")
	fmt.Fprintln(os.Stderr, address)
	var command *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		command = exec.Command("open", address)
	case "linux":
		command = exec.Command("xdg-open", address)
	case "windows":
		command = exec.Command("rundll32", "url.dll,FileProtocolHandler", address)
	default:
		return
	}
	if command.Start() == nil {
		go func() { _ = command.Wait() }()
	}
}
