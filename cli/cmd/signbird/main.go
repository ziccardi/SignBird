// Command signbird signs a local file through SignBird.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	signbird "github.com/ziccardi/SignBird/sdk/go"
	"golang.org/x/term"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(os.Stdout, "Usage: signbird <login|sign> [options]")
		return nil
	}
	if args[0] == "login" {
		return login(args[1:])
	}
	if args[0] != "sign" {
		return fmt.Errorf("unknown command %q (see signbird --help)", args[0])
	}
	flags := flag.NewFlagSet("signbird sign", flag.ContinueOnError)
	baseURL := flags.String("url", "", "SignBird base URL (defaults to the saved session URL)")
	automatic := flags.Bool("automatic", false, "request automatic signing under an explicit service account grant")
	keyID := flags.String("key", "", "signing key ID")
	credentialID := flags.String("credential", "", "signing credential ID")
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: signbird sign -key KEY_ID -credential CREDENTIAL_ID [options] FILE")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 1 || *keyID == "" || *credentialID == "" {
		flags.Usage()
		return errors.New("a key, a credential, and one input file are required")
	}

	reader := bufio.NewReader(os.Stdin)
	readSecret := func(prompt string) (string, error) {
		fmt.Fprint(os.Stderr, prompt)
		fd := int(os.Stdin.Fd())
		if term.IsTerminal(fd) {
			value, err := term.ReadPassword(fd)
			fmt.Fprintln(os.Stderr)
			return strings.TrimSpace(string(value)), err
		}
		value, err := reader.ReadString('\n')
		if errors.Is(err, io.EOF) && len(value) != 0 {
			err = nil
		}
		return strings.TrimSpace(value), err
	}

	token := strings.TrimSpace(os.Getenv("SIGNBIRD_ACCESS_TOKEN"))
	apiURL := *baseURL
	if apiURL != "" {
		var err error
		apiURL, err = endpoint(apiURL)
		if err != nil {
			return err
		}
	}
	if token == "" {
		saved, err := loadSession(apiURL)
		if err != nil {
			return err
		}
		apiURL, token = saved.APIURL, saved.Token
	} else if apiURL == "" {
		apiURL = defaultAPIURL
	}
	client, err := signbird.NewClient(signbird.Config{
		BaseURL: apiURL,
		AccessToken: func(context.Context) (string, error) {
			return token, nil
		},
		HTTPClient: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	})
	if err != nil {
		return err
	}

	filename := flags.Arg(0)
	options := signbird.SignOptions{
		KeyID: *keyID, CredentialID: *credentialID, Automatic: *automatic,
	}
	if !*automatic {
		options.OTP = func(context.Context) (string, error) {
			return readSecret("Authenticator code: ")
		}
	}
	err = signFile(context.Background(), client, filename, options)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stdout, filename+".p7m")
	return nil
}
