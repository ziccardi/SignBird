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
		fmt.Fprintln(os.Stdout, "Usage: signbird <login|credentials|sign> [options]")
		return nil
	}
	if args[0] == "login" {
		return login(args[1:])
	}
	list := args[0] == "credentials"
	if args[0] != "sign" && !list {
		return fmt.Errorf("unknown command %q (see signbird --help)", args[0])
	}
	flags := flag.NewFlagSet("signbird "+args[0], flag.ContinueOnError)
	baseURL := flags.String("url", "", "SignBird base URL (defaults to the saved session URL)")
	var automatic bool
	var keyID, credentialID string
	if !list {
		flags.BoolVar(&automatic, "automatic", false, "request automatic signing under an explicit service account grant")
		flags.StringVar(&keyID, "key", "", "signing key ID (required for automatic signing)")
		flags.StringVar(&credentialID, "credential", "", "signing credential ID")
		flags.Usage = func() {
			fmt.Fprintln(flags.Output(), "Usage: signbird sign -credential CREDENTIAL_ID [options] FILE")
			flags.PrintDefaults()
		}
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if list && flags.NArg() != 0 {
		return errors.New("credentials accepts no positional arguments")
	}
	if !list && (flags.NArg() != 1 || credentialID == "" || (automatic && keyID == "")) {
		flags.Usage()
		return errors.New("a credential and one input file are required; automatic signing also requires a key")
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

	if list {
		credentials, err := client.ListCredentials(context.Background())
		if err != nil {
			return err
		}
		for _, credential := range credentials {
			fmt.Fprintf(os.Stdout, "%s\t%s\n", credential.ID, credential.SubjectDN)
		}
		return nil
	}

	filename := flags.Arg(0)
	options := signbird.SignOptions{
		KeyID: keyID, CredentialID: credentialID, Automatic: automatic,
	}
	if !automatic {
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
