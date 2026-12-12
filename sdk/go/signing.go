package signbird

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/ziccardi/SignBird/sdk/go/internal/api"
	"github.com/ziccardi/SignBird/sdk/go/internal/cades"
)

var (
	resourceID = regexp.MustCompile(`^[a-f0-9]{32}$`)
	otpCode    = regexp.MustCompile(`^[0-9]{6}$`)
)

// SignOptions identifies the key and credential and supplies the user's approval.
type SignOptions struct {
	// KeyID checks the selected key when provided. Automatic signing requires it.
	KeyID        string
	CredentialID string
	// OTP supplies a fresh code immediately before CSC authorization.
	OTP func(context.Context) (string, error)
	// Automatic requests signing under a server-side service account grant.
	Automatic bool
}

// SignP7M reads src and writes an attached CAdES-BES P7M to dst.
// It buffers the original and the CMS output in memory. Only the digest of
// the CMS signed attributes is sent to the signing API.
func (c *Client) SignP7M(ctx context.Context, dst io.Writer, src io.Reader, options SignOptions) error {
	if !resourceID.MatchString(options.CredentialID) ||
		((options.Automatic || options.KeyID != "") && !resourceID.MatchString(options.KeyID)) {
		return errors.New("invalid key or credential identifier")
	}
	if (options.OTP != nil) == options.Automatic {
		return errors.New("provide either an OTP callback or automatic signing")
	}
	var certificate api.Certificate
	var err error
	switch {
	case options.Automatic:
		certificate, err = c.api.CSCCertificate(ctx, options.CredentialID, options.KeyID)
	case options.KeyID != "":
		// Preserve the caller's key-to-credential check when a key is explicitly selected.
		if _, err = c.api.Certificate(ctx, options.KeyID, options.CredentialID); err != nil {
			return fmt.Errorf("check signing key: %w", err)
		}
		fallthrough
	default:
		certificate, err = c.api.CSCCertificate(ctx, options.CredentialID, "")
	}
	if err != nil {
		return fmt.Errorf("get signing credential: %w", err)
	}
	leaf, chain, err := cades.ParseCertificates(certificate.CertificatePEM, certificate.ChainPEM)
	if err != nil {
		return err
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return errors.New("signing certificate is outside its validity period")
	}
	content, err := io.ReadAll(src)
	if err != nil {
		return fmt.Errorf("read source document: %w", err)
	}
	signed, err := cades.SignBES(content, leaf, chain, func(scheme string, digest []byte) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if options.Automatic {
			return c.api.SignCSC(ctx, options.CredentialID, scheme, "", digest)
		}
		code, err := options.OTP(ctx)
		if err != nil {
			return nil, fmt.Errorf("get signing approval: %w", err)
		}
		if !otpCode.MatchString(code) {
			return nil, errors.New("OTP must contain six digits")
		}
		return c.api.SignCSC(ctx, options.CredentialID, scheme, code, digest)
	})
	if err != nil {
		return fmt.Errorf("create P7M: %w", err)
	}
	if written, err := dst.Write(signed); err != nil {
		return fmt.Errorf("write P7M: %w", err)
	} else if written != len(signed) {
		return io.ErrShortWrite
	}
	return nil
}
