package api

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
)

type Credential struct {
	ID   string `json:"credentialID"`
	Cert struct {
		SubjectDN string `json:"subjectDN"`
	} `json:"cert"`
}

func (c *Client) ListCredentials(ctx context.Context) ([]Credential, error) {
	var result struct {
		Credentials []Credential `json:"credentialInfos"`
	}
	err := c.csc(ctx, "credentials", "list",
		map[string]any{"credentialInfo": true, "certInfo": true, "certificates": "none", "onlyValid": true}, &result)
	return result.Credentials, err
}

func (c *Client) CSCCertificate(ctx context.Context, credentialID, keyID string) (Certificate, error) {
	var result struct {
		Cert struct {
			Certificates [][]byte `json:"certificates"`
		} `json:"cert"`
	}
	var headers http.Header
	if err := c.callWithHeaders(ctx, http.MethodPost, c.baseURL.JoinPath("csc", "v2", "credentials", "info"),
		map[string]string{"credentialID": credentialID, "certificates": "chain"}, &result, &headers); err != nil {
		return Certificate{}, err
	}
	if keyID != "" && headers.Get("X-SignBird-Key-Id") != keyID {
		return Certificate{}, errors.New("credential not found on the selected key")
	}
	certificates := result.Cert.Certificates
	if len(certificates) == 0 {
		return Certificate{}, errors.New("CSC credential did not include a signing certificate")
	}
	var chain bytes.Buffer
	for _, der := range certificates[1:] {
		if err := pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return Certificate{}, err
		}
	}
	return Certificate{
		CredentialID:   credentialID,
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificates[0]})),
		ChainPEM:       chain.String(),
	}, nil
}

func (c *Client) SignCSC(ctx context.Context, credentialID, scheme, otp string, digest []byte) ([]byte, error) {
	const sha256OID = "2.16.840.1.101.3.4.2.1"
	var signAlgo string
	switch scheme {
	case "RSASSA-PKCS1-v1_5":
		signAlgo = "1.2.840.113549.1.1.11"
	case "ECDSA":
		signAlgo = "1.2.840.10045.4.3.2"
	default:
		return nil, errors.New("unsupported CSC signing scheme")
	}
	request := map[string]any{
		"credentialID": credentialID, "hashes": [][]byte{digest}, "hashAlgorithmOID": sha256OID,
		"numSignatures": 1,
	}
	if otp != "" {
		request["authData"] = []map[string]string{{"id": "OTP", "value": otp}}
	}
	var authorization struct{ SAD string }
	if err := c.csc(ctx, "credentials", "authorize", request, &authorization); err != nil {
		return nil, fmt.Errorf("authorize digest: %w", err)
	}
	if authorization.SAD == "" {
		return nil, errors.New("CSC authorization did not return a SAD")
	}
	var result struct{ Signatures [][]byte }
	if err := c.csc(ctx, "signatures", "signHash", map[string]any{
		"credentialID": credentialID, "hashes": [][]byte{digest}, "hashAlgorithmOID": sha256OID,
		"signAlgo": signAlgo, "SAD": authorization.SAD,
	}, &result); err != nil {
		return nil, fmt.Errorf("sign digest: %w", err)
	}
	if len(result.Signatures) != 1 || len(result.Signatures[0]) == 0 {
		return nil, errors.New("CSC signHash did not return one signature")
	}
	return result.Signatures[0], nil
}

func (c *Client) csc(ctx context.Context, group, method string, request, response any) error {
	return c.call(ctx, http.MethodPost, c.baseURL.JoinPath("csc", "v2", group, method), request, response)
}
