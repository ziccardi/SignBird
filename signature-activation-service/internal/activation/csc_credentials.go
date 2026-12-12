package activation

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

type cscCredentialOptions struct {
	Certificates string `json:"certificates"`
	CertInfo     bool   `json:"certInfo"`
	AuthInfo     bool   `json:"authInfo"`
	Lang         string `json:"lang"`
	ClientData   string `json:"clientData"`
}

func (options cscCredentialOptions) valid() bool {
	switch options.Certificates {
	case "", "none", "single", "chain":
		return true
	default:
		return false
	}
}

func (s *service) cscList(w http.ResponseWriter, r *http.Request) {
	var input struct {
		cscCredentialOptions
		UserID         *string `json:"userID"`
		CredentialInfo bool    `json:"credentialInfo"`
		OnlyValid      bool    `json:"onlyValid"`
	}
	if !decodeCSC(w, r, &input, true) {
		return
	}
	if input.UserID != nil || (input.CredentialInfo && !input.cscCredentialOptions.valid()) {
		cscInvalid(w, "Invalid credential list parameters")
		return
	}

	ids := make([]string, 0)
	details := make([]map[string]any, 0)
	seen := make(map[string]bool)
	add := func(credential signerResponse, automatic bool) error {
		if seen[credential.CredentialID] {
			return nil
		}
		if input.CredentialInfo {
			info, err := credential.cscInfo(input.cscCredentialOptions, automatic)
			if err != nil {
				return err
			}
			info["credentialID"] = credential.CredentialID
			details = append(details, info)
		}
		ids = append(ids, credential.CredentialID)
		seen[credential.CredentialID] = true
		return nil
	}

	granted, err := s.cscGrantedCredentials(r)
	if err != nil {
		cscUnexpected(w, err)
		return
	}
	for _, entry := range granted {
		credential, err := s.cscAutomaticCredential(r, entry.id, entry.grant)
		if errors.Is(err, errCredential) {
			continue
		}
		if err != nil {
			cscSignerError(w, err)
			return
		}
		credential.CredentialID = entry.id
		if err := add(credential, true); err != nil {
			cscUnexpected(w, err)
			return
		}
	}

	const batchSize = 10
	query := url.Values{"limit": {strconv.Itoa(batchSize)}}
	if input.CredentialInfo {
		query.Set("details", "true")
	}
	for {
		var batch []signerResponse
		err := s.signer.send(r, http.MethodGet, "/internal/signing-credentials?"+query.Encode(), nil, &batch, func(req *http.Request) {
			req.Header.Set("Authorization", r.Header.Get("Authorization"))
		})
		if err != nil {
			cscSignerError(w, err)
			return
		}
		for _, credential := range batch {
			if err := add(credential, false); err != nil {
				cscUnexpected(w, err)
				return
			}
		}
		if len(batch) < batchSize {
			break
		}
		query.Set("after", batch[len(batch)-1].CredentialID)
	}

	result := map[string]any{"credentialIDs": ids}
	if input.CredentialInfo {
		result["credentialInfos"] = details
	}
	if input.OnlyValid {
		result["onlyValid"] = true
	}
	reply(w, http.StatusOK, result)
}

func (s *service) cscInfo(w http.ResponseWriter, r *http.Request) {
	var input struct {
		cscCredentialOptions
		CredentialID string `json:"credentialID"`
	}
	if !decodeCSC(w, r, &input, false) {
		return
	}
	if !identifier.MatchString(input.CredentialID) || !input.cscCredentialOptions.valid() {
		cscInvalid(w, "Invalid credential information parameters")
		return
	}
	grant, err := s.cscGrant(r, input.CredentialID)
	automatic := err == nil
	var credential signerResponse
	switch {
	case automatic:
		credential, err = s.cscAutomaticCredential(r, input.CredentialID, grant)
	case errors.Is(err, pgx.ErrNoRows):
		err = s.signer.call(r, http.MethodGet, input.CredentialID, nil, &credential)
	default:
		cscUnexpected(w, err)
		return
	}
	if err != nil {
		cscSignerError(w, err)
		return
	}
	result, err := credential.cscInfo(input.cscCredentialOptions, automatic)
	if err != nil {
		cscUnexpected(w, err)
		return
	}
	w.Header().Set("X-SignBird-Key-Id", credential.KeyID)
	reply(w, http.StatusOK, result)
}

func (credential signerResponse) cscInfo(options cscCredentialOptions, automatic bool) (map[string]any, error) {
	leaf, _ := pem.Decode([]byte(credential.CertificatePEM))
	if leaf == nil || leaf.Type != "CERTIFICATE" {
		return nil, errors.New("invalid signer certificate")
	}
	cert, err := x509.ParseCertificate(leaf.Bytes)
	if err != nil {
		return nil, err
	}
	key := map[string]any{"status": "enabled"}
	switch publicKey := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		key["algo"], key["len"] = []string{cscRSA, cscRSA256, cscRSA512}, publicKey.N.BitLen()
	case *ecdsa.PublicKey:
		key["algo"], key["len"] = []string{cscECDSA256, cscECDSA512}, publicKey.Params().BitSize
		switch publicKey.Params().Name {
		case "P-256":
			key["curve"] = "1.2.840.10045.3.1.7"
		case "P-521":
			key["curve"] = "1.3.132.0.35"
		default:
			return nil, errors.New("unsupported signing curve")
		}
	default:
		return nil, errors.New("unsupported signing key")
	}

	certInfo := map[string]any{}
	if options.Certificates != "none" {
		certificates := []string{base64.StdEncoding.EncodeToString(cert.Raw)}
		if options.Certificates == "chain" {
			rest := []byte(credential.ChainPEM)
			for len(bytes.TrimSpace(rest)) != 0 {
				var issuer *pem.Block
				issuer, rest = pem.Decode(rest)
				if issuer == nil || issuer.Type != "CERTIFICATE" {
					return nil, errors.New("invalid signer certificate chain")
				}
				if !bytes.Equal(issuer.Bytes, cert.Raw) {
					certificates = append(certificates, base64.StdEncoding.EncodeToString(issuer.Bytes))
				}
			}
		}
		certInfo["certificates"] = certificates
	}
	if options.CertInfo {
		var issuer, subject pkix.RDNSequence
		if _, err := asn1.Unmarshal(cert.RawIssuer, &issuer); err != nil {
			return nil, err
		}
		if _, err := asn1.Unmarshal(cert.RawSubject, &subject); err != nil {
			return nil, err
		}
		qcStatements, err := certificateQCStatements(cert)
		if err != nil {
			return nil, err
		}
		certInfo["issuerDN"], certInfo["subjectDN"] = issuer.String(), subject.String()
		certInfo["serialNumber"] = strings.ToUpper(cert.SerialNumber.Text(16))
		certInfo["validFrom"], certInfo["validTo"] = cert.NotBefore.UTC().Format("20060102150405Z"), cert.NotAfter.UTC().Format("20060102150405Z")
		certInfo["qcStatements"] = qcStatements
	}
	auth := map[string]any{"mode": "explicit"}
	if options.AuthInfo {
		objects := []map[string]string{}
		if !automatic {
			auth["expression"] = "OTP"
			objects = append(objects, map[string]string{
				"type": "Password", "id": "OTP", "format": "N", "generator": "totp", "label": "Authenticator code",
			})
		}
		auth["objects"] = objects
	}
	return map[string]any{"key": key, "cert": certInfo, "auth": auth, "SCAL": "2", "multisign": 1, "lang": "en-US"}, nil
}

func certificateQCStatements(cert *x509.Certificate) ([]string, error) {
	result := make([]string, 0)
	for _, extension := range cert.Extensions {
		if !extension.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 3}) {
			continue
		}
		var statements []struct {
			ID   asn1.ObjectIdentifier
			Info asn1.RawValue `asn1:"optional"`
		}
		if rest, err := asn1.Unmarshal(extension.Value, &statements); err != nil || len(rest) != 0 {
			return nil, errors.New("invalid certificate QC statements")
		}
		for _, statement := range statements {
			result = append(result, statement.ID.String())
		}
	}
	return result, nil
}
