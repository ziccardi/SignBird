package signbird_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
	signbird "github.com/ziccardi/SignBird/sdk/go"
)

func TestSignP7M(t *testing.T) {
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, suite := range []struct {
		name, scheme string
		signer       crypto.Signer
	}{
		{"RSA", "RSASSA-PKCS1-v1_5", rsaKey},
		{"ECDSA", "ECDSA", ecKey},
	} {
		t.Run(suite.name, func(t *testing.T) {
			testSignP7M(t, issuerKey, suite.signer, suite.scheme)
		})
	}
}

func testSignP7M(t *testing.T, issuerKey, signer crypto.Signer, scheme string) {
	t.Helper()
	ca, leaf, issuerPEM, leafPEM := certificates(t, issuerKey, signer)
	keyID, credentialID := strings.Repeat("a", 32), strings.Repeat("b", 32)
	content := []byte{0, 0x80, 0xff, 13, 10, 0, 'S', 'B'}
	fileDigest := sha256.Sum256(content)
	var signatureRequests atomic.Int32
	var corrupted atomic.Bool
	var automatic atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-access-token" {
			t.Error("API request did not include the bearer token")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/keys/" + keyID:
			_ = json.NewEncoder(w).Encode(map[string]any{"certificates": []map[string]string{{
				"credentialId": credentialID, "certificatePem": leafPEM, "chainPem": issuerPEM,
			}}})
		case "POST /csc/v2/credentials/info":
			w.Header().Set("X-SignBird-Key-Id", keyID)
			_ = json.NewEncoder(w).Encode(map[string]any{"cert": map[string]any{"certificates": [][]byte{leaf.Raw, ca.Raw}}})
		case "POST /csc/v2/credentials/list":
			_ = json.NewEncoder(w).Encode(map[string]any{"credentialInfos": []map[string]any{{
				"credentialID": credentialID, "cert": map[string]string{"subjectDN": leaf.Subject.String()},
			}}})
		case "POST /csc/v2/credentials/authorize", "POST /csc/v2/signatures/signHash":
			var req struct {
				CredentialID, HashAlgorithmOID, SAD, SignAlgo string
				Hashes                                        [][]byte
				NumSignatures                                 int
				AuthData                                      []struct{ ID, Value string }
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.CredentialID != credentialID || req.HashAlgorithmOID != "2.16.840.1.101.3.4.2.1" ||
				len(req.Hashes) != 1 || len(req.Hashes[0]) != sha256.Size || bytes.Equal(req.Hashes[0], fileDigest[:]) {
				t.Error("unexpected CSC digest request")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.URL.Path == "/csc/v2/credentials/authorize" {
				if req.NumSignatures != 1 || (automatic.Load() && len(req.AuthData) != 0) ||
					(!automatic.Load() && (len(req.AuthData) != 1 || req.AuthData[0].ID != "OTP" || req.AuthData[0].Value != "123456")) {
					t.Error("unexpected CSC approval request")
				}
				_ = json.NewEncoder(w).Encode(map[string][]byte{"SAD": req.Hashes[0]})
				return
			}
			signatureRequests.Add(1)
			wantOID := "1.2.840.113549.1.1.11"
			if scheme == "ECDSA" {
				wantOID = "1.2.840.10045.4.3.2"
			}
			if req.SignAlgo != wantOID || req.SAD != base64.StdEncoding.EncodeToString(req.Hashes[0]) ||
				len(req.AuthData) != 0 || r.Header.Get("X-TOTP-Code") != "" {
				t.Error("signHash did not use the authorized digest and SAD")
			}
			signature, err := signer.Sign(rand.Reader, req.Hashes[0], crypto.SHA256)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if corrupted.Load() {
				signature[len(signature)-1] ^= 1
			}
			_ = json.NewEncoder(w).Encode(map[string][][]byte{"signatures": {signature}})
		default:
			t.Errorf("unexpected API request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client, err := signbird.NewClient(signbird.Config{
		BaseURL: server.URL, AccessToken: func(context.Context) (string, error) { return "test-access-token", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	options := signbird.SignOptions{
		CredentialID: credentialID,
		OTP:          func(context.Context) (string, error) { return "123456", nil },
	}
	var output bytes.Buffer
	ctx := context.Background()
	credentials, err := client.ListCredentials(ctx)
	if err != nil || len(credentials) != 1 || credentials[0].ID != credentialID || credentials[0].SubjectDN != leaf.Subject.String() {
		t.Fatalf("unexpected credential list: %v, %v", credentials, err)
	}
	if err := client.SignP7M(ctx, &output, bytes.NewReader(content), options); err != nil {
		t.Fatal(err)
	}
	signed, err := pkcs7.Parse(output.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := signed.Verify(); err != nil {
		t.Fatal(err)
	}
	if len(signed.Certificates) != 2 || !signed.GetOnlySigner().Equal(leaf) || !bytes.Equal(content, signed.Content) {
		t.Fatal("P7M did not preserve the content and the signing chain")
	}
	verifyWithOpenSSL(t, output.Bytes(), ca, content)

	corrupted.Store(true)
	options.KeyID = keyID
	output.Reset()
	if err := client.SignP7M(ctx, &output, bytes.NewReader(content), options); err == nil || output.Len() != 0 {
		t.Fatal("an invalid remote signature produced output")
	}

	cancelled := errors.New("approval cancelled")
	options.OTP = func(context.Context) (string, error) { return "", cancelled }
	if err := client.SignP7M(ctx, &output, bytes.NewReader(content), options); !errors.Is(err, cancelled) ||
		signatureRequests.Load() != 2 || output.Len() != 0 {
		t.Fatalf("cancelled approval did not stop signing: %v", err)
	}
	corrupted.Store(false)
	automatic.Store(true)
	options.Automatic, options.OTP = true, nil
	if err := client.SignP7M(ctx, &output, bytes.NewReader(content), options); err != nil {
		t.Fatal(err)
	}
	verifyWithOpenSSL(t, output.Bytes(), ca, content)

}

func certificates(t *testing.T, issuer, signer crypto.Signer) (*x509.Certificate, *x509.Certificate, string, string) {
	t.Helper()
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SDK Test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "SDK Test Signer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, issuer.Public(), issuer)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, signer.Public(), issuer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return ca, leaf, certificatePEM(caDER), certificatePEM(leafDER)
}

func certificatePEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func verifyWithOpenSSL(t *testing.T, signature []byte, ca *x509.Certificate, content []byte) {
	t.Helper()
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Log("OpenSSL unavailable; skipped independent verification")
		return
	}
	dir := t.TempDir()
	caFile, p7mFile := filepath.Join(dir, "root.pem"), filepath.Join(dir, "signed.p7m")
	if err := os.WriteFile(caFile, []byte(certificatePEM(ca.Raw)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p7mFile, signature, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"cms", "-verify", "-binary", "-inform", "DER", "-in", p7mFile, "-CAfile", caFile, "-purpose", "any"}
	if version, err := exec.Command(openssl, "version").Output(); err == nil && bytes.HasPrefix(version, []byte("OpenSSL 3.")) {
		args = append(args, "-cades")
	}
	var stderr bytes.Buffer
	command := exec.Command(openssl, args...)
	command.Stderr = &stderr
	got, err := command.Output()
	if err != nil {
		t.Fatalf("OpenSSL verification failed: %v: %s", err, &stderr)
	}
	if !bytes.Equal(got, content) {
		t.Fatal("OpenSSL extracted bytes differ from the original")
	}
}
