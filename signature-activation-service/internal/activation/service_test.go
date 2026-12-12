package activation

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type signerTransport func(*http.Request) (*http.Response, error)

func (send signerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return send(r)
}

func TestApprovalLifecycle(t *testing.T) {
	dsn := os.Getenv("SIGNBIRD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set SIGNBIRD_TEST_DATABASE_URL to run the PostgreSQL integration test")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	namespace := "activation_test_" + hex.EncodeToString(randBytes(8))
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+namespace); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.Exec(ctx, "DROP SCHEMA "+namespace+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.RuntimeParams["search_path"] = namespace
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, schema, pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(randBytes(32))
	if err != nil {
		t.Fatal(err)
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	digest := base64.StdEncoding.EncodeToString(randBytes(64))
	const keyID = "00000000000000000000000000000001"
	const credentialID = "00000000000000000000000000000002"
	signed := 0
	s := service{pool: pool, box: box, signer: testSigner{client: &http.Client{
		Transport: signerTransport(func(r *http.Request) (*http.Response, error) {
			if strings.HasPrefix(r.URL.Path, "/internal/queued-signing-credentials/") &&
				(r.Header.Get("X-SignBird-Owner-Subject") != "dmF1bHQ" || r.Header.Get("X-SignBird-Owner-Issuer") != "aXNzdWVy") {
				t.Fatal("delegated signer did not receive the registered owner")
			}
			if r.Method == http.MethodPost {
				var payload map[string]string
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Fatal(err)
				}
				if payload["digest"] != digest || payload["keyId"] != keyID || payload["hashAlgorithm"] != "SHA-512" || payload["signatureScheme"] != "ECDSA" {
					t.Fatalf("signer received an unapproved payload: %v", payload)
				}
				signed++
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(
				`{"keyId":"` + keyID + `","signature":"c2lnbmF0dXJl","signatureScheme":"ECDSA","certificatePem":"test certificate","chainPem":"test chain"}`))}, nil
		}),
	}}}
	handler := s.routes()
	tokenIssuer := "issuer"
	call := func(subject, method, path, body string, status int, codes ...string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		for _, code := range codes {
			r.Header.Add("X-TOTP-Code", code)
		}
		r = r.WithContext(context.WithValue(ctx, actorKey{}, actor{issuer: tokenIssuer, subject: subject, clientID: "test-client", admin: subject == "admin"}))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, w.Code, status, w.Body)
		}
		return w
	}
	read := func(w *httptest.ResponseRecorder, into any) {
		t.Helper()
		if err := json.NewDecoder(w.Body).Decode(into); err != nil {
			t.Fatal(err)
		}
	}
	var enrollment map[string]string
	read(call("alice", "POST", "/v1/activation/totp", "", 200), &enrollment)
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrollment["secret"])
	if err != nil {
		t.Fatal(err)
	}
	counter := time.Now().Unix() / 30
	approvalCode := otp(seed, counter+1)
	oldCode := otp(seed, counter-1)
	changeCode := otp(seed, counter)
	body := func(code string) string { return `{"code":"` + code + `"}` }
	call("alice", "POST", "/v1/activation/totp/confirm", body(oldCode), 200)
	call("alice", "POST", "/v1/activation/totp", "", 409)
	for _, check := range []struct {
		code   string
		status int
	}{{oldCode, 400}, {changeCode, 200}, {changeCode, 400}} {
		r := httptest.NewRequest(http.MethodPost, "/internal/activation/totp/consume", strings.NewReader(body(check.code)))
		r = r.WithContext(context.WithValue(ctx, actorKey{}, actor{issuer: "issuer", subject: "alice"}))
		w := httptest.NewRecorder()
		s.consume(w, r)
		if w.Code != check.status {
			t.Fatalf("consume returned %d, want %d: %s", w.Code, check.status, w.Body)
		}
	}

	input := `{"credentialId":"` + credentialID + `","digest":"` + digest + `","hashAlgorithm":"SHA-512","signatureScheme":"ECDSA"}`
	const path = "/v1/signatures/digest"
	call("alice", "POST", path, input, 403)
	call("alice", "POST", path, input, 400, changeCode)
	call("alice", "POST", path, strings.Replace(input, "SHA-512", "SHA-256", 1), 400, approvalCode)
	call("alice", "POST", path, strings.Replace(input, "ECDSA", "RSASSA-PKCS1-v1_5", 1), 400, approvalCode)
	var result signatureRequest
	read(call("alice", "POST", path, input, 200, approvalCode), &result)
	if result.Status != "SIGNED" || result.HashAlgorithm != "SHA-512" || result.SignatureScheme != "ECDSA" || result.Signature == "" || signed != 1 {
		t.Fatalf("unexpected signature result: %+v, internal signing calls: %d", result, signed)
	}
	detailPath := path + "/" + result.ID
	call("bob", "GET", detailPath, "", 404)
	var stored signatureRequest
	read(call("alice", "GET", detailPath, "", 200), &stored)
	if stored.Signature != result.Signature {
		t.Fatal("stored signature did not match the synchronous response")
	}
	for range 5 {
		call("alice", "POST", path, input, 400, approvalCode)
	}
	call("alice", "POST", path, input, 429, approvalCode)
	if signed != 1 {
		t.Fatalf("expected a single invocation of the signer, got %d", signed)
	}
	// Automatic signing requires the exact issuer, subject, client and credential grant.
	call("job", "POST", path, input, 403)
	if _, err := pool.Exec(ctx, `INSERT INTO automatic_signing_grants (issuer,subject,client_id,credential_id,status) VALUES
		('issuer', 'job', 'test-client', $1, 'ACTIVE')`, credentialID); err != nil {
		t.Fatal(err)
	}
	call("job", "POST", path, strings.Replace(input, credentialID, keyID, 1), 403)
	call("alice", "POST", path, input, 403)
	call("job", "POST", path, strings.Replace(input, "ECDSA", "RSASSA-PKCS1-v1_5", 1), 400)
	var automatic signatureRequest
	read(call("job", "POST", path, input, 200), &automatic)
	if automatic.Status != "SIGNED" || signed != 2 {
		t.Fatalf("unexpected automatic signature: %+v, signing calls: %d", automatic, signed)
	}
	call("job", "GET", path+"/"+automatic.ID, "", 200)
	call("alice", "GET", path+"/"+automatic.ID, "", 404)
	var allowed, denied, failed int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE outcome='SIGNED'),
		count(*) FILTER (WHERE outcome='DENIED'), count(*) FILTER (WHERE outcome='FAILED')
		FROM automatic_signing_audit WHERE subject='job' AND finished_at IS NOT NULL`).Scan(&allowed, &denied, &failed); err != nil {
		t.Fatal(err)
	}
	if allowed != 1 || denied != 2 || failed != 1 {
		t.Fatalf("unexpected audit counts: signed=%d denied=%d failed=%d", allowed, denied, failed)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM automatic_signing_grants WHERE subject='job'"); err != nil {
		t.Fatal(err)
	}
	call("job", "POST", path, input, 403)
	if signed != 2 {
		t.Fatal("revoked grant reached the signer")
	}

	const accountsPath = "/v1/admin/service-accounts"
	const certificatePath = "/v1/signing-credentials/" + credentialID + "/certificate"
	payload := `{"clientId":"test-client","credentialId":"` + credentialID + `"}`
	call("job", "GET", accountsPath, "", 403)
	call("job", "POST", accountsPath, payload, 403)
	call("job", "GET", certificatePath, "", 404)

	var provisionedID string
	keycloak := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/realms/test/protocol/openid-connect/token":
			reply(w, 200, map[string]string{"access_token": "provisioning-token"})
		case r.Method == http.MethodPost && r.URL.Path == "/admin/realms/test/clients":
			var client struct {
				ID     string
				Secret string
			}
			if json.NewDecoder(r.Body).Decode(&client) != nil || client.ID == "" || client.Secret == "" {
				t.Error("invalid client creation request")
			}
			provisionedID = client.ID
			w.WriteHeader(http.StatusCreated)
		case r.URL.Path == "/admin/realms/test/clients/"+provisionedID+"/service-account-user":
			reply(w, 200, map[string]string{"id": "job"})
		case r.URL.Path == "/admin/realms/test/users":
			reply(w, 200, []directoryUser{
				{ID: "alice", Username: "alice"}, {ID: "bob", Username: "bob"},
			})
		case r.URL.Path == "/admin/realms/test/users/alice":
			reply(w, 200, directoryUser{ID: "alice", Username: "alice"})
		case r.URL.Path == "/admin/realms/test/users/missing":
			w.WriteHeader(http.StatusNotFound)
		default:
			t.Errorf("unexpected Keycloak request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer keycloak.Close()
	s.provisioner, err = newKeycloakProvisioner(keycloak.URL+"/realms/test", "signbird-api", "provisioner", "test-secret")
	if err != nil {
		t.Fatal(err)
	}
	call("admin", "POST", accountsPath, payload, 404)
	if _, err := pool.Exec(ctx, `INSERT INTO dedicated_signing_credentials
		(credential_id,key_id,label,owner_issuer,owner_subject) VALUES ($1,$2,'Log signing','issuer','vault')`, credentialID, keyID); err != nil {
		t.Fatal(err)
	}
	creation := call("admin", "POST", accountsPath, payload, 201)
	var created struct{ ClientSecret string }
	read(creation, &created)
	if created.ClientSecret == "" || creation.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("expected a one-time client secret response")
	}
	call("admin", "POST", accountsPath, payload, 409)
	if strings.Contains(call("admin", "GET", accountsPath, "", 200).Body.String(), created.ClientSecret) {
		t.Fatal("account listing exposed a client secret")
	}

	const authorizationsPath = "/v1/automatic-signing/authorizations"
	var authorizations []ownerAuthorization
	read(call("vault", "GET", authorizationsPath, "", 200), &authorizations)
	if len(authorizations) != 1 || authorizations[0].Status != "PENDING" || authorizations[0].CredentialID != credentialID {
		t.Fatalf("unexpected owner authorizations: %+v", authorizations)
	}
	actionPath := authorizationsPath + "/" + authorizations[0].ID
	read(call("admin", "GET", authorizationsPath, "", 200), &authorizations)
	if len(authorizations) != 0 {
		t.Fatal("administrator could list another owner's grant")
	}
	call("admin", "PUT", actionPath, `{"status":"ACTIVE"}`, 404)
	call("vault", "PUT", actionPath, `{"status":"ACTIVE"}`, 400)
	call("vault", "PUT", actionPath, `{"status":"SUSPENDED"}`, 409)

	tokenIssuer = s.provisioner.issuer
	call("job", "GET", certificatePath, "", 200)
	call("job", "PUT", actionPath, `{"status":"ACTIVE"}`, 404)
	call("job", "POST", path, input, 403)
	tokenIssuer = "issuer"

	var vaultEnrollment map[string]string
	read(call("vault", "POST", "/v1/activation/totp", "", 200), &vaultEnrollment)
	vaultSeed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(vaultEnrollment["secret"])
	if err != nil {
		t.Fatal(err)
	}
	vaultCounter := time.Now().Unix() / 30
	call("vault", "POST", "/v1/activation/totp/confirm", body(otp(vaultSeed, vaultCounter-1)), 200)
	activate := func(counter int64) string {
		return `{"status":"ACTIVE","code":"` + otp(vaultSeed, counter) + `"}`
	}
	call("vault", "PUT", actionPath, activate(vaultCounter), 200)
	jobSign := func(status int) *httptest.ResponseRecorder {
		tokenIssuer = s.provisioner.issuer
		defer func() { tokenIssuer = "issuer" }()
		return call("job", "POST", path, input, status)
	}
	var delegated signatureRequest
	read(jobSign(200), &delegated)
	call("vault", "PUT", actionPath, `{"status":"SUSPENDED"}`, 200)
	call("vault", "PUT", actionPath, `{"status":"SUSPENDED"}`, 200)
	jobSign(403)
	if signed != 3 {
		t.Fatal("pending or suspended grant reached the signer")
	}
	call("vault", "PUT", actionPath, activate(vaultCounter), 400)
	call("vault", "PUT", actionPath, activate(vaultCounter+1), 200)
	jobSign(200)
	tokenIssuer = s.provisioner.issuer
	call("job", "GET", path+"/"+delegated.ID, "", 200)
	tokenIssuer = "issuer"
	var events int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM automatic_signing_authorization_audit WHERE owner_subject='vault'`).Scan(&events); err != nil || events != 3 {
		t.Fatalf("expected three owner transitions, got %d: %v", events, err)
	}

	const usersPath = "/v1/admin/users"
	const resetPath = usersPath + "/alice/otp"
	call("alice", "GET", usersPath, "", 403)
	call("alice", "DELETE", resetPath, "", 403)
	call("admin", "DELETE", usersPath+"/missing/otp", "", 404)

	tokenIssuer = s.provisioner.issuer
	var first, second map[string]string
	read(call("alice", "POST", "/v1/activation/totp", "", 200), &first)
	var page struct{ Users []adminUser }
	read(call("admin", "GET", usersPath, "", 200), &page)
	if len(page.Users) != 2 || page.Users[0].OTPStatus != "PENDING" || page.Users[1].OTPStatus != "NOT_SET_UP" {
		t.Fatalf("unexpected directory OTP statuses: %+v", page.Users)
	}
	firstSeed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(first["secret"])
	if err != nil {
		t.Fatal(err)
	}
	firstCode := otp(firstSeed, time.Now().Unix()/30)
	call("alice", "POST", "/v1/activation/totp/confirm", body(firstCode), 200)
	const savedID = "00000000000000000000000000000004"
	if _, err := pool.Exec(ctx, `INSERT INTO signature_requests (request_id,issuer,subject,credential_id,key_id,digest,expires_at,signature)
		SELECT $1,$2,'alice',credential_id,key_id,digest,now(),signature
		FROM signature_requests WHERE request_id=$3`, savedID, tokenIssuer, result.ID); err != nil {
		t.Fatal(err)
	}
	call("admin", "DELETE", resetPath, "", 204)
	call("admin", "DELETE", resetPath, "", 204)
	call("alice", "POST", "/v1/activation/totp/confirm", body(firstCode), 409)
	call("alice", "GET", path+"/"+savedID, "", 200)
	read(call("alice", "POST", "/v1/activation/totp", "", 200), &second)
	if first["secret"] == "" || second["secret"] == "" || first["secret"] == second["secret"] {
		t.Fatal("OTP reset did not issue a fresh seed")
	}
	var resets int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM otp_reset_audit
		WHERE issuer=$1 AND subject='alice' AND admin_subject='admin'`, tokenIssuer).Scan(&resets); err != nil || resets != 1 {
		t.Fatalf("expected one recorded reset, got %d: %v", resets, err)
	}
	tokenIssuer = "issuer"
	call("alice", "GET", detailPath, "", 200)

	const expiredID = "00000000000000000000000000000003"
	if _, err := pool.Exec(ctx, `INSERT INTO signature_requests (request_id,issuer,subject,credential_id,key_id,digest,expires_at)
		SELECT $1,issuer,subject,credential_id,key_id,digest,now()-interval '1 second'
		FROM signature_requests WHERE request_id=$2`, expiredID, result.ID); err != nil {
		t.Fatal(err)
	}
	read(call("alice", "GET", path+"/"+expiredID, "", 200), &stored)
	if stored.Status != "EXPIRED" {
		t.Fatalf("expected expired legacy request, got %s", stored.Status)
	}
	call("alice", "POST", path+"/"+expiredID+"/approve", body(approvalCode), 409)
}

func randBytes(length int) []byte {
	bytes := make([]byte, length)
	rand.Read(bytes)
	return bytes
}
