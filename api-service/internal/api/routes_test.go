package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestKeyAndCertificateRoutes(t *testing.T) {
	service := &apiService{upstream: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Idempotency-Key") != "request-1" {
			t.Fatal("idempotency key was not forwarded")
		}
		if r.Header.Get("X-TOTP-Code") != "012345" {
			t.Fatal("TOTP code was not forwarded")
		}
		w.WriteHeader(http.StatusCreated)
	})}
	for _, path := range []string{"/v1/keys", "/v1/certificates"} {
		request := httptest.NewRequest("POST", path, nil)
		request.Header.Set("Idempotency-Key", "request-1")
		response := httptest.NewRecorder()
		Handler(service).ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d without TOTP, want 400", path, response.Code)
		}
		request.Header.Set("X-TOTP-Code", "012345")
		response = httptest.NewRecorder()
		Handler(service).ServeHTTP(response, request)
		if response.Code != http.StatusCreated {
			t.Fatalf("%s: got %d, want 201", path, response.Code)
		}
	}
}

func TestMissingToken(t *testing.T) {
	handler := authenticate(nil, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("unauthenticated request reached protected handler")
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("GET", "/v1/keys", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", response.Code)
	}
}

func TestRetiredDigestRoutesAndHistory(t *testing.T) {
	handler := Handler(&apiService{activation: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})})
	for _, test := range []struct {
		method, path string
		want         int
	}{
		{http.MethodPost, "/v1/signatures/digest", http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/signatures/digest/id/approve", http.StatusNotFound},
		{http.MethodGet, "/v1/signing-credentials/id/certificate", http.StatusNotFound},
		{http.MethodGet, "/v1/signatures/digest", http.StatusAccepted},
		{http.MethodGet, "/v1/signatures/digest/id", http.StatusAccepted},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(test.method, test.path, nil))
		if response.Code != test.want {
			t.Errorf("%s %s returned %d, want %d", test.method, test.path, response.Code, test.want)
		}
	}
}

func TestCSCDigestRoutes(t *testing.T) {
	service := &apiService{
		cscIssuer:  "https://auth.example.test/realms/signbird",
		cscRegion:  "IT",
		cscLogoURL: "https://sign.example.test/csc/logo.png",
		activation: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer test-token" {
				t.Fatal("access token was not forwarded")
			}
			w.WriteHeader(http.StatusAccepted)
		}),
	}
	handler := Handler(service)
	info := httptest.NewRecorder()
	handler.ServeHTTP(info, httptest.NewRequest(http.MethodPost, "/csc/v2/info", nil))
	if info.Code != http.StatusOK || !strings.Contains(info.Body.String(), "signatures/signHash") {
		t.Fatalf("CSC discovery returned %d: %s", info.Code, info.Body.String())
	}

	for _, path := range []string{"credentials/list", "credentials/info", "credentials/authorize", "signatures/signHash"} {
		request := httptest.NewRequest(http.MethodPost, "/csc/v2/"+path, nil)
		request.Header.Set("Authorization", "Bearer test-token")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusAccepted {
			t.Fatalf("%s was not routed to activation: %d", path, response.Code)
		}
	}
	response := httptest.NewRecorder()
	authenticate(nil, handler).ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/csc/v2/signatures/signHash", nil))
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), `"error":"invalid_token"`) {
		t.Fatalf("CSC authentication returned %d: %s", response.Code, response.Body.String())
	}
}
