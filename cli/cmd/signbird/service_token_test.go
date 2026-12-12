package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestServiceTokenUsesClientCredentials(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client, secret, ok := r.BasicAuth()
		if !ok || client != "job" || secret != "test-secret" ||
			r.Method != http.MethodPost || r.FormValue("grant_type") != "client_credentials" || r.FormValue("scope") != "service" {
			t.Error("unexpected service token request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"access_token":"test-token","token_type":"Bearer","expires_in":120}`)
	}))
	defer server.Close()
	token, err := serviceToken(t.Context(), "job", server.URL, "test-secret")
	if err != nil {
		t.Fatal(err)
	}
	if token.AccessToken != "test-token" || !token.Valid() {
		t.Fatal("expected a valid service account token")
	}
}
