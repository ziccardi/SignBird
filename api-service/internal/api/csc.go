package api

import (
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
)

const cscLogoPath = "/csc/logo.png"

//go:embed csc-logo.png
var cscLogo []byte

func serveCSCLogo(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(cscLogo)
}

func writeCSCError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, CscError{Error: code, ErrorDescription: message})
}

func (s *apiService) CscInfo(w http.ResponseWriter, r *http.Request) {
	var input CscInfoRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&input)
	if err != io.EOF && (err != nil || decoder.Decode(new(any)) != io.EOF) {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "Invalid JSON request")
		return
	}
	if !s.cscAvailable(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"specs": "2.2.0.0", "name": "SignBird", "logo": s.cscLogoURL, "region": s.cscRegion,
		"lang": "en-US", "description": "SignBird remote digest signing",
		"authType": []string{"oauth2code", "oauth2client"}, "oauth2Issuer": s.cscIssuer,
		"methods":            []string{"info", "credentials/list", "credentials/info", "credentials/authorize", "signatures/signHash"},
		"supportedHashTypes": []string{},
		"signAlgorithms": map[string][]string{"algos": {
			"1.2.840.113549.1.1.1", "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.13",
			"1.2.840.10045.4.3.2", "1.2.840.10045.4.3.4",
		}},
		"signature_formats":  map[string][]string{"formats": {}},
		"conformance_levels": []string{},
	})
}

func (s *apiService) cscAvailable(w http.ResponseWriter) bool {
	if s.activation == nil {
		writeCSCError(w, http.StatusServiceUnavailable, "server_error", "Signature activation is unavailable")
		return false
	}
	return true
}

func (s *apiService) forwardCSC(w http.ResponseWriter, r *http.Request) {
	if s.cscAvailable(w) {
		s.activation.ServeHTTP(w, r)
	}
}

func (s *apiService) CscListCredentials(w http.ResponseWriter, r *http.Request) {
	s.forwardCSC(w, r)
}

func (s *apiService) CscCredentialInfo(w http.ResponseWriter, r *http.Request) {
	s.forwardCSC(w, r)
}

func (s *apiService) CscAuthorize(w http.ResponseWriter, r *http.Request) {
	s.forwardCSC(w, r)
}

func (s *apiService) CscSignHash(w http.ResponseWriter, r *http.Request) {
	s.forwardCSC(w, r)
}
