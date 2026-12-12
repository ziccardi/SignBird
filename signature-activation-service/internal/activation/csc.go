package activation

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	cscSHA256 = "2.16.840.1.101.3.4.2.1"
	cscSHA512 = "2.16.840.1.101.3.4.2.3"

	cscRSA       = "1.2.840.113549.1.1.1"
	cscRSA256    = "1.2.840.113549.1.1.11"
	cscRSA512    = "1.2.840.113549.1.1.13"
	cscECDSA256  = "1.2.840.10045.4.3.2"
	cscECDSA512  = "1.2.840.10045.4.3.4"
	cscSADExpiry = 120
)

type cscDigestRequest struct {
	CredentialID     string   `json:"credentialID"`
	Hashes           []string `json:"hashes"`
	HashAlgorithmOID string   `json:"hashAlgorithmOID"`
	ClientData       string   `json:"clientData"`
}

func (s *service) cscRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /csc/v2/credentials/list", s.cscList)
	mux.HandleFunc("POST /csc/v2/credentials/info", s.cscInfo)
	mux.HandleFunc("POST /csc/v2/credentials/authorize", s.cscAuthorize)
	mux.HandleFunc("POST /csc/v2/signatures/signHash", s.cscSignHash)
}

func cscError(w http.ResponseWriter, status int, code, message string) {
	reply(w, status, map[string]string{"error": code, "error_description": message})
}

func cscInvalid(w http.ResponseWriter, message string) {
	cscError(w, http.StatusBadRequest, "invalid_request", message)
}

func cscUnexpected(w http.ResponseWriter, err error) {
	log.Printf("CSC operation: %v", err)
	cscError(w, http.StatusInternalServerError, "server_error", "Signing operation failed")
}

func cscSignerError(w http.ResponseWriter, err error) {
	if errors.Is(err, errCredential) {
		cscError(w, http.StatusNotFound, "invalid_request", "Signing credential unavailable")
		return
	}
	cscError(w, http.StatusBadGateway, "server_error", "Signing backend unavailable")
}

func decodeCSC(w http.ResponseWriter, r *http.Request, into any, emptyAllowed bool) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	err := d.Decode(into)
	if (err == io.EOF && emptyAllowed) || (err == nil && d.Decode(new(any)) == io.EOF) {
		return true
	}
	cscInvalid(w, "Invalid JSON request")
	return false
}

func (input cscDigestRequest) digest() (digest, algorithm string, ok bool) {
	if !identifier.MatchString(input.CredentialID) || len(input.Hashes) != 1 {
		return "", "", false
	}
	var size int
	switch input.HashAlgorithmOID {
	case cscSHA256:
		algorithm, size = "SHA-256", sha256.Size
	case cscSHA512:
		algorithm, size = "SHA-512", sha512.Size
	default:
		return "", "", false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(input.Hashes[0])
	if err != nil || len(raw) != size {
		return "", "", false
	}
	return base64.StdEncoding.EncodeToString(raw), algorithm, true
}

func cscSignatureAlgorithm(oid string) (scheme, hashOID string) {
	switch oid {
	case cscRSA:
		return "RSASSA-PKCS1-v1_5", ""
	case cscRSA256:
		return "RSASSA-PKCS1-v1_5", cscSHA256
	case cscRSA512:
		return "RSASSA-PKCS1-v1_5", cscSHA512
	case cscECDSA256:
		return "ECDSA", cscSHA256
	case cscECDSA512:
		return "ECDSA", cscSHA512
	default:
		return "", ""
	}
}

func (s *service) cscAuthorize(w http.ResponseWriter, r *http.Request) {
	var input struct {
		cscDigestRequest
		NumSignatures int    `json:"numSignatures"`
		Description   string `json:"description"`
		AuthData      []struct {
			ID    string `json:"id"`
			Value string `json:"value"`
		} `json:"authData"`
	}
	if !decodeCSC(w, r, &input, false) {
		return
	}
	digest, algorithm, ok := input.digest()
	if !ok || input.NumSignatures != 1 || utf8.RuneCountInString(input.Description) > 500 {
		cscInvalid(w, "One digest and its hash algorithm are required")
		return
	}
	if len(input.AuthData) != 0 && (len(input.AuthData) != 1 || input.AuthData[0].ID != "OTP" || !sixDigits.MatchString(input.AuthData[0].Value)) {
		cscInvalid(w, "A six-digit OTP authentication object is required")
		return
	}
	a := currentActor(r)
	if a.clientID == "" {
		cscInvalid(w, "The access token must identify the OAuth client")
		return
	}

	ctx := r.Context()
	automatic := len(input.AuthData) == 0
	var grant cscGrant
	var credential signerResponse
	var err error
	if automatic {
		grant, err = s.cscGrant(r, input.CredentialID)
		if errors.Is(err, pgx.ErrNoRows) {
			id := make([]byte, 16)
			rand.Read(id)
			if err := recordCSCAudit(ctx, s.pool, a, hex.EncodeToString(id), input.CredentialID, "DENIED"); err != nil {
				cscUnexpected(w, err)
				return
			}
			cscAutomaticDenied(w)
			return
		}
		if err != nil {
			cscUnexpected(w, err)
			return
		}
		credential, err = s.cscAutomaticCredential(r, input.CredentialID, grant)
	} else {
		err = s.signer.call(r, http.MethodGet, input.CredentialID, nil, &credential)
	}
	if err != nil {
		cscSignerError(w, err)
		return
	}
	if credential.KeyID == "" || (credential.SignatureScheme != "RSASSA-PKCS1-v1_5" && credential.SignatureScheme != "ECDSA") {
		cscError(w, http.StatusNotFound, "invalid_request", "Signing credential unavailable")
		return
	}
	random := make([]byte, 32)
	rand.Read(random)
	sadHash := sha256.Sum256(random)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		cscUnexpected(w, err)
		return
	}
	defer tx.Rollback(ctx)
	if !automatic && !s.verifyCodeWith(r, tx, input.AuthData[0].Value, false, func(status int, message string, err error) {
		switch {
		case err != nil:
			cscUnexpected(w, err)
		case status == http.StatusTooManyRequests:
			cscError(w, status, "invalid_request", message)
		default:
			cscInvalid(w, message)
		}
	}) {
		return
	}
	// Expired authorizations remain unusable even when cleanup has not run.
	if _, err := tx.Exec(ctx, "DELETE FROM csc_digest_authorizations WHERE expires_at <= now()"); err != nil {
		cscUnexpected(w, err)
		return
	}
	_, err = tx.Exec(ctx, `INSERT INTO csc_digest_authorizations
		(sad_hash, issuer, subject, client_id, credential_id, key_id, digest, hash_algorithm, signature_scheme, expires_at, grant_id, grant_revision)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,clock_timestamp() + $10::int * interval '1 second',$11,$12)`,
		sadHash[:], a.issuer, a.subject, a.clientID, input.CredentialID, credential.KeyID, digest, algorithm, credential.SignatureScheme, cscSADExpiry, grant.id, grant.revision)
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		cscUnexpected(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"SAD": base64.RawURLEncoding.EncodeToString(random), "expiresIn": cscSADExpiry})
}

func (s *service) cscSignHash(w http.ResponseWriter, r *http.Request) {
	var input struct {
		cscDigestRequest
		SAD           string `json:"SAD"`
		SignAlgo      string `json:"signAlgo"`
		OperationMode string `json:"operationMode"`
	}
	if !decodeCSC(w, r, &input, false) {
		return
	}
	scheme, impliedHash := cscSignatureAlgorithm(input.SignAlgo)
	if input.HashAlgorithmOID == "" {
		input.HashAlgorithmOID = impliedHash
	}
	digest, algorithm, ok := input.digest()
	if !ok || scheme == "" || (impliedHash != "" && impliedHash != input.HashAlgorithmOID) ||
		(input.OperationMode != "" && input.OperationMode != "S") {
		cscInvalid(w, "Invalid digest, signing algorithm, or operation mode")
		return
	}
	random, err := base64.RawURLEncoding.Strict().DecodeString(input.SAD)
	if err != nil || len(random) != 32 || base64.RawURLEncoding.EncodeToString(random) != input.SAD {
		cscInvalid(w, "Invalid SAD")
		return
	}
	sadHash := sha256.Sum256(random)
	a := currentActor(r)
	ctx := r.Context()
	item := signatureRequest{
		CredentialID: input.CredentialID, Digest: digest, HashAlgorithm: algorithm, SignatureScheme: scheme,
	}

	id := make([]byte, 16)
	rand.Read(id)
	item.ID = hex.EncodeToString(id)
	var grantID pgtype.UUID
	var revision int64
	var owner automaticOwner
	allowed := true

	// Commit consumption before sending anything to the signer, including on retries and concurrent calls.
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		cscUnexpected(w, err)
		return
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, `DELETE FROM csc_digest_authorizations
		WHERE sad_hash=$1 AND issuer=$2 AND subject=$3 AND client_id=$4 AND credential_id=$5
			AND digest=$6 AND hash_algorithm=$7 AND signature_scheme=$8 AND expires_at > clock_timestamp()
		RETURNING key_id, grant_id, coalesce(grant_revision,0)`, sadHash[:], a.issuer, a.subject, a.clientID, item.CredentialID,
		digest, algorithm, scheme).Scan(&item.KeyID, &grantID, &revision)
	if errors.Is(err, pgx.ErrNoRows) {
		cscInvalid(w, "Invalid SAD for the requested credential and digest")
		return
	}
	if err == nil && grantID.Valid {
		owner, allowed, err = admitCSCAutomatic(ctx, tx, a, item, grantID, revision)
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		cscUnexpected(w, err)
		return
	}
	if !allowed {
		cscAutomaticDenied(w)
		return
	}
	completed := false
	if grantID.Valid {
		requestID := item.ID
		defer func() {
			if !completed {
				s.failAutomaticAudit(ctx, requestID)
			}
		}()
	}
	if err := s.performSignature(r, &item, owner); err != nil {
		cscSignerError(w, err)
		return
	}

	if grantID.Valid {
		_, err = s.completeAutomatic(ctx, item, a)
	} else {
		_, err = s.pool.Exec(ctx, `INSERT INTO signature_requests
			(request_id,issuer,subject,credential_id,key_id,digest,expires_at,signature,hash_algorithm,signature_scheme)
			VALUES ($1,$2,$3,$4,$5,$6,now(),$7,$8,$9)`, item.ID,
			a.issuer, a.subject, item.CredentialID, item.KeyID, item.Digest, item.Signature, item.HashAlgorithm, item.SignatureScheme)
	}
	if err != nil {
		cscUnexpected(w, err)
		return
	}
	completed = true
	w.Header().Set("X-SignBird-Request-Id", item.ID)
	reply(w, http.StatusOK, map[string][]string{"signatures": {item.Signature}})
}
