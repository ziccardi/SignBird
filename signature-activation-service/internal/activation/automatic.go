package activation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *service) createAutomatic(w http.ResponseWriter, r *http.Request, item signatureRequest) {
	a := currentActor(r)
	ctx := r.Context()
	id := make([]byte, 16)
	rand.Read(id)
	item.ID = hex.EncodeToString(id)
	var outcome string
	var owner automaticOwner
	// Persist the decision and snapshot the authorized owner before contacting the signer.
	err := s.pool.QueryRow(ctx, `WITH grant_details AS (`+automaticGrant+` AND g.status='ACTIVE'), audited AS (
		INSERT INTO automatic_signing_audit
			(request_id, issuer, subject, client_id, credential_id, outcome, finished_at)
		SELECT $5, $1, $2, $3, $4,
			CASE WHEN EXISTS (SELECT FROM grant_details) THEN 'STARTED' ELSE 'DENIED' END,
			CASE WHEN NOT EXISTS (SELECT FROM grant_details) THEN now() END
		RETURNING outcome
	)
	SELECT outcome, coalesce(owner_issuer,''), coalesce(owner_subject,''), coalesce(key_id,'')
	FROM audited LEFT JOIN grant_details ON true`, a.issuer, a.subject, a.clientID, item.CredentialID, item.ID).
		Scan(&outcome, &owner.issuer, &owner.subject, &owner.keyID)
	if err != nil {
		unexpected(w, err)
		return
	}
	if outcome == "DENIED" {
		fail(w, http.StatusForbidden, "Automatic signing is not authorized")
		return
	}
	requestID := item.ID
	defer func() {
		if outcome == "SIGNED" {
			return
		}
		// Record failures even if the caller disconnects during signing.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if _, err := s.pool.Exec(cleanup, `UPDATE automatic_signing_audit
			SET outcome='FAILED', finished_at=now() WHERE request_id=$1 AND outcome='STARTED'`, requestID); err != nil {
			log.Printf("finish automatic signing audit %s: %v", requestID, err)
		}
	}()

	var credential signerResponse
	if err := s.signer.automatic(r, http.MethodGet, owner, item.CredentialID, nil, &credential); err != nil {
		signerError(w, err)
		return
	}
	if owner.keyID != "" && credential.KeyID != owner.keyID {
		fail(w, http.StatusNotFound, "Signing credential unavailable")
		return
	}
	if credential.SignatureScheme != item.SignatureScheme {
		fail(w, http.StatusBadRequest, "Signature scheme does not match the credential key")
		return
	}
	item.KeyID = credential.KeyID
	if !s.signRequest(w, r, &item, owner) {
		return
	}
	// The successful audit and signature history belong to the same transaction.
	item, err = scanRequest(s.pool.QueryRow(ctx, `WITH audited AS (
		UPDATE automatic_signing_audit SET outcome='SIGNED', finished_at=now()
		WHERE request_id=$1 AND outcome='STARTED' RETURNING request_id
	)
	INSERT INTO signature_requests
		(request_id,issuer,subject,credential_id,key_id,digest,expires_at,signature,hash_algorithm,signature_scheme)
	SELECT request_id,$2,$3,$4,$5,$6,now(),$7,$8,$9 FROM audited RETURNING `+requestColumns,
		item.ID, a.issuer, a.subject, item.CredentialID, item.KeyID, item.Digest, item.Signature, item.HashAlgorithm, item.SignatureScheme))
	if err != nil {
		unexpected(w, err)
		return
	}
	outcome = "SIGNED"
	reply(w, http.StatusOK, item)
}

type automaticOwner struct {
	issuer, subject, keyID string
}

const automaticGrant = `SELECT d.owner_issuer, d.owner_subject, d.key_id` + automaticGrantSource +
	` WHERE g.issuer=$1 AND g.subject=$2 AND g.client_id=$3 AND g.credential_id=$4`

const automaticGrantSource = ` FROM automatic_signing_grants g
	LEFT JOIN managed_service_accounts a USING (issuer, subject, client_id, credential_id)
	LEFT JOIN dedicated_signing_credentials d ON d.credential_id=a.credential_id`

func (s testSigner) automatic(r *http.Request, method string, owner automaticOwner, credential string, payload []byte, into *signerResponse) error {
	if owner.keyID != "" {
		return s.forOwner(r, method, actor{issuer: owner.issuer, subject: owner.subject}, credential, payload, into)
	}
	return s.call(r, method, credential, payload, into)
}

func (s *service) getAutomaticCertificate(w http.ResponseWriter, r *http.Request) {
	a, id := currentActor(r), r.PathValue("credentialId")
	if !identifier.MatchString(id) {
		fail(w, http.StatusNotFound, "Signing credential unavailable")
		return
	}
	var owner automaticOwner
	err := s.pool.QueryRow(r.Context(), `SELECT coalesce(owner_issuer,''), coalesce(owner_subject,''), coalesce(key_id,'')
		FROM (`+automaticGrant+`) AS grant_details`, a.issuer, a.subject, a.clientID, id).
		Scan(&owner.issuer, &owner.subject, &owner.keyID)
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, http.StatusNotFound, "Signing credential unavailable")
		return
	}
	if err != nil {
		unexpected(w, err)
		return
	}
	var credential signerResponse
	if err := s.signer.automatic(r, http.MethodGet, owner, id, nil, &credential); err != nil {
		signerError(w, err)
		return
	}
	if credential.CertificatePEM == "" || (owner.keyID != "" && credential.KeyID != owner.keyID) {
		fail(w, http.StatusNotFound, "Signing credential unavailable")
		return
	}
	reply(w, http.StatusOK, map[string]string{
		"credentialId": id, "keyId": credential.KeyID, "certificatePem": credential.CertificatePEM, "chainPem": credential.ChainPEM,
	})
}
