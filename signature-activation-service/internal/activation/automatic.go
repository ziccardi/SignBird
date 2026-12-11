package activation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
	"time"
)

func (s *service) createAutomatic(w http.ResponseWriter, r *http.Request, item signatureRequest) {
	a := currentActor(r)
	ctx := r.Context()
	id := make([]byte, 16)
	rand.Read(id)
	item.ID = hex.EncodeToString(id)
	var outcome string
	// Persist the authorization decision before contacting the signer.
	err := s.pool.QueryRow(ctx, `INSERT INTO automatic_signing_audit
		(request_id, issuer, subject, client_id, credential_id, outcome, finished_at)
		SELECT $1, $2, $3, $4, $5, decision, CASE WHEN decision = 'DENIED' THEN now() END
		FROM (SELECT CASE WHEN EXISTS (
			SELECT FROM automatic_signing_grants
			WHERE issuer=$2 AND subject=$3 AND client_id=$4 AND credential_id=$5
		) THEN 'STARTED' ELSE 'DENIED' END AS decision) AS grant_decision
		RETURNING outcome`, item.ID, a.issuer, a.subject, a.clientID, item.CredentialID).Scan(&outcome)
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
	if err := s.signer.call(r, http.MethodGet, item.CredentialID, nil, &credential); err != nil {
		signerError(w, err)
		return
	}
	if credential.SignatureScheme != item.SignatureScheme {
		fail(w, http.StatusBadRequest, "Signature scheme does not match the credential key")
		return
	}
	item.KeyID = credential.KeyID
	if !s.signRequest(w, r, &item) {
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
