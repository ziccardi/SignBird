package activation

import (
	"context"
	"log"
	"net/http"
	"time"
)

func (s *service) failAutomaticAudit(ctx context.Context, requestID string) {
	// Record failures even if the caller disconnects during signing.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if _, err := s.pool.Exec(cleanup, `UPDATE automatic_signing_audit
		SET outcome='FAILED', finished_at=now() WHERE request_id=$1 AND outcome='STARTED'`, requestID); err != nil {
		log.Printf("finish automatic signing audit %s: %v", requestID, err)
	}
}

func (s *service) completeAutomatic(ctx context.Context, item signatureRequest, a actor) (signatureRequest, error) {
	// The successful audit and signature history belong to the same transaction.
	return scanRequest(s.pool.QueryRow(ctx, `WITH audited AS (
		UPDATE automatic_signing_audit SET outcome='SIGNED', finished_at=now()
		WHERE request_id=$1 AND outcome='STARTED' RETURNING request_id
	)
	INSERT INTO signature_requests
		(request_id,issuer,subject,credential_id,key_id,digest,expires_at,signature,hash_algorithm,signature_scheme)
	SELECT request_id,$2,$3,$4,$5,$6,now(),$7,$8,$9 FROM audited RETURNING `+requestColumns,
		item.ID, a.issuer, a.subject, item.CredentialID, item.KeyID, item.Digest, item.Signature, item.HashAlgorithm, item.SignatureScheme))
}

type automaticOwner struct {
	issuer, subject, keyID string
}

const automaticGrantSource = ` FROM automatic_signing_grants g
	LEFT JOIN managed_service_accounts a USING (issuer, subject, client_id, credential_id)
	LEFT JOIN dedicated_signing_credentials d ON d.credential_id=a.credential_id`

func (s testSigner) automatic(r *http.Request, method string, owner automaticOwner, credential string, payload []byte, into *signerResponse) error {
	if owner.keyID != "" {
		return s.forOwner(r, method, actor{issuer: owner.issuer, subject: owner.subject}, credential, payload, into)
	}
	return s.call(r, method, credential, payload, into)
}
