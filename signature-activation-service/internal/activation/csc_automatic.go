package activation

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

type cscGrant struct {
	owner    automaticOwner
	id       pgtype.UUID
	revision int64
}

const cscGrantColumns = `g.grant_id, g.revision, coalesce(d.owner_issuer,''), coalesce(d.owner_subject,''), coalesce(d.key_id,'')`
const cscActiveGrantSource = automaticGrantSource + ` WHERE g.issuer=$1 AND g.subject=$2 AND g.client_id=$3 AND g.status='ACTIVE'`
const cscActiveGrants = `SELECT ` + cscGrantColumns + cscActiveGrantSource

func readCSCGrant(row pgx.Row) (cscGrant, error) {
	var grant cscGrant
	err := row.Scan(&grant.id, &grant.revision, &grant.owner.issuer, &grant.owner.subject, &grant.owner.keyID)
	return grant, err
}

func (s *service) cscGrant(r *http.Request, credentialID string) (cscGrant, error) {
	a := currentActor(r)
	return readCSCGrant(s.pool.QueryRow(r.Context(), cscActiveGrants+` AND g.credential_id=$4`, a.issuer, a.subject, a.clientID, credentialID))
}

type cscGrantedCredential struct {
	id    string
	grant cscGrant
}

func (s *service) cscGrantedCredentials(r *http.Request) ([]cscGrantedCredential, error) {
	a := currentActor(r)
	rows, err := s.pool.Query(r.Context(), `SELECT g.credential_id,`+cscGrantColumns+cscActiveGrantSource+` ORDER BY g.credential_id`,
		a.issuer, a.subject, a.clientID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (cscGrantedCredential, error) {
		var entry cscGrantedCredential
		err := row.Scan(&entry.id, &entry.grant.id, &entry.grant.revision, &entry.grant.owner.issuer, &entry.grant.owner.subject, &entry.grant.owner.keyID)
		return entry, err
	})
}

func (s *service) cscAutomaticCredential(r *http.Request, id string, grant cscGrant) (signerResponse, error) {
	var credential signerResponse
	if err := s.signer.automatic(r, http.MethodGet, grant.owner, id, nil, &credential); err != nil {
		return signerResponse{}, err
	}
	if credential.KeyID == "" || (grant.owner.keyID != "" && grant.owner.keyID != credential.KeyID) {
		return signerResponse{}, errCredential
	}
	return credential, nil
}

func admitCSCAutomatic(ctx context.Context, tx pgx.Tx, a actor, item signatureRequest, id pgtype.UUID, revision int64) (automaticOwner, bool, error) {
	// Serialize admission with grant suspension and bind to the exact grant revision.
	grant, err := readCSCGrant(tx.QueryRow(ctx, cscActiveGrants+` AND g.credential_id=$4
		AND g.grant_id=$5 AND g.revision=$6 FOR SHARE OF g`, a.issuer, a.subject, a.clientID, item.CredentialID, id, revision))
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return automaticOwner{}, false, err
	}
	allowed := err == nil && (grant.owner.keyID == "" || grant.owner.keyID == item.KeyID)
	outcome := "DENIED"
	if allowed {
		outcome = "STARTED"
	}
	err = recordCSCAudit(ctx, tx, a, item.ID, item.CredentialID, outcome)
	return grant.owner, allowed, err
}

type auditExecutor interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func recordCSCAudit(ctx context.Context, db auditExecutor, a actor, requestID, credentialID, outcome string) error {
	_, err := db.Exec(ctx, `INSERT INTO automatic_signing_audit
		(request_id,issuer,subject,client_id,credential_id,outcome,finished_at)
		VALUES ($1,$2,$3,$4,$5,$6,CASE WHEN $6='DENIED' THEN now() END)`,
		requestID, a.issuer, a.subject, a.clientID, credentialID, outcome)
	return err
}

func cscAutomaticDenied(w http.ResponseWriter) {
	cscError(w, http.StatusForbidden, "invalid_request", "Automatic signing is not authorized")
}
