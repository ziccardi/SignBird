package activation

import (
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type ownerAuthorization struct {
	ID           string `json:"grantId"`
	ClientID     string `json:"clientId"`
	CredentialID string `json:"credentialId"`
	Label        string `json:"label"`
	Status       string `json:"status"`
}

const ownerAuthorizations = `SELECT g.grant_id::text, g.client_id, g.credential_id, coalesce(d.label, ''), g.status` +
	automaticGrantSource + ` WHERE coalesce(d.owner_issuer,g.issuer)=$1 AND coalesce(d.owner_subject,g.subject)=$2`

func (s *service) listAuthorizations(w http.ResponseWriter, r *http.Request) {
	owner := currentActor(r)
	rows, err := s.pool.Query(r.Context(), ownerAuthorizations+` ORDER BY g.client_id, g.credential_id, g.grant_id`,
		owner.issuer, owner.subject)
	if err != nil {
		unexpected(w, err)
		return
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ownerAuthorization])
	if err != nil {
		unexpected(w, err)
		return
	}
	reply(w, http.StatusOK, items)
}

func (s *service) updateAuthorization(w http.ResponseWriter, r *http.Request) {
	var id pgtype.UUID
	if err := id.Scan(r.PathValue("grantId")); err != nil {
		fail(w, http.StatusNotFound, "Authorization not found")
		return
	}
	var input struct {
		Status string `json:"status"`
		Code   string `json:"code"`
	}
	if !decode(w, r, &input) {
		return
	}
	if input.Status != "ACTIVE" && input.Status != "SUSPENDED" {
		fail(w, http.StatusBadRequest, "Expected ACTIVE or SUSPENDED")
		return
	}

	ctx := r.Context()
	owner := currentActor(r)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		unexpected(w, err)
		return
	}
	defer tx.Rollback(ctx)
	var item ownerAuthorization
	err = tx.QueryRow(ctx, ownerAuthorizations+` AND g.grant_id=$3 FOR UPDATE OF g`, owner.issuer, owner.subject, id).
		Scan(&item.ID, &item.ClientID, &item.CredentialID, &item.Label, &item.Status)
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, http.StatusNotFound, "Authorization not found")
		return
	}
	if err != nil {
		unexpected(w, err)
		return
	}
	if item.Status == input.Status {
		reply(w, http.StatusOK, item)
		return
	}
	if item.Status == "PENDING" && input.Status == "SUSPENDED" {
		fail(w, http.StatusConflict, "Only an active authorization can be suspended")
		return
	}
	if input.Status == "ACTIVE" {
		if !sixDigits.MatchString(input.Code) {
			fail(w, http.StatusBadRequest, "A fresh six-digit TOTP code is required")
			return
		}
		if !s.verifyCode(w, r, tx, input.Code, false) {
			return
		}
	}
	_, err = tx.Exec(ctx, `WITH updated AS (
		UPDATE automatic_signing_grants SET status=$2, revision=revision+1 WHERE grant_id=$1
		RETURNING grant_id, client_id, credential_id, status
	)
	INSERT INTO automatic_signing_authorization_audit
		(grant_id, owner_issuer, owner_subject, client_id, credential_id, previous_status, status)
	SELECT grant_id, $3, $4, client_id, credential_id, $5, status FROM updated`,
		id, input.Status, owner.issuer, owner.subject, item.Status)
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		unexpected(w, err)
		return
	}
	item.Status = input.Status
	reply(w, http.StatusOK, item)
}
