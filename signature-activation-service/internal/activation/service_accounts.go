package activation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

var serviceClientID = regexp.MustCompile("^[a-z][a-z0-9-]{2,62}$")

type dedicatedCredential struct {
	ID    string `json:"credentialId"`
	KeyID string `json:"keyId"`
	Label string `json:"label"`
}

type managedAccount struct {
	ClientID   string              `json:"clientId"`
	Credential dedicatedCredential `json:"credential"`
}

func (s *service) listServiceAccounts(w http.ResponseWriter, r *http.Request) {
	if !currentActor(r).admin {
		fail(w, http.StatusForbidden, "Administrator access is required")
		return
	}
	rows, err := s.pool.Query(r.Context(), `SELECT coalesce(a.client_id,''), d.credential_id, d.key_id, d.label
		FROM dedicated_signing_credentials d LEFT JOIN managed_service_accounts a USING (credential_id)
		ORDER BY d.label, d.credential_id`)
	if err != nil {
		unexpected(w, err)
		return
	}
	defer rows.Close()

	accounts := []managedAccount{}
	available := []dedicatedCredential{}
	for rows.Next() {
		var account managedAccount
		c := &account.Credential
		if err := rows.Scan(&account.ClientID, &c.ID, &c.KeyID, &c.Label); err != nil {
			unexpected(w, err)
			return
		}
		if account.ClientID == "" {
			available = append(available, account.Credential)
		} else {
			accounts = append(accounts, account)
		}
	}
	if err := rows.Err(); err != nil {
		unexpected(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"accounts": accounts, "availableCredentials": available})
}

func (s *service) createServiceAccount(w http.ResponseWriter, r *http.Request) {
	admin := currentActor(r)
	if !admin.admin {
		fail(w, http.StatusForbidden, "Administrator access is required")
		return
	}
	k := s.provisioner
	if k == nil {
		fail(w, http.StatusServiceUnavailable, "Keycloak service account provisioning is not configured")
		return
	}
	var input struct {
		ClientID     string `json:"clientId"`
		CredentialID string `json:"credentialId"`
	}
	if !decode(w, r, &input) {
		return
	}
	if !serviceClientID.MatchString(input.ClientID) || !identifier.MatchString(input.CredentialID) {
		fail(w, http.StatusBadRequest, "Invalid client or credential identifier")
		return
	}
	ctx := r.Context()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		unexpected(w, err)
		return
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	account := managedAccount{ClientID: input.ClientID}
	c := &account.Credential
	var owner actor
	err = tx.QueryRow(ctx, `SELECT credential_id, key_id, label, owner_issuer, owner_subject
		FROM dedicated_signing_credentials WHERE credential_id=$1 FOR UPDATE`, input.CredentialID).
		Scan(&c.ID, &c.KeyID, &c.Label, &owner.issuer, &owner.subject)
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, http.StatusNotFound, "Dedicated credential not found")
		return
	}
	if err != nil {
		unexpected(w, err)
		return
	}
	var assigned bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM managed_service_accounts WHERE credential_id=$1 OR client_id=$2)`,
		c.ID, account.ClientID).Scan(&assigned)
	if err != nil {
		unexpected(w, err)
		return
	}
	if assigned {
		fail(w, http.StatusConflict, "The client ID or credential is already assigned")
		return
	}
	var credential signerResponse
	if err := s.signer.forOwner(r, http.MethodGet, owner, c.ID, nil, &credential); err != nil {
		signerError(w, err)
		return
	}
	if credential.KeyID != c.KeyID || credential.CertificatePEM == "" {
		fail(w, http.StatusConflict, "Dedicated credential metadata is unavailable")
		return
	}

	token, err := k.token(ctx)
	if err != nil {
		provisioningError(w, err)
		return
	}
	id := hex.EncodeToString(randomBytes(16))
	secret := hex.EncodeToString(randomBytes(32))
	err = k.create(ctx, token, id, account.ClientID, secret)
	if errors.Is(err, errClientExists) {
		fail(w, http.StatusConflict, "The client ID already exists in Keycloak")
		return
	}
	// The generated UUID targets only this attempt, including cleanup after a lost response.
	committed := false
	defer func() {
		if committed {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := k.admin(cleanup, http.MethodDelete, k.clientsURL+"/"+id, token, http.StatusNoContent, nil, nil); err != nil {
			log.Printf("clean up Keycloak provisioning attempt %s: %v", id, err)
		}
	}()
	if err != nil {
		provisioningError(w, err)
		return
	}
	if err := k.assignCSCServiceScope(ctx, token, id); err != nil {
		provisioningError(w, err)
		return
	}
	subject, err := k.subject(ctx, token, id)
	if err != nil {
		provisioningError(w, err)
		return
	}
	if _, err := tx.Exec(ctx, `INSERT INTO automatic_signing_grants (issuer,subject,client_id,credential_id)
		VALUES ($1,$2,$3,$4)`, k.issuer, subject, account.ClientID, c.ID); err != nil {
		unexpected(w, err)
		return
	}
	if _, err := tx.Exec(ctx, `INSERT INTO managed_service_accounts
		(client_id,keycloak_id,issuer,subject,credential_id,created_by_issuer,created_by_subject)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, account.ClientID, id, k.issuer, subject, c.ID, admin.issuer, admin.subject); err != nil {
		unexpected(w, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		unexpected(w, err)
		return
	}
	committed = true
	reply(w, http.StatusCreated, map[string]any{"account": account, "clientSecret": secret})
}

func randomBytes(size int) []byte {
	value := make([]byte, size)
	rand.Read(value)
	return value
}

func provisioningError(w http.ResponseWriter, err error) {
	log.Printf("Keycloak service account provisioning: %v", err)
	fail(w, http.StatusBadGateway, "Keycloak service account provisioning failed")
}
