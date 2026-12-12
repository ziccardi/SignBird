package activation

import (
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"
)

const adminUserPageSize = 50
const maxAdminUserOffset = 2147483647 - adminUserPageSize

func validDirectoryUserID(id string) bool {
	return id != "" && len(id) <= 512 && id != "." && id != ".." &&
		!strings.ContainsAny(id, "/\\") && strings.IndexFunc(id, unicode.IsControl) == -1
}

type directoryUser struct {
	ID                     string `json:"id"`
	Username               string `json:"username"`
	ServiceAccountClientID string `json:"serviceAccountClientId"`
}

type adminUser struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	OTPStatus string `json:"otpStatus"`
}

func (s *service) adminDirectoryToken(w http.ResponseWriter, r *http.Request) (string, bool) {
	if !currentActor(r).admin {
		fail(w, http.StatusForbidden, "Administrator access is required")
		return "", false
	}
	if s.provisioner == nil {
		fail(w, http.StatusServiceUnavailable, "Keycloak user directory is not configured")
		return "", false
	}
	token, err := s.provisioner.token(r.Context())
	if err != nil {
		adminDirectoryError(w, err)
		return "", false
	}
	return token, true
}

func (s *service) listAdminUsers(w http.ResponseWriter, r *http.Request) {
	token, ok := s.adminDirectoryToken(w, r)
	if !ok {
		return
	}
	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		var err error
		offset, err = strconv.Atoi(raw)
		if err != nil || offset < 0 || offset > maxAdminUserOffset {
			fail(w, http.StatusBadRequest, "Invalid user page offset")
			return
		}
	}
	query := url.Values{"first": {strconv.Itoa(offset)}, "max": {strconv.Itoa(adminUserPageSize)}, "briefRepresentation": {"true"}}
	var directory []directoryUser
	k := s.provisioner
	if err := k.admin(r.Context(), http.MethodGet, k.usersURL+"?"+query.Encode(), token, http.StatusOK, nil, &directory); err != nil {
		adminDirectoryError(w, err)
		return
	}
	ids := make([]string, 0, len(directory))
	users := make([]adminUser, 0, len(directory))
	for _, user := range directory {
		if user.ServiceAccountClientID == "" && validDirectoryUserID(user.ID) {
			ids = append(ids, user.ID)
			users = append(users, adminUser{ID: user.ID, Username: user.Username, OTPStatus: "NOT_SET_UP"})
		}
	}
	rows, err := s.pool.Query(r.Context(), "SELECT subject, enabled FROM activation_accounts WHERE issuer=$1 AND subject=ANY($2)", k.issuer, ids)
	if err != nil {
		unexpected(w, err)
		return
	}
	enrollments, err := pgx.CollectRows(rows, pgx.RowToStructByPos[struct {
		Subject string
		Enabled bool
	}])
	if err != nil {
		unexpected(w, err)
		return
	}
	statuses := make(map[string]string, len(enrollments))
	for _, enrollment := range enrollments {
		status := "PENDING"
		if enrollment.Enabled {
			status = "ENABLED"
		}
		statuses[enrollment.Subject] = status
	}
	for i, user := range users {
		if status, found := statuses[user.ID]; found {
			users[i].OTPStatus = status
		}
	}
	page := struct {
		Users      []adminUser `json:"users"`
		NextOffset int         `json:"nextOffset,omitempty"`
	}{Users: users}
	if len(directory) == adminUserPageSize && offset <= maxAdminUserOffset-adminUserPageSize {
		page.NextOffset = offset + adminUserPageSize
	}
	reply(w, http.StatusOK, page)
}

func (s *service) resetAdminUserOTP(w http.ResponseWriter, r *http.Request) {
	token, ok := s.adminDirectoryToken(w, r)
	if !ok {
		return
	}
	id := r.PathValue("userId")
	if !validDirectoryUserID(id) {
		fail(w, http.StatusNotFound, "User not found")
		return
	}
	k := s.provisioner
	var target directoryUser
	err := k.admin(r.Context(), http.MethodGet, k.usersURL+"/"+url.PathEscape(id), token, http.StatusOK, nil, &target)
	if errors.Is(err, errKeycloakNotFound) || (err == nil && (target.ID != id || target.ServiceAccountClientID != "")) {
		fail(w, http.StatusNotFound, "User not found")
		return
	}
	if err != nil {
		adminDirectoryError(w, err)
		return
	}
	admin := currentActor(r)
	_, err = s.pool.Exec(r.Context(), `WITH removed AS (
		DELETE FROM activation_accounts WHERE issuer=$1 AND subject=$2 RETURNING issuer, subject
	)
	INSERT INTO otp_reset_audit (issuer, subject, admin_issuer, admin_subject)
	SELECT issuer, subject, $3, $4 FROM removed`, k.issuer, id, admin.issuer, admin.subject)
	if err != nil {
		unexpected(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func adminDirectoryError(w http.ResponseWriter, err error) {
	log.Printf("Keycloak user directory: %v", err)
	fail(w, http.StatusBadGateway, "Could not read the Keycloak user directory")
}
