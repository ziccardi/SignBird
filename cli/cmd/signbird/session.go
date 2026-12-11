package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

type session struct {
	APIURL    string    `json:"apiUrl"`
	Token     string    `json:"accessToken"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func sessionPath() (string, error) {
	root, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "signbird", "session.json"), nil
}

func saveSession(value session) error {
	path, err := sessionPath()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".session-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	writeErr := json.NewEncoder(file).Encode(value)
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func loadSession(apiURL string) (session, error) {
	var value session
	path, err := sessionPath()
	if err != nil {
		return value, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return value, errors.New("no saved session; run signbird login")
	}
	if err != nil {
		return value, err
	}
	if json.Unmarshal(data, &value) != nil || value.Token == "" {
		return session{}, errors.New("invalid saved session; run signbird login")
	}
	if value.APIURL, err = endpoint(value.APIURL); err != nil {
		return session{}, errors.New("invalid saved SignBird URL; run signbird login")
	}
	if apiURL != "" && apiURL != value.APIURL {
		return session{}, errors.New("saved session belongs to a different SignBird URL; run signbird login with -url")
	}
	if !time.Now().Before(value.ExpiresAt) {
		return session{}, errors.New("saved session has expired; run signbird login again")
	}
	return value, nil
}
