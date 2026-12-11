package main

import (
	"os"
	"runtime"
	"testing"
	"time"
)

func TestSavedSessionIsBoundToAPIAndExpires(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	value := session{APIURL: "https://signbird.example.test", Token: "test-token", ExpiresAt: time.Now().Add(time.Minute)}
	if err := saveSession(value); err != nil {
		t.Fatal(err)
	}
	saved, err := loadSession("")
	if err != nil || saved.Token != value.Token || saved.APIURL != value.APIURL {
		t.Fatalf("could not load saved session: %v", err)
	}
	path, err := sessionPath()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Errorf("session is accessible to other users: %v", info.Mode())
	}
	if _, err := loadSession("https://other.example.test"); err == nil {
		t.Error("loaded session for a different API")
	}
	value.ExpiresAt = time.Now().Add(-time.Minute)
	if err := saveSession(value); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSession(value.APIURL); err == nil {
		t.Error("loaded expired session")
	}
}
