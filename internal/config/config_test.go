package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestAgentConfigDefaultsAndSaveLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	cfg := DefaultAgentConfig()
	cfg.ServerURL = "https://store.example.com/"
	cfg.AgentID = 42
	cfg.CompanyFolderOverrides["abc"] = "/data/100001"

	if err := SaveConfig(path, cfg); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	loaded, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}

	if loaded.ServerURL != "https://store.example.com" {
		t.Fatalf("expected trimmed server URL, got %q", loaded.ServerURL)
	}
	if loaded.TallyHost != DefaultTallyHost || loaded.TallyPort != DefaultTallyPort {
		t.Fatalf("unexpected tally host/port: %s:%d", loaded.TallyHost, loaded.TallyPort)
	}
	if loaded.MinRequestSpacingMs != 500 {
		t.Fatalf("expected 500ms default spacing, got %d", loaded.MinRequestSpacingMs)
	}
	if loaded.CompanyFolderOverrides["abc"] != "/data/100001" {
		t.Fatalf("expected override preserved, got %#v", loaded.CompanyFolderOverrides)
	}
}

func TestAgentConfigValidationRejectsInvalidValues(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*AgentConfig)
	}{
		{"bad url", func(c *AgentConfig) { c.ServerURL = "ftp://example.com" }},
		{"bad tally port", func(c *AgentConfig) { c.TallyPort = 0 }},
		{"bad local ui port", func(c *AgentConfig) { c.LocalUIPort = 70000 }},
		{"poll too fast", func(c *AgentConfig) { c.PollIntervalSeconds = 1 }},
		{"chunk too large", func(c *AgentConfig) { c.MaxChunkRows = 501 }},
		{"negative spacing", func(c *AgentConfig) { c.MinRequestSpacingMs = -1 }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultAgentConfig()
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestProtectedFileStoreRoundTripAndTamperRejection(t *testing.T) {
	dir := t.TempDir()
	credPath := filepath.Join(dir, "credentials.bin")
	store := NewProtectedFileStore(credPath)

	if _, err := store.Load(); !errors.Is(err, ErrCredentialsNotFound) {
		t.Fatalf("expected ErrCredentialsNotFound, got %v", err)
	}

	want := Credentials{
		AgentID:                7,
		DeviceToken:            "dev-token-256-bit-sample",
		HMACSecret:             "hmac-secret-256-bit-sample",
		RecoveryKey:            "OTBK-7K4M-9P2Q-R8V3-X5W2-H6N9",
		RecoveryKeyFingerprint: "abcdef0123456789",
	}
	if err := store.Save(want); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(credPath)
		if err != nil {
			t.Fatalf("Stat failed: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
		}
	}

	raw, err := os.ReadFile(credPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if string(raw) == want.DeviceToken || len(raw) == 0 {
		t.Fatalf("credentials appear unencrypted")
	}

	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if got != want {
		t.Fatalf("credentials mismatch:\n got: %+v\nwant: %+v", got, want)
	}

	// Tamper with ciphertext byte and verify rejection.
	raw[len(raw)-1] ^= 0xFF
	if err := os.WriteFile(credPath, raw, 0o600); err != nil {
		t.Fatalf("tamper write failed: %v", err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatalf("expected tampered credentials to fail decryption")
	}

	if err := store.Delete(); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrCredentialsNotFound) {
		t.Fatalf("expected ErrCredentialsNotFound after Delete, got %v", err)
	}
}
