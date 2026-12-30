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
	if loaded.AgentID != 42 || AgentVersion != "1.0.4" {
		t.Fatalf("unexpected agent_id=%d version=%s", loaded.AgentID, AgentVersion)
	}
	if loaded.PollIntervalSeconds != 60 {
		t.Fatalf("expected 60s default poll interval, got %d", loaded.PollIntervalSeconds)
	}
	if loaded.MinRequestSpacingMs != 800 {
		t.Fatalf("expected 800ms default spacing, got %d", loaded.MinRequestSpacingMs)
	}
	if loaded.GentleBackfillPauseMs != 1500 {
		t.Fatalf("expected 1500ms default backfill pause, got %d", loaded.GentleBackfillPauseMs)
	}
	if loaded.MaxChunkRows != 200 {
		t.Fatalf("expected 200 default max_chunk_rows, got %d", loaded.MaxChunkRows)
	}
	if loaded.BootGraceSeconds != 15 {
		t.Fatalf("expected 15s default boot_grace_seconds, got %d", loaded.BootGraceSeconds)
	}
	if loaded.CompanyFolderOverrides["abc"] != "/data/100001" {
		t.Fatalf("expected override preserved, got %#v", loaded.CompanyFolderOverrides)
	}
}

func TestEffectiveTallyInstancesDuplicateValidationAndExcludedCompanies(t *testing.T) {
	// 1. Legacy fallback when TallyInstances is empty.
	cfg := DefaultAgentConfig()
	cfg.TallyHost = "127.0.0.1"
	cfg.TallyPort = 9000
	eff := cfg.EffectiveTallyInstances()
	if len(eff) != 1 || eff[0].Label != "Primary Tally" || eff[0].Port != 9000 || !eff[0].Enabled {
		t.Fatalf("unexpected legacy EffectiveTallyInstances: %+v", eff)
	}

	// 2. Multi-port Dual-Tally 9000 + 9001 with one disabled entry.
	cfg.TallyInstances = []TallyInstanceConfig{
		{Label: "Pakka Tally", Host: "127.0.0.1", Port: 9000, Enabled: true},
		{Label: "Kaccha Tally", Host: "127.0.0.1", Port: 9001, Enabled: true},
		{Label: "Disabled Duplicate", Host: "127.0.0.1", Port: 9001, Enabled: false},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid dual-Tally config, got %v", err)
	}
	eff = cfg.EffectiveTallyInstances()
	if len(eff) != 2 || eff[0].Port != 9000 || eff[1].Port != 9001 {
		t.Fatalf("expected 2 enabled instances [9000, 9001], got %+v", eff)
	}

	// 3. Duplicate enabled host:port MUST be rejected.
	dupCfg := DefaultAgentConfig()
	dupCfg.TallyInstances = []TallyInstanceConfig{
		{Label: "A", Host: "127.0.0.1", Port: 9000, Enabled: true},
		{Label: "B", Host: "127.0.0.1", Port: 9000, Enabled: true},
	}
	if err := dupCfg.Validate(); err == nil {
		t.Fatalf("expected duplicate enabled host:port validation error")
	}

	// 4. BootGraceSeconds=0 is allowed; negative rejected.
	cfg.BootGraceSeconds = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected BootGraceSeconds=0 valid, got %v", err)
	}
	cfg.BootGraceSeconds = -1
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected negative BootGraceSeconds rejected")
	}

	// 5. ExcludedCompanies matching by identity_hash or company_guid.
	cfg.BootGraceSeconds = 15
	cfg.ExcludedCompanies = []string{"  Hash-ABC  ", "GUID-XYZ", "hash-abc"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid ExcludedCompanies, got %v", err)
	}
	if len(cfg.ExcludedCompanies) != 2 {
		t.Fatalf("expected deduplicated ExcludedCompanies len=2, got %v", cfg.ExcludedCompanies)
	}
	if !cfg.IsCompanyExcluded("hash-abc", "") || !cfg.IsCompanyExcluded("", "guid-xyz") || cfg.IsCompanyExcluded("other", "other-guid") {
		t.Fatalf("unexpected IsCompanyExcluded behavior")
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
