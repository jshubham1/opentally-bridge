package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultTallyHost             = "127.0.0.1"
	DefaultTallyPort             = 9000
	DefaultLocalUIPort           = 19450
	DefaultPollIntervalSeconds   = 60
	DefaultMinRequestSpacingMs   = 800
	DefaultGentleBackfillPauseMs = 1500
	DefaultMaxChunkRows          = 200
	DefaultBootGraceSeconds      = 15
	DefaultMaxBackupBytes        = int64(4) << 30 // 4 GiB
)

// AgentVersion is the semantic version reported by CLI, heartbeat, and Local UI.
// Release builds may override it via -ldflags "-X github.com/opentally/opentally-bridge/internal/config.AgentVersion=x.y.z".
var AgentVersion = "1.0.3"

// TallyInstanceConfig configures one local TallyPrime / Tally.ERP 9 XML gateway instance.
type TallyInstanceConfig struct {
	Label   string `json:"label"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Enabled bool   `json:"enabled"`
}

// AgentConfig stores non-secret runtime settings for opentally-bridge.
type AgentConfig struct {
	ServerURL              string                `json:"server_url"`
	AgentID                int64                 `json:"agent_id,omitempty"`
	AgentName              string                `json:"agent_name"`
	TallyHost              string                `json:"tally_host"`
	TallyPort              int                   `json:"tally_port"`
	TallyInstances         []TallyInstanceConfig `json:"tally_instances,omitempty"`
	ExcludedCompanies      []string              `json:"excluded_companies,omitempty"`
	LocalUIPort            int                   `json:"local_ui_port"`
	PollIntervalSeconds    int                   `json:"poll_interval_seconds"`
	MinRequestSpacingMs    int                   `json:"min_request_spacing_ms"`
	GentleBackfillPauseMs  int                   `json:"gentle_backfill_pause_ms"`
	MaxChunkRows           int                   `json:"max_chunk_rows"`
	BootGraceSeconds       int                   `json:"boot_grace_seconds"`
	MaxBackupBytes         int64                 `json:"max_backup_bytes"`
	DataDir                string                `json:"data_dir,omitempty"`
	CompanyFolderOverrides map[string]string     `json:"company_folder_overrides,omitempty"`
}

// DefaultAgentConfig returns production-safe defaults with zero vendor hardcoding.
func DefaultAgentConfig() AgentConfig {
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "opentally-agent"
	}
	return AgentConfig{
		AgentName:              hostname,
		TallyHost:              DefaultTallyHost,
		TallyPort:              DefaultTallyPort,
		LocalUIPort:            DefaultLocalUIPort,
		PollIntervalSeconds:    DefaultPollIntervalSeconds,
		MinRequestSpacingMs:    DefaultMinRequestSpacingMs,
		GentleBackfillPauseMs:  DefaultGentleBackfillPauseMs,
		MaxChunkRows:           DefaultMaxChunkRows,
		BootGraceSeconds:       DefaultBootGraceSeconds,
		MaxBackupBytes:         DefaultMaxBackupBytes,
		CompanyFolderOverrides: make(map[string]string),
	}
}

// EffectiveTallyInstances returns enabled entries from TallyInstances when configured,
// falling back cleanly to a single Primary Tally instance built from TallyHost/TallyPort.
func (c AgentConfig) EffectiveTallyInstances() []TallyInstanceConfig {
	if len(c.TallyInstances) > 0 {
		out := make([]TallyInstanceConfig, 0, len(c.TallyInstances))
		for _, inst := range c.TallyInstances {
			if !inst.Enabled {
				continue
			}
			host := strings.TrimSpace(inst.Host)
			if host == "" {
				host = DefaultTallyHost
			}
			label := strings.TrimSpace(inst.Label)
			if label == "" {
				label = fmt.Sprintf("Tally (Port %d)", inst.Port)
			}
			out = append(out, TallyInstanceConfig{
				Label:   label,
				Host:    host,
				Port:    inst.Port,
				Enabled: true,
			})
		}
		return out
	}

	host := strings.TrimSpace(c.TallyHost)
	if host == "" {
		host = DefaultTallyHost
	}
	port := c.TallyPort
	if port <= 0 {
		port = DefaultTallyPort
	}
	return []TallyInstanceConfig{
		{
			Label:   "Primary Tally",
			Host:    host,
			Port:    port,
			Enabled: true,
		},
	}
}

// IsCompanyExcluded reports whether a company's identity_hash or company_guid is locally paused/excluded.
func (c AgentConfig) IsCompanyExcluded(identityHash, companyGUID string) bool {
	if len(c.ExcludedCompanies) == 0 {
		return false
	}
	h := strings.TrimSpace(identityHash)
	g := strings.TrimSpace(companyGUID)
	for _, entry := range c.ExcludedCompanies {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		if h != "" && strings.EqualFold(e, h) {
			return true
		}
		if g != "" && strings.EqualFold(e, g) {
			return true
		}
	}
	return false
}

// Validate checks configuration bounds and normalizes fields.
func (c *AgentConfig) Validate() error {
	c.ServerURL = strings.TrimRight(strings.TrimSpace(c.ServerURL), "/")
	if c.ServerURL != "" {
		u, err := url.Parse(c.ServerURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("config: invalid server_url %q", c.ServerURL)
		}
	}
	if strings.TrimSpace(c.TallyHost) == "" {
		c.TallyHost = DefaultTallyHost
	}
	if c.TallyPort <= 0 || c.TallyPort > 65535 {
		return fmt.Errorf("config: invalid tally_port %d", c.TallyPort)
	}
	if c.LocalUIPort <= 0 || c.LocalUIPort > 65535 {
		return fmt.Errorf("config: invalid local_ui_port %d", c.LocalUIPort)
	}
	if c.PollIntervalSeconds < 5 {
		return fmt.Errorf("config: poll_interval_seconds must be >= 5, got %d", c.PollIntervalSeconds)
	}
	if c.MinRequestSpacingMs < 0 {
		return fmt.Errorf("config: min_request_spacing_ms must be >= 0, got %d", c.MinRequestSpacingMs)
	}
	if c.GentleBackfillPauseMs < 0 {
		return fmt.Errorf("config: gentle_backfill_pause_ms must be >= 0, got %d", c.GentleBackfillPauseMs)
	}
	if c.MaxChunkRows <= 0 || c.MaxChunkRows > 500 {
		return fmt.Errorf("config: max_chunk_rows must be in [1, 500], got %d", c.MaxChunkRows)
	}
	if c.BootGraceSeconds < 0 {
		return fmt.Errorf("config: boot_grace_seconds must be >= 0, got %d", c.BootGraceSeconds)
	}
	if c.MaxBackupBytes <= 0 {
		return fmt.Errorf("config: max_backup_bytes must be > 0, got %d", c.MaxBackupBytes)
	}
	if len(c.TallyInstances) > 0 {
		seen := make(map[string]struct{}, len(c.TallyInstances))
		for i := range c.TallyInstances {
			inst := &c.TallyInstances[i]
			inst.Host = strings.TrimSpace(inst.Host)
			if inst.Host == "" {
				inst.Host = DefaultTallyHost
			}
			inst.Label = strings.TrimSpace(inst.Label)
			if inst.Label == "" {
				inst.Label = fmt.Sprintf("Tally (Port %d)", inst.Port)
			}
			if inst.Port <= 0 || inst.Port > 65535 {
				return fmt.Errorf("config: invalid tally_instances[%d].port %d", i, inst.Port)
			}
			if inst.Enabled {
				key := fmt.Sprintf("%s:%d", strings.ToLower(inst.Host), inst.Port)
				if _, dup := seen[key]; dup {
					return fmt.Errorf("config: duplicate enabled tally instance %s", key)
				}
				seen[key] = struct{}{}
			}
		}
	}
	if len(c.ExcludedCompanies) > 0 {
		seenEx := make(map[string]struct{}, len(c.ExcludedCompanies))
		cleaned := make([]string, 0, len(c.ExcludedCompanies))
		for _, entry := range c.ExcludedCompanies {
			e := strings.TrimSpace(entry)
			if e == "" {
				continue
			}
			low := strings.ToLower(e)
			if _, dup := seenEx[low]; dup {
				continue
			}
			seenEx[low] = struct{}{}
			cleaned = append(cleaned, e)
		}
		c.ExcludedCompanies = cleaned
	}
	if c.CompanyFolderOverrides == nil {
		c.CompanyFolderOverrides = make(map[string]string)
	}
	return nil
}

// LoadConfig reads AgentConfig JSON from path, applying defaults for omitted fields.
func LoadConfig(path string) (AgentConfig, error) {
	cfg := DefaultAgentConfig()
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("config: decode %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// SaveConfig atomically writes AgentConfig JSON to path with 0600 permissions.
func SaveConfig(path string, cfg AgentConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("config: encode: %w", err)
	}
	return writeFileAtomic(path, data, 0o600)
}

// Credentials holds secret device authentication and backup recovery material.
type Credentials struct {
	AgentID                int64  `json:"agent_id"`
	DeviceToken            string `json:"device_token"`
	HMACSecret             string `json:"hmac_secret"`
	PreviousDeviceToken    string `json:"previous_device_token,omitempty"`
	PreviousHMACSecret     string `json:"previous_hmac_secret,omitempty"`
	RecoveryKey            string `json:"recovery_key,omitempty"`
	RecoveryKeyFingerprint string `json:"recovery_key_fingerprint,omitempty"`
	RotatedAt              string `json:"rotated_at,omitempty"`
}

// ErrCredentialsNotFound is returned when no credentials have been persisted yet.
var ErrCredentialsNotFound = errors.New("config: credentials not found")

// CredentialStore persists and loads protected credentials.
type CredentialStore interface {
	Load() (Credentials, error)
	Save(creds Credentials) error
	Delete() error
}

// ProtectedFileStore encrypts Credentials using platform secret protection
// (Windows DPAPI CryptProtectData on Windows, authenticated 0600 file store on Unix).
type ProtectedFileStore struct {
	path string
}

// NewProtectedFileStore creates a CredentialStore backed by path.
func NewProtectedFileStore(path string) *ProtectedFileStore {
	return &ProtectedFileStore{path: path}
}

// Save encrypts and atomically persists credentials to disk.
func (s *ProtectedFileStore) Save(creds Credentials) error {
	plain, err := json.Marshal(creds)
	if err != nil {
		return fmt.Errorf("config: marshal credentials: %w", err)
	}
	defer zeroBytes(plain)

	blob, err := protectSecret(s.path, plain)
	if err != nil {
		return fmt.Errorf("config: protect credentials: %w", err)
	}
	return writeFileAtomic(s.path, blob, 0o600)
}

// Load reads and decrypts credentials from disk.
func (s *ProtectedFileStore) Load() (Credentials, error) {
	var creds Credentials
	blob, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return creds, ErrCredentialsNotFound
		}
		return creds, fmt.Errorf("config: read credentials: %w", err)
	}
	plain, err := unprotectSecret(s.path, blob)
	if err != nil {
		return creds, fmt.Errorf("config: unprotect credentials: %w", err)
	}
	defer zeroBytes(plain)

	if err := json.Unmarshal(plain, &creds); err != nil {
		return creds, fmt.Errorf("config: unmarshal credentials: %w", err)
	}
	return creds, nil
}

// Delete removes the persisted credentials file.
func (s *ProtectedFileStore) Delete() error {
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("config: mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".ot-tmp-*")
	if err != nil {
		return fmt.Errorf("config: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("config: close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("config: rename temp file: %w", err)
	}
	cleanup = false
	return nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
