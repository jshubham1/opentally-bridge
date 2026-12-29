package localui

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"

	"github.com/opentally/opentally-bridge/internal/config"
	"github.com/opentally/opentally-bridge/internal/store"
	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
	"github.com/opentally/opentally-bridge/internal/tally/parsers"
)

const (
	tallyF1Guide      = "In TallyPrime: press F1 (Help) -> Settings -> Connectivity -> Client/Server Configuration -> set 'TallyPrime acts as' to 'Both' or 'Server' and Port to 9000, then restart Tally."
	cloudProbeTimeout = 8 * time.Second
)

// DiagnosticCheck represents one of the 4 live self-diagnosis checks.
type DiagnosticCheck struct {
	Key              string `json:"key"`
	Title            string `json:"title"`
	Status           string `json:"status"` // "ok" | "warn" | "error"
	Detail           string `json:"detail"`
	Guide            string `json:"guide,omitempty"`
	DetectedAltPorts []int  `json:"detected_alt_ports,omitempty"`
}

// CompanyDiagnosticSummary exposes non-PII loaded company telemetry.
type CompanyDiagnosticSummary struct {
	CompanyNumber    string `json:"company_number"`
	Name             string `json:"name,omitempty"`
	BooksFrom        string `json:"books_from,omitempty"`
	AltMstID         int64  `json:"alt_mst_id"`
	AltVchID         int64  `json:"alt_vch_id"`
	IsEditLogEnabled bool   `json:"is_edit_log_enabled"`
}

// DiagnosticsReport aggregates the 4-point live self-diagnosis.
type DiagnosticsReport struct {
	CheckedAtUTC      string                     `json:"checked_at_utc"`
	OverallStatus     string                     `json:"overall_status"` // "ok" | "warn" | "error"
	Checks            []DiagnosticCheck          `json:"checks"`
	TallyAppName      string                     `json:"tally_app_name,omitempty"`
	TallyVersion      string                     `json:"tally_version,omitempty"`
	TallyEdition      string                     `json:"tally_edition,omitempty"`
	IsEducationalMode bool                       `json:"is_educational_mode"`
	LoadedCompanies   []CompanyDiagnosticSummary `json:"loaded_companies,omitempty"`
}

// BundleConfigSummary contains strictly non-secret configuration fields for diagnostic export.
type BundleConfigSummary struct {
	ServerURL              string `json:"server_url"`
	TallyHost              string `json:"tally_host"`
	TallyPort              int    `json:"tally_port"`
	LocalUIPort            int    `json:"local_ui_port"`
	PollIntervalSeconds    int    `json:"poll_interval_seconds"`
	Paired                 bool   `json:"paired"`
	AgentID                int64  `json:"agent_id,omitempty"`
	RecoveryKeyFingerprint string `json:"recovery_key_fingerprint,omitempty"`
}

// BundleCompanyWatermark carries non-PII sync cursor telemetry for troubleshooting.
type BundleCompanyWatermark struct {
	TallyCompanyID     int64  `json:"tally_company_id"`
	CompanyNumber      string `json:"company_number"`
	LastMasterAlterID  int64  `json:"last_master_alter_id"`
	LastVoucherAlterID int64  `json:"last_voucher_alter_id"`
	LastSyncedAt       string `json:"last_synced_at,omitempty"`
	IsSandbox          bool   `json:"is_sandbox"`
	IsEditLogEnabled   bool   `json:"is_edit_log_enabled"`
}

// DiagnosticBundle is the strictly PII-redacted export downloaded from /api/diagnostics/bundle.
type DiagnosticBundle struct {
	GeneratedAtUTC string                   `json:"generated_at_utc"`
	AgentVersion   string                   `json:"agent_version"`
	GOOS           string                   `json:"goos"`
	GOARCH         string                   `json:"goarch"`
	Config         BundleConfigSummary      `json:"config"`
	Diagnostics    DiagnosticsReport        `json:"diagnostics"`
	Companies      []BundleCompanyWatermark `json:"companies,omitempty"`
	RecentLogs     []store.DiagnosticEntry  `json:"recent_logs,omitempty"`
}

// RunDiagnostics executes the 4-Point Live Self-Diagnosis:
//  1. Cloud HTTPS reachability & pairing state
//  2. Tally running liveness
//  3. Tally port (9000) + collision check + alternate port scan (9001/9999) + F1 setup guide
//  4. Loaded Tally company check (including Educational & Group Company warnings)
func (s *Server) RunDiagnostics(ctx context.Context) DiagnosticsReport {
	cfg := s.getConfig()
	creds, credErr := s.getCredentials()
	paired := credErr == nil && creds.DeviceToken != "" && creds.HMACSecret != ""

	report := DiagnosticsReport{
		CheckedAtUTC: time.Now().UTC().Format(time.RFC3339),
		Checks:       make([]DiagnosticCheck, 0, 4),
	}

	// Point 1: Cloud HTTPS
	cloudCheck := s.checkCloudHTTPS(ctx, cfg.ServerURL, paired)
	report.Checks = append(report.Checks, cloudCheck)

	// Point 2 & Point 3: Tally Running + Port 9000 / Collision / Alt Port Scan (9001/9999)
	tc := s.getTallyClient(cfg)
	pingBody, pingErr := tc.Ping(ctx)

	runningCheck := DiagnosticCheck{Key: "tally_running", Title: "Tally Running"}
	portCheck := DiagnosticCheck{Key: "tally_port", Title: fmt.Sprintf("Tally Port %d & Collision Check", cfg.TallyPort)}
	companyCheck := DiagnosticCheck{Key: "company_loaded", Title: "Company Loaded"}

	if pingErr == nil {
		runningCheck.Status = "ok"
		runningCheck.Detail = fmt.Sprintf("Tally HTTP gateway reachable at %s:%d (%s)", cfg.TallyHost, cfg.TallyPort, truncateStr(pingBody, 80))
		portCheck.Status = "ok"
		portCheck.Detail = fmt.Sprintf("Port %d verified as genuine Tally XML server (zero port collision)", cfg.TallyPort)

		// Point 4: StartupProbe + CompanyDiscovery
		env, envErr := tc.StartupProbe(ctx)
		if env != nil {
			report.TallyAppName = env.AppName
			report.TallyVersion = env.AppVersion
			report.TallyEdition = env.Edition
			report.IsEducationalMode = env.IsEducationalMode
		}
		if envErr != nil {
			if errors.Is(envErr, tally.ErrGroupCompanyUnsupported) {
				companyCheck.Status = "error"
				companyCheck.Detail = "Active company is a consolidated Group Company. Select an individual company in Tally."
			} else {
				companyCheck.Status = "error"
				companyCheck.Detail = store.RedactPII(envErr.Error())
			}
		} else {
			rawCo, coErr := tc.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyDiscovery())
			if coErr != nil {
				companyCheck.Status = "error"
				companyCheck.Detail = "Failed to query loaded companies: " + store.RedactPII(coErr.Error())
			} else {
				companies, pErr := parsers.ParseCompanies(rawCo)
				if pErr != nil {
					companyCheck.Status = "error"
					companyCheck.Detail = "Failed to parse company list: " + store.RedactPII(pErr.Error())
				} else if len(companies) == 0 {
					companyCheck.Status = "warn"
					companyCheck.Detail = "Tally is running, but no company is currently open. Press Alt+F3 in Tally to load your company."
				} else {
					for _, co := range companies {
						report.LoadedCompanies = append(report.LoadedCompanies, CompanyDiagnosticSummary{
							CompanyNumber:    co.CompanyNumber,
							Name:             co.Name,
							BooksFrom:        co.BooksFrom,
							AltMstID:         co.AltMstID,
							AltVchID:         co.AltVchID,
							IsEditLogEnabled: co.IsEditLogEnabled,
						})
					}
					if env != nil && env.IsEducationalMode {
						companyCheck.Status = "warn"
						companyCheck.Detail = fmt.Sprintf("%d company loaded (Educational Mode active — live writes blocked unless Sandbox is enabled)", len(companies))
					} else {
						companyCheck.Status = "ok"
						companyCheck.Detail = fmt.Sprintf("%d company loaded (%s, AltVchId=%d)", len(companies), companies[0].CompanyNumber, companies[0].AltVchID)
					}
				}
			}
		}
	} else {
		altPorts := s.scanAlternateTallyPorts(ctx, cfg.TallyHost, cfg.TallyPort)
		if errors.Is(pingErr, tally.ErrPortCollision) {
			runningCheck.Status = "warn"
			runningCheck.Detail = fmt.Sprintf("Another non-Tally service is occupying %s:%d", cfg.TallyHost, cfg.TallyPort)
			portCheck.Status = "error"
			portCheck.Detail = fmt.Sprintf("Port %d collision detected (non-Tally response). Switch Tally port or stop the conflicting app.", cfg.TallyPort)
		} else {
			runningCheck.Status = "error"
			runningCheck.Detail = fmt.Sprintf("Tally is not reachable at %s:%d. Start TallyPrime / Tally.ERP 9 and enable XML server.", cfg.TallyHost, cfg.TallyPort)
			portCheck.Status = "error"
			portCheck.Detail = fmt.Sprintf("No Tally listener on port %d.", cfg.TallyPort)
		}
		if len(altPorts) > 0 {
			portCheck.DetectedAltPorts = altPorts
			portCheck.Detail += fmt.Sprintf(" Detected Tally listening on alternate port(s): %v — update Tally Port in Power Config below.", altPorts)
		}
		portCheck.Guide = tallyF1Guide

		companyCheck.Status = "error"
		companyCheck.Detail = "Cannot inspect loaded company until Tally HTTP port is reachable."
	}

	report.Checks = append(report.Checks, runningCheck, portCheck, companyCheck)
	report.OverallStatus = computeOverallStatus(report.Checks)
	return report
}

// BuildRedactedDiagnosticBundle exports a support bundle guaranteed to contain zero PII,
// zero tokens/secrets, zero recovery keys, zero pairing codes, and zero raw XML.
func (s *Server) BuildRedactedDiagnosticBundle(ctx context.Context) DiagnosticBundle {
	cfg := s.getConfig()
	creds, credErr := s.getCredentials()
	paired := credErr == nil && creds.DeviceToken != "" && creds.HMACSecret != ""

	diag := s.RunDiagnostics(ctx)
	// Strip company names from exported bundle (keep only numeric CompanyNumber & AlterIDs).
	for i := range diag.LoadedCompanies {
		diag.LoadedCompanies[i].Name = ""
	}
	for i := range diag.Checks {
		diag.Checks[i].Detail = store.RedactPII(diag.Checks[i].Detail)
	}

	bundle := DiagnosticBundle{
		GeneratedAtUTC: time.Now().UTC().Format(time.RFC3339),
		AgentVersion:   config.AgentVersion,
		GOOS:           runtime.GOOS,
		GOARCH:         runtime.GOARCH,
		Config: BundleConfigSummary{
			ServerURL:              cfg.ServerURL,
			TallyHost:              cfg.TallyHost,
			TallyPort:              cfg.TallyPort,
			LocalUIPort:            cfg.LocalUIPort,
			PollIntervalSeconds:    cfg.PollIntervalSeconds,
			Paired:                 paired,
			AgentID:                creds.AgentID,
			RecoveryKeyFingerprint: creds.RecoveryKeyFingerprint,
		},
		Diagnostics: diag,
	}

	if s.deps.Store != nil {
		if companies, err := s.deps.Store.ListCompanyStates(ctx); err == nil {
			for _, co := range companies {
				bundle.Companies = append(bundle.Companies, BundleCompanyWatermark{
					TallyCompanyID:     co.TallyCompanyID,
					CompanyNumber:      co.CompanyNumber,
					LastMasterAlterID:  co.LastMasterAlterID,
					LastVoucherAlterID: co.LastVoucherAlterID,
					LastSyncedAt:       co.LastSyncedAt,
					IsSandbox:          co.IsSandbox,
					IsEditLogEnabled:   co.IsEditLogEnabled,
				})
			}
		}
		if logs, err := s.deps.Store.RecentDiagnostics(ctx, 100); err == nil {
			for _, entry := range logs {
				entry.Message = store.RedactPII(entry.Message)
				entry.Meta = store.RedactMeta(entry.Meta)
				bundle.RecentLogs = append(bundle.RecentLogs, entry)
			}
		}
	}

	return bundle
}

func (s *Server) checkCloudHTTPS(ctx context.Context, serverURL string, paired bool) DiagnosticCheck {
	check := DiagnosticCheck{Key: "cloud_https", Title: "Cloud HTTPS Connection"}
	trimmed := strings.TrimSpace(serverURL)
	if trimmed == "" {
		check.Status = "warn"
		check.Detail = "Not paired yet. Open /pair or click 'Connect Local Tally Bridge' from your cloud dashboard."
		return check
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		check.Status = "error"
		check.Detail = "Invalid cloud server URL configured."
		return check
	}

	hc := s.deps.CloudPingClient
	if hc == nil {
		hc = &http.Client{Timeout: cloudProbeTimeout}
	}
	reqCtx, cancel := context.WithTimeout(ctx, cloudProbeTimeout)
	defer cancel()

	baseURL := strings.TrimRight(trimmed, "/")
	statusCode, probeErr := probeCloudEndpoint(reqCtx, hc, baseURL+"/up")
	if probeErr != nil {
		check.Status = "error"
		check.Detail = fmt.Sprintf("Cloud server %s unreachable: %s", u.Host, store.RedactPII(probeErr.Error()))
		return check
	}
	if statusCode < 200 || statusCode >= 300 {
		fallbackCode, fallbackErr := probeCloudEndpoint(reqCtx, hc, baseURL+"/")
		if fallbackErr != nil {
			check.Status = "error"
			check.Detail = fmt.Sprintf("Cloud server %s unreachable: %s", u.Host, store.RedactPII(fallbackErr.Error()))
			return check
		}
		statusCode = fallbackCode
	}

	if !paired {
		check.Status = "warn"
		check.Detail = fmt.Sprintf("Cloud server %s reachable (HTTP %d), waiting for device pairing.", u.Host, statusCode)
		return check
	}
	if u.Scheme != "https" {
		check.Status = "warn"
		check.Detail = fmt.Sprintf("Paired to %s (HTTP %d). Use HTTPS in production for TLS encryption.", u.Host, statusCode)
		return check
	}
	check.Status = "ok"
	check.Detail = fmt.Sprintf("Paired and HTTPS reachable at %s (HTTP %d).", u.Host, statusCode)
	return check
}

func probeCloudEndpoint(ctx context.Context, hc *http.Client, targetURL string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, targetURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

func (s *Server) scanAlternateTallyPorts(ctx context.Context, host string, configuredPort int) []int {
	ports := s.deps.AltPorts
	if len(ports) == 0 {
		ports = []int{9001, 9999}
	}
	var detected []int
	for _, p := range ports {
		if p == configuredPort || p <= 0 || p > 65535 {
			continue
		}
		if probeTallyPortQuick(ctx, host, p) {
			detected = append(detected, p)
		}
	}
	return detected
}

func probeTallyPortQuick(ctx context.Context, host string, port int) bool {
	if strings.TrimSpace(host) == "" {
		host = "127.0.0.1"
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: 250 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()

	cfg := tally.DefaultClientConfig()
	cfg.Host = host
	cfg.Port = port
	cfg.PingTimeout = 600 * time.Millisecond
	cfg.Gate = tally.NewTallyGate(tally.GateConfig{MinSpacing: 0})
	tc := tally.NewClient(cfg)
	_, err = tc.Ping(ctx)
	return err == nil
}

func computeOverallStatus(checks []DiagnosticCheck) string {
	overall := "ok"
	for _, c := range checks {
		if c.Status == "error" {
			return "error"
		}
		if c.Status == "warn" {
			overall = "warn"
		}
	}
	return overall
}

func truncateStr(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
