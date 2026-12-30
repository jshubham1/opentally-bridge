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
	IdentityHash     string `json:"identity_hash,omitempty"`
	CompanyGUID      string `json:"company_guid,omitempty"`
	CompanyNumber    string `json:"company_number"`
	Name             string `json:"name,omitempty"`
	BooksFrom        string `json:"books_from,omitempty"`
	AltMstID         int64  `json:"alt_mst_id"`
	AltVchID         int64  `json:"alt_vch_id"`
	IsEditLogEnabled bool   `json:"is_edit_log_enabled"`
	SourcePort       int    `json:"source_port,omitempty"`
	SourceLabel      string `json:"source_label,omitempty"`
	Excluded         bool   `json:"excluded,omitempty"`
}

// InstanceDiagnostic reports live connectivity and loaded companies for one configured Tally port.
type InstanceDiagnostic struct {
	Label             string                     `json:"label"`
	Host              string                     `json:"host"`
	Port              int                        `json:"port"`
	Enabled           bool                       `json:"enabled"`
	Status            string                     `json:"status"` // "ok" | "warn" | "error" | "disabled"
	Detail            string                     `json:"detail"`
	Guide             string                     `json:"guide,omitempty"`
	TallyAppName      string                     `json:"tally_app_name,omitempty"`
	TallyVersion      string                     `json:"tally_version,omitempty"`
	TallyEdition      string                     `json:"tally_edition,omitempty"`
	IsEducationalMode bool                       `json:"is_educational_mode"`
	DetectedAltPorts  []int                      `json:"detected_alt_ports,omitempty"`
	LoadedCompanies   []CompanyDiagnosticSummary `json:"loaded_companies,omitempty"`
}

// DiagnosticsReport aggregates the 4-point live self-diagnosis plus per-instance Tally diagnostics.
type DiagnosticsReport struct {
	CheckedAtUTC      string                     `json:"checked_at_utc"`
	OverallStatus     string                     `json:"overall_status"` // "ok" | "warn" | "error"
	Paused            bool                       `json:"paused"`
	PausedUntil       string                     `json:"paused_until,omitempty"`
	Checks            []DiagnosticCheck          `json:"checks"`
	Instances         []InstanceDiagnostic       `json:"instances,omitempty"`
	TallyAppName      string                     `json:"tally_app_name,omitempty"`
	TallyVersion      string                     `json:"tally_version,omitempty"`
	TallyEdition      string                     `json:"tally_edition,omitempty"`
	IsEducationalMode bool                       `json:"is_educational_mode"`
	LoadedCompanies   []CompanyDiagnosticSummary `json:"loaded_companies,omitempty"`
}

// BundleConfigSummary contains strictly non-secret configuration fields for diagnostic export.
type BundleConfigSummary struct {
	ServerURL              string                       `json:"server_url"`
	TallyHost              string                       `json:"tally_host"`
	TallyPort              int                          `json:"tally_port"`
	TallyInstances         []config.TallyInstanceConfig `json:"tally_instances,omitempty"`
	LocalUIPort            int                          `json:"local_ui_port"`
	PollIntervalSeconds    int                          `json:"poll_interval_seconds"`
	BootGraceSeconds       int                          `json:"boot_grace_seconds"`
	ExcludedCount          int                          `json:"excluded_companies_count"`
	Paired                 bool                         `json:"paired"`
	AgentID                int64                        `json:"agent_id,omitempty"`
	RecoveryKeyFingerprint string                       `json:"recovery_key_fingerprint,omitempty"`
}

// BundleCompanyWatermark carries non-PII sync cursor telemetry for troubleshooting.
type BundleCompanyWatermark struct {
	TallyCompanyID     int64  `json:"tally_company_id"`
	CompanyNumber      string `json:"company_number"`
	SourcePort         int    `json:"source_port,omitempty"`
	SourceLabel        string `json:"source_label,omitempty"`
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

// RunDiagnostics executes the 4-Point Live Self-Diagnosis across every configured Tally instance:
//  1. Cloud HTTPS reachability & pairing state
//  2. Tally running liveness (across configured port(s))
//  3. Tally port (9000/9001/...) + collision check + alternate port scan + F1 setup guide
//  4. Loaded Tally company check (including Educational & Group Company warnings)
func (s *Server) RunDiagnostics(ctx context.Context) DiagnosticsReport {
	cfg := s.getConfig()
	creds, credErr := s.getCredentials()
	paired := credErr == nil && creds.DeviceToken != "" && creds.HMACSecret != ""

	report := DiagnosticsReport{
		CheckedAtUTC: time.Now().UTC().Format(time.RFC3339),
		Checks:       make([]DiagnosticCheck, 0, 4),
	}
	if until := s.pausedUntil(); !until.IsZero() {
		report.Paused = true
		report.PausedUntil = until.UTC().Format(time.RFC3339)
	}

	// Point 1: Cloud HTTPS
	cloudCheck := s.checkCloudHTTPS(ctx, cfg.ServerURL, paired)
	report.Checks = append(report.Checks, cloudCheck)

	allInstances := cfg.TallyInstances
	if len(allInstances) == 0 {
		allInstances = cfg.EffectiveTallyInstances()
	}

	configuredPorts := make(map[int]struct{}, len(allInstances))
	enabledCount := 0
	for _, inst := range allInstances {
		configuredPorts[inst.Port] = struct{}{}
		if inst.Enabled {
			enabledCount++
		}
	}

	report.Instances = make([]InstanceDiagnostic, 0, len(allInstances))

	var (
		onlineCount      int
		collisionCount   int
		groupCompanyErrs int
		envErrors        []string
		detectedAltSet   = make(map[int]struct{})
		detectedAltList  []int
		firstOnlinePing  string
		firstOnlineInst  config.TallyInstanceConfig
		firstEnabledSeen bool
	)

	for _, rawInst := range allInstances {
		inst := rawInst
		if strings.TrimSpace(inst.Host) == "" {
			inst.Host = config.DefaultTallyHost
		}
		if strings.TrimSpace(inst.Label) == "" {
			inst.Label = fmt.Sprintf("Tally (Port %d)", inst.Port)
		}

		if !inst.Enabled {
			report.Instances = append(report.Instances, InstanceDiagnostic{
				Label:   inst.Label,
				Host:    inst.Host,
				Port:    inst.Port,
				Enabled: false,
				Status:  "disabled",
				Detail:  fmt.Sprintf("Disabled locally (Port %d skipped during sync).", inst.Port),
			})
			continue
		}

		isFirstEnabled := !firstEnabledSeen
		firstEnabledSeen = true
		tc := s.getTallyClientForPort(inst.Host, inst.Port, isFirstEnabled, cfg)
		idDiag := InstanceDiagnostic{
			Label:   inst.Label,
			Host:    inst.Host,
			Port:    inst.Port,
			Enabled: true,
		}

		pingBody, pingErr := tc.Ping(ctx)
		if pingErr == nil {
			onlineCount++
			if onlineCount == 1 {
				firstOnlinePing = pingBody
				firstOnlineInst = inst
			}
			idDiag.Status = "ok"
			idDiag.Detail = fmt.Sprintf("Reachable at %s:%d (%s)", inst.Host, inst.Port, truncateStr(pingBody, 60))

			env, envErr := tc.StartupProbe(ctx)
			if env != nil {
				idDiag.TallyAppName = env.AppName
				idDiag.TallyVersion = env.AppVersion
				idDiag.TallyEdition = env.Edition
				idDiag.IsEducationalMode = env.IsEducationalMode
				if report.TallyAppName == "" {
					report.TallyAppName = env.AppName
					report.TallyVersion = env.AppVersion
					report.TallyEdition = env.Edition
					report.IsEducationalMode = env.IsEducationalMode
				} else if env.IsEducationalMode {
					report.IsEducationalMode = true
				}
			}
			if envErr != nil {
				if errors.Is(envErr, tally.ErrGroupCompanyUnsupported) {
					groupCompanyErrs++
					idDiag.Status = "error"
					idDiag.Detail = "Active company is a consolidated Group Company. Select an individual company in Tally."
				} else {
					envErrors = append(envErrors, store.RedactPII(envErr.Error()))
					idDiag.Status = "error"
					idDiag.Detail = store.RedactPII(envErr.Error())
				}
			} else {
				rawCo, coErr := tc.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyDiscovery())
				if coErr != nil {
					envErrors = append(envErrors, "Failed to query loaded companies: "+store.RedactPII(coErr.Error()))
					idDiag.Status = "error"
					idDiag.Detail = "Failed to query loaded companies: " + store.RedactPII(coErr.Error())
				} else {
					companies, pErr := parsers.ParseCompanies(rawCo)
					if pErr != nil {
						envErrors = append(envErrors, "Failed to parse company list: "+store.RedactPII(pErr.Error()))
						idDiag.Status = "error"
						idDiag.Detail = "Failed to parse company list: " + store.RedactPII(pErr.Error())
					} else if len(companies) == 0 {
						idDiag.Status = "warn"
						idDiag.Detail = fmt.Sprintf("Tally online on port %d, but no company is open (press Alt+F3 in Tally).", inst.Port)
					} else {
						for _, co := range companies {
							summary := CompanyDiagnosticSummary{
								IdentityHash:     co.IdentityHash,
								CompanyGUID:      co.GUID,
								CompanyNumber:    co.CompanyNumber,
								Name:             co.Name,
								BooksFrom:        co.BooksFrom,
								AltMstID:         co.AltMstID,
								AltVchID:         co.AltVchID,
								IsEditLogEnabled: co.IsEditLogEnabled,
								SourcePort:       inst.Port,
								SourceLabel:      inst.Label,
								Excluded:         cfg.IsCompanyExcluded(co.IdentityHash, co.GUID),
							}
							idDiag.LoadedCompanies = append(idDiag.LoadedCompanies, summary)
							report.LoadedCompanies = append(report.LoadedCompanies, summary)
						}
						if env != nil && env.IsEducationalMode {
							idDiag.Status = "warn"
							idDiag.Detail = fmt.Sprintf("%d company loaded on port %d (Educational Mode active).", len(companies), inst.Port)
						} else {
							idDiag.Status = "ok"
							idDiag.Detail = fmt.Sprintf("%d company loaded on port %d (%s, AltVchId=%d).", len(companies), inst.Port, companies[0].CompanyNumber, companies[0].AltVchID)
						}
					}
				}
			}
		} else {
			altPorts := s.scanAlternateTallyPorts(ctx, inst.Host, configuredPorts)
			for _, ap := range altPorts {
				if _, seen := detectedAltSet[ap]; !seen {
					detectedAltSet[ap] = struct{}{}
					detectedAltList = append(detectedAltList, ap)
				}
			}
			idDiag.DetectedAltPorts = altPorts
			if errors.Is(pingErr, tally.ErrPortCollision) {
				collisionCount++
				idDiag.Status = "error"
				idDiag.Detail = fmt.Sprintf("Port %d collision detected (non-Tally service occupying %s:%d).", inst.Port, inst.Host, inst.Port)
			} else {
				idDiag.Status = "error"
				idDiag.Detail = fmt.Sprintf("Not reachable at %s:%d. Start Tally and set Port %d in F1 -> Connectivity.", inst.Host, inst.Port, inst.Port)
			}
			idDiag.Guide = tallyF1Guide
		}

		report.Instances = append(report.Instances, idDiag)
	}

	// Build 4-point summary checks cleanly for both single-instance and Dual-Tally configurations.
	runningCheck := DiagnosticCheck{Key: "tally_running", Title: "Tally Running"}
	portTitle := fmt.Sprintf("Tally Port %d & Collision Check", cfg.TallyPort)
	if enabledCount > 1 {
		ports := make([]string, 0, enabledCount)
		for _, inst := range allInstances {
			if inst.Enabled {
				ports = append(ports, fmt.Sprintf("%d", inst.Port))
			}
		}
		portTitle = fmt.Sprintf("Tally Ports (%s) & Collision Check", strings.Join(ports, ", "))
	}
	portCheck := DiagnosticCheck{Key: "tally_port", Title: portTitle}
	companyCheck := DiagnosticCheck{Key: "company_loaded", Title: "Company Loaded"}

	switch {
	case enabledCount == 0:
		runningCheck.Status = "warn"
		runningCheck.Detail = "All Tally instances are disabled in configuration."
		portCheck.Status = "warn"
		portCheck.Detail = "Enable at least one Tally port below."
		companyCheck.Status = "warn"
		companyCheck.Detail = "No Tally port enabled."

	case onlineCount == enabledCount:
		runningCheck.Status = "ok"
		portCheck.Status = "ok"
		if enabledCount == 1 {
			runningCheck.Detail = fmt.Sprintf("Tally HTTP gateway reachable at %s:%d (%s)", firstOnlineInst.Host, firstOnlineInst.Port, truncateStr(firstOnlinePing, 80))
			portCheck.Detail = fmt.Sprintf("Port %d verified as genuine Tally XML server (zero port collision)", firstOnlineInst.Port)
		} else {
			runningCheck.Detail = fmt.Sprintf("All %d configured Tally instances are online.", enabledCount)
			portCheck.Detail = fmt.Sprintf("All %d configured Tally ports verified with zero collisions.", enabledCount)
		}

	case onlineCount > 0:
		runningCheck.Status = "warn"
		runningCheck.Detail = fmt.Sprintf("%d of %d Tally instances online (reachable ports continue syncing independently).", onlineCount, enabledCount)
		if collisionCount > 0 {
			portCheck.Status = "error"
			portCheck.Detail = fmt.Sprintf("Port collision detected on %d configured Tally port(s).", collisionCount)
		} else {
			portCheck.Status = "warn"
			portCheck.Detail = fmt.Sprintf("%d of %d Tally port(s) reachable; closed Tally instance(s) will auto-sync when opened.", onlineCount, enabledCount)
		}
		if len(detectedAltList) > 0 {
			portCheck.DetectedAltPorts = detectedAltList
			portCheck.Detail += fmt.Sprintf(" Detected Tally listening on alternate port(s): %v.", detectedAltList)
		}
		portCheck.Guide = tallyF1Guide

	default:
		if collisionCount > 0 {
			runningCheck.Status = "warn"
			runningCheck.Detail = fmt.Sprintf("Another non-Tally service is occupying %s:%d", cfg.TallyHost, cfg.TallyPort)
			portCheck.Status = "error"
			portCheck.Detail = fmt.Sprintf("Port %d collision detected (non-Tally response). Switch Tally port or stop the conflicting app.", cfg.TallyPort)
		} else {
			runningCheck.Status = "error"
			runningCheck.Detail = fmt.Sprintf("Tally is not reachable at %s:%d. Start TallyPrime / Tally.ERP 9 and enable XML server.", cfg.TallyHost, cfg.TallyPort)
			portCheck.Status = "error"
			portCheck.Detail = fmt.Sprintf("No Tally listener on configured port %d.", cfg.TallyPort)
		}
		if len(detectedAltList) > 0 {
			portCheck.DetectedAltPorts = detectedAltList
			portCheck.Detail += fmt.Sprintf(" Detected Tally listening on alternate port(s): %v — update Tally Port in Power Config below.", detectedAltList)
		}
		portCheck.Guide = tallyF1Guide
	}

	if onlineCount == 0 {
		if enabledCount > 0 {
			companyCheck.Status = "error"
			companyCheck.Detail = "Cannot inspect loaded company until Tally HTTP port is reachable."
		}
	} else if groupCompanyErrs > 0 && len(report.LoadedCompanies) == 0 {
		companyCheck.Status = "error"
		companyCheck.Detail = "Active company is a consolidated Group Company. Select an individual company in Tally."
	} else if len(envErrors) > 0 && len(report.LoadedCompanies) == 0 {
		companyCheck.Status = "error"
		companyCheck.Detail = envErrors[0]
	} else if len(report.LoadedCompanies) == 0 {
		companyCheck.Status = "warn"
		companyCheck.Detail = "Tally is running, but no company is currently open. Press Alt+F3 in Tally to load your company."
	} else if report.IsEducationalMode {
		companyCheck.Status = "warn"
		companyCheck.Detail = fmt.Sprintf("%d company loaded (Educational Mode active — live writes blocked unless Sandbox is enabled)", len(report.LoadedCompanies))
	} else {
		companyCheck.Status = "ok"
		if len(report.LoadedCompanies) == 1 {
			c0 := report.LoadedCompanies[0]
			companyCheck.Detail = fmt.Sprintf("1 company loaded (%s, AltVchId=%d)", c0.CompanyNumber, c0.AltVchID)
		} else {
			companyCheck.Detail = fmt.Sprintf("%d companies loaded across %d online Tally instance(s).", len(report.LoadedCompanies), onlineCount)
		}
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
	for i := range diag.Instances {
		diag.Instances[i].Detail = store.RedactPII(diag.Instances[i].Detail)
		for j := range diag.Instances[i].LoadedCompanies {
			diag.Instances[i].LoadedCompanies[j].Name = ""
		}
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
			TallyInstances:         cfg.EffectiveTallyInstances(),
			LocalUIPort:            cfg.LocalUIPort,
			PollIntervalSeconds:    cfg.PollIntervalSeconds,
			BootGraceSeconds:       cfg.BootGraceSeconds,
			ExcludedCount:          len(cfg.ExcludedCompanies),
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
					SourcePort:         co.SourcePort,
					SourceLabel:        co.SourceLabel,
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

func (s *Server) scanAlternateTallyPorts(ctx context.Context, host string, skipPorts map[int]struct{}) []int {
	ports := s.deps.AltPorts
	if len(ports) == 0 {
		ports = []int{9001, 9999}
	}
	var detected []int
	for _, p := range ports {
		if p <= 0 || p > 65535 {
			continue
		}
		if _, skip := skipPorts[p]; skip {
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
