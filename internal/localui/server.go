package localui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/opentally/opentally-bridge/internal/backup"
	"github.com/opentally/opentally-bridge/internal/cloud"
	"github.com/opentally/opentally-bridge/internal/config"
	"github.com/opentally/opentally-bridge/internal/store"
	"github.com/opentally/opentally-bridge/internal/tally"
)

//go:embed web/*
var webFS embed.FS

// Dependencies injects runtime callbacks and stores into the guarded local UI server.
type Dependencies struct {
	Port               int
	GetConfig          func() config.AgentConfig
	SaveConfig         func(cfg config.AgentConfig) error
	GetCredentials     func() (config.Credentials, error)
	SaveCredentials    func(creds config.Credentials) error
	Store              *store.Store
	TallyClient        func() *tally.Client
	TallyClientForPort func(host string, port int) *tally.Client
	CloudClient        func() *cloud.Client
	PairAction         func(ctx context.Context, serverURL, pairingCode, agentName string) (*cloud.PairResponse, error)
	TriggerSync        func(ctx context.Context) (any, error)
	TriggerReconcile   func(ctx context.Context) (any, error)
	TriggerBackup      func(ctx context.Context, companyGUID, folderOverride, recoveryKey string) (*backup.RunResult, error)
	PauseSync          func(d time.Duration) time.Time
	ResumeSync         func()
	PausedUntil        func() time.Time
	RestoreLocal       func(ctx context.Context, opts backup.RestoreOptions) (*backup.RestoreResult, error)
	RestoreCloud       func(ctx context.Context, backupUUID, recoveryKey, destRoot string) (*backup.RestoreResult, error)
	AltPorts           []int
	CloudPingClient    *http.Client
}

// Server serves the embed.FS Guarded Local Setup & Power UI strictly on 127.0.0.1:<port>
// with Host/Origin DNS-rebinding rejection and per-launch CSRF nonces on all POST routes.
type Server struct {
	deps      Dependencies
	port      int
	csrfToken string
	templates *template.Template
	handler   http.Handler

	mu     sync.Mutex
	httpSv *http.Server
}

// NewServer builds a guarded LocalUI server bound to loopback port (default 19450).
func NewServer(deps Dependencies) (*Server, error) {
	if deps.Port <= 0 {
		deps.Port = config.DefaultLocalUIPort
	}
	if deps.RestoreLocal == nil {
		deps.RestoreLocal = backup.RestoreFromFile
	}

	csrfBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, csrfBytes); err != nil {
		return nil, fmt.Errorf("localui: generate csrf token: %w", err)
	}

	tmpl, err := template.ParseFS(webFS, "web/*.html")
	if err != nil {
		return nil, fmt.Errorf("localui: parse embedded templates: %w", err)
	}

	s := &Server{
		deps:      deps,
		port:      deps.Port,
		csrfToken: hex.EncodeToString(csrfBytes),
		templates: tmpl,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.handleDashboard)
	mux.HandleFunc("GET /pair", s.handlePairPage)
	mux.HandleFunc("GET /restore", s.handleRestorePage)
	mux.HandleFunc("GET /recovery-card", s.handleRecoveryCard)
	mux.HandleFunc("GET /assets/style.css", s.handleStyleCSS)

	mux.HandleFunc("GET /api/diagnostics", s.handleAPIDiagnostics)
	mux.HandleFunc("GET /api/diagnostics/bundle", s.handleAPIDiagnosticBundle)
	mux.HandleFunc("GET /api/config", s.handleAPIGetConfig)

	mux.HandleFunc("POST /api/pair", s.handleAPIPair)
	mux.HandleFunc("POST /api/config", s.handleAPISaveConfig)
	mux.HandleFunc("POST /api/verify-folder", s.handleAPIVerifyFolder)
	mux.HandleFunc("POST /api/sync", s.handleAPISync)
	mux.HandleFunc("POST /api/pause", s.handleAPIPause)
	mux.HandleFunc("POST /api/resume", s.handleAPIResume)
	mux.HandleFunc("POST /api/reconcile", s.handleAPIReconcile)
	mux.HandleFunc("POST /api/backup", s.handleAPIBackup)
	mux.HandleFunc("POST /api/restore", s.handleAPIRestore)
	mux.HandleFunc("POST /api/recovery-key/generate", s.handleAPIGenerateRecoveryKey)

	s.handler = s.guardMiddleware(mux)
	return s, nil
}

// CSRFToken returns the per-launch CSRF nonce (used in tests and embedded HTML forms).
func (s *Server) CSRFToken() string {
	return s.csrfToken
}

// Port returns the configured loopback port.
func (s *Server) Port() int {
	return s.port
}

// URL returns the canonical loopback UI URL (http://127.0.0.1:<port>).
func (s *Server) URL() string {
	return fmt.Sprintf("http://127.0.0.1:%d", s.port)
}

// Handler returns the fully guarded http.Handler (Host/Origin allowlist + CSRF protection).
func (s *Server) Handler() http.Handler {
	return s.handler
}

// Start listens strictly on 127.0.0.1:<port> and serves until ctx is canceled.
func (s *Server) Start(ctx context.Context) error {
	addr := fmt.Sprintf("127.0.0.1:%d", s.port)
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return fmt.Errorf("localui: listen %s: %w", addr, err)
	}

	httpSv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}
	s.mu.Lock()
	s.httpSv = httpSv
	s.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		if err := httpSv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

// guardMiddleware enforces:
//   - Strict Host allowlist: 127.0.0.1:<port> or localhost:<port> (blocks DNS rebinding with 403!)
//   - Strict Origin allowlist: http://127.0.0.1:<port> or http://localhost:<port> (blocks cross-origin calls with 403!)
//   - Referer allowlist check when Origin is absent on mutating methods
//   - Per-launch CSRF nonce check on every POST/PUT/PATCH/DELETE (blocks missing/wrong nonce with 403!)
func (s *Server) guardMiddleware(next http.Handler) http.Handler {
	allowedHost1 := fmt.Sprintf("127.0.0.1:%d", s.port)
	allowedHost2 := fmt.Sprintf("localhost:%d", s.port)
	isAllowedHost := func(h string) bool {
		lh := strings.ToLower(strings.TrimSpace(h))
		return lh == allowedHost1 || lh == allowedHost2
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")

		if !isAllowedHost(r.Host) {
			writeJSONError(w, http.StatusForbidden, "FORBIDDEN_HOST", "forbidden: host not in loopback allowlist")
			return
		}

		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			ou, err := url.Parse(origin)
			if err != nil || strings.ToLower(ou.Scheme) != "http" || !isAllowedHost(ou.Host) {
				writeJSONError(w, http.StatusForbidden, "FORBIDDEN_ORIGIN", "forbidden: origin not in loopback allowlist")
				return
			}
		} else if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
				ru, err := url.Parse(ref)
				if err != nil || strings.ToLower(ru.Scheme) != "http" || !isAllowedHost(ru.Host) {
					writeJSONError(w, http.StatusForbidden, "FORBIDDEN_REFERER", "forbidden: referer not in loopback allowlist")
					return
				}
			}
		}

		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			token := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
			if token == "" {
				ct := strings.ToLower(r.Header.Get("Content-Type"))
				if strings.HasPrefix(ct, "application/x-www-form-urlencoded") || strings.HasPrefix(ct, "multipart/form-data") {
					_ = r.ParseForm()
					token = strings.TrimSpace(r.FormValue("csrf_token"))
				}
			}
			if !s.validCSRF(token) {
				writeJSONError(w, http.StatusForbidden, "INVALID_CSRF_TOKEN", "forbidden: missing or invalid CSRF token")
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) validCSRF(candidate string) bool {
	if len(candidate) != len(s.csrfToken) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(s.csrfToken)) == 1
}

func (s *Server) handleStyleCSS(w http.ResponseWriter, _ *http.Request) {
	raw, err := webFS.ReadFile("web/style.css")
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(raw)
}

// DashboardCompany merges live discovered Tally companies and persisted SQLite state
// for display with per-company port badges and local sync toggles.
type DashboardCompany struct {
	IdentityHash       string
	CompanyGUID        string
	CompanyNumber      string
	CompanyName        string
	SourcePort         int
	SourceLabel        string
	LastMasterAlterID  int64
	LastVoucherAlterID int64
	LastSyncedAt       string
	LiveOnline         bool
	SyncEnabled        bool
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	cfg := s.getConfig()
	creds, credErr := s.getCredentials()
	paired := credErr == nil && creds.DeviceToken != "" && creds.HMACSecret != ""
	diag := s.RunDiagnostics(r.Context())

	var companies []store.CompanyState
	var backups []store.BackupJob
	if s.deps.Store != nil {
		companies, _ = s.deps.Store.ListCompanyStates(r.Context())
		backups, _ = s.deps.Store.ListBackupJobs(r.Context(), 10)
	}

	merged := buildDashboardCompanies(cfg, diag.LoadedCompanies, companies)
	instances := cfg.TallyInstances
	if len(instances) == 0 {
		instances = cfg.EffectiveTallyInstances()
	}
	instancesJSON, _ := json.Marshal(instances)

	until := s.pausedUntil()
	paused := !until.IsZero()
	pausedUntilLocal := ""
	pausedUntilISO := ""
	if paused {
		pausedUntilLocal = until.Local().Format("15:04")
		pausedUntilISO = until.UTC().Format(time.RFC3339)
	}

	data := map[string]any{
		"CSRFToken":              s.csrfToken,
		"Version":                config.AgentVersion,
		"Config":                 cfg,
		"TallyInstances":         instances,
		"TallyInstancesJSON":     template.JS(instancesJSON),
		"Paired":                 paired,
		"AgentID":                creds.AgentID,
		"Paused":                 paused,
		"PausedUntilLocal":       pausedUntilLocal,
		"PausedUntilISO":         pausedUntilISO,
		"RecoveryKeyFingerprint": creds.RecoveryKeyFingerprint,
		"Diagnostics":            diag,
		"Companies":              companies,
		"DashboardCompanies":     merged,
		"Backups":                backups,
	}
	s.renderHTML(w, "dashboard.html", data)
}

func buildDashboardCompanies(cfg config.AgentConfig, live []CompanyDiagnosticSummary, stored []store.CompanyState) []DashboardCompany {
	byHash := make(map[string]*DashboardCompany, len(live)+len(stored))
	order := make([]string, 0, len(live)+len(stored))

	for _, st := range stored {
		key := st.IdentityHash
		if key == "" {
			key = st.CompanyGUID
		}
		if key == "" {
			continue
		}
		row := &DashboardCompany{
			IdentityHash:       st.IdentityHash,
			CompanyGUID:        st.CompanyGUID,
			CompanyNumber:      st.CompanyNumber,
			CompanyName:        st.CompanyName,
			SourcePort:         st.SourcePort,
			SourceLabel:        st.SourceLabel,
			LastMasterAlterID:  st.LastMasterAlterID,
			LastVoucherAlterID: st.LastVoucherAlterID,
			LastSyncedAt:       st.LastSyncedAt,
			SyncEnabled:        !cfg.IsCompanyExcluded(st.IdentityHash, st.CompanyGUID),
		}
		byHash[key] = row
		order = append(order, key)
	}

	for _, lv := range live {
		key := lv.IdentityHash
		if key == "" {
			key = lv.CompanyGUID
		}
		if key == "" {
			key = fmt.Sprintf("port-%d-%s", lv.SourcePort, lv.CompanyNumber)
		}
		if existing, ok := byHash[key]; ok {
			existing.LiveOnline = true
			if lv.SourcePort > 0 {
				existing.SourcePort = lv.SourcePort
			}
			if lv.SourceLabel != "" {
				existing.SourceLabel = lv.SourceLabel
			}
			if existing.CompanyName == "" {
				existing.CompanyName = lv.Name
			}
			if existing.CompanyNumber == "" {
				existing.CompanyNumber = lv.CompanyNumber
			}
			if lv.AltMstID > existing.LastMasterAlterID && existing.LastMasterAlterID == 0 {
				existing.LastMasterAlterID = lv.AltMstID
			}
			if lv.AltVchID > existing.LastVoucherAlterID && existing.LastVoucherAlterID == 0 {
				existing.LastVoucherAlterID = lv.AltVchID
			}
			continue
		}
		row := &DashboardCompany{
			IdentityHash:       lv.IdentityHash,
			CompanyGUID:        lv.CompanyGUID,
			CompanyNumber:      lv.CompanyNumber,
			CompanyName:        lv.Name,
			SourcePort:         lv.SourcePort,
			SourceLabel:        lv.SourceLabel,
			LastMasterAlterID:  lv.AltMstID,
			LastVoucherAlterID: lv.AltVchID,
			LiveOnline:         true,
			SyncEnabled:        !cfg.IsCompanyExcluded(lv.IdentityHash, lv.CompanyGUID),
		}
		byHash[key] = row
		order = append(order, key)
	}

	out := make([]DashboardCompany, 0, len(order))
	for _, k := range order {
		out = append(out, *byHash[k])
	}
	return out
}

// handlePairPage renders GET /pair?server=...&code=V7KM-4Q9P pre-filling form fields.
// CRITICAL SECURITY RULE: NEVER auto-pairs on GET! Pairing only executes on CSRF-protected POST /api/pair.
func (s *Server) handlePairPage(w http.ResponseWriter, r *http.Request) {
	prefillServer := strings.TrimSpace(r.URL.Query().Get("server"))
	prefillCode := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("code")))
	cfg := s.getConfig()
	if prefillServer == "" {
		prefillServer = cfg.ServerURL
	}
	creds, credErr := s.getCredentials()
	paired := credErr == nil && creds.DeviceToken != "" && creds.HMACSecret != ""

	data := map[string]any{
		"CSRFToken":     s.csrfToken,
		"Version":       config.AgentVersion,
		"PrefillServer": prefillServer,
		"PrefillCode":   prefillCode,
		"AgentName":     cfg.AgentName,
		"Paired":        paired,
		"AgentID":       creds.AgentID,
	}
	s.renderHTML(w, "pair.html", data)
}

func (s *Server) handleRestorePage(w http.ResponseWriter, r *http.Request) {
	backupUUID := strings.TrimSpace(r.URL.Query().Get("backup_uuid"))
	creds, _ := s.getCredentials()
	data := map[string]any{
		"CSRFToken":              s.csrfToken,
		"Version":                config.AgentVersion,
		"BackupUUID":             backupUUID,
		"HasLocalRecoveryKey":    creds.RecoveryKey != "",
		"RecoveryKeyFingerprint": creds.RecoveryKeyFingerprint,
		"DefaultDestRoot":        backup.DefaultWindowsDataRoots[0],
	}
	s.renderHTML(w, "restore.html", data)
}

// handleRecoveryCard renders the printable Emergency Recovery Card HTML.
// SECURITY RULE: Strictly read-only on GET (NEVER generates/mutates keys on GET!).
// If no recovery key exists yet, renders a CSRF-protected form + same-origin fetch calling POST /api/recovery-key/generate.
func (s *Server) handleRecoveryCard(w http.ResponseWriter, r *http.Request) {
	creds, err := s.getCredentials()
	if err != nil && !errors.Is(err, config.ErrCredentialsNotFound) {
		writeJSONError(w, http.StatusInternalServerError, "CREDENTIALS_READ_ERROR", err.Error())
		return
	}
	if creds.RecoveryKey == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="csrf-token" content="%s">
<title>OpenTally Bridge — Generate Backup Recovery Key</title>
<link rel="stylesheet" href="/assets/style.css">
</head>
<body>
<header>
  <div class="brand">OpenTally Bridge</div>
  <nav><a href="/">Dashboard</a><a href="/restore">Side-by-Side Restore</a></nav>
</header>
<main>
  <section class="card">
    <h1>Generate Zero-Knowledge Backup Recovery Key</h1>
    <div class="notice">No backup Recovery Key is stored on this PC yet. Generating one creates a high-entropy <code>OTBK-XXXX-...</code> key stored locally via DPAPI/0600 protection (never sent to the cloud).</div>
    <form id="recovery-key-form" method="post" action="/api/recovery-key/generate" onsubmit="generateRecoveryKey(event)">
      <input type="hidden" name="csrf_token" value="%s">
      <div class="row">
        <button id="generate-recovery-key-btn" type="submit">Generate Recovery Key &amp; Show Printable Card</button>
        <a class="btn secondary" href="/">Back to Dashboard</a>
      </div>
    </form>
    <pre id="recovery-key-out" class="output"></pre>
  </section>
</main>
<script>
const csrf = document.querySelector('meta[name="csrf-token"]').content;
async function generateRecoveryKey(ev) {
  ev.preventDefault();
  const btn = document.getElementById('generate-recovery-key-btn');
  const out = document.getElementById('recovery-key-out');
  if (btn) btn.disabled = true;
  if (out) {
    out.style.display = 'none';
    out.textContent = '';
  }
  try {
    const resp = await fetch('/api/recovery-key/generate', {
      method: 'POST',
      headers: { 'X-CSRF-Token': csrf }
    });
    if (!resp.ok) {
      let msg = 'HTTP ' + resp.status;
      try { msg = JSON.stringify(await resp.json(), null, 2); } catch (_) {}
      if (out) {
        out.style.display = 'block';
        out.textContent = msg;
      }
      if (btn) btn.disabled = false;
      return;
    }
    window.location.reload();
  } catch (e) {
    if (out) {
      out.style.display = 'block';
      out.textContent = String(e);
    }
    if (btn) btn.disabled = false;
  }
}
</script>
</body>
</html>`, s.csrfToken, s.csrfToken)
		return
	}

	htmlOut := backup.RenderRecoveryCardHTML(backup.RecoveryCardData{
		RecoveryKey:    creds.RecoveryKey,
		KeyFingerprint: creds.RecoveryKeyFingerprint,
		GeneratedAt:    time.Now().UTC(),
	})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, htmlOut)
}

func (s *Server) handleAPIGenerateRecoveryKey(w http.ResponseWriter, r *http.Request) {
	creds, err := s.getCredentials()
	if err != nil && !errors.Is(err, config.ErrCredentialsNotFound) {
		writeJSONError(w, http.StatusInternalServerError, "CREDENTIALS_READ_ERROR", err.Error())
		return
	}
	generated := false
	if creds.RecoveryKey == "" {
		rk, genErr := backup.GenerateRecoveryKey()
		if genErr != nil {
			writeJSONError(w, http.StatusInternalServerError, "KEYGEN_FAILED", genErr.Error())
			return
		}
		creds.RecoveryKey = rk
		creds.RecoveryKeyFingerprint = backup.ComputeKeyFingerprint(rk)
		if s.deps.SaveCredentials != nil {
			if err := s.deps.SaveCredentials(creds); err != nil {
				writeJSONError(w, http.StatusInternalServerError, "KEY_SAVE_FAILED", err.Error())
				return
			}
		}
		generated = true
	}

	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") &&
		strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
		http.Redirect(w, r, "/recovery-card", http.StatusSeeOther)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":                   "ready",
		"generated":                generated,
		"recovery_key_fingerprint": creds.RecoveryKeyFingerprint,
		"card_url":                 "/recovery-card",
	})
}

func (s *Server) handleAPIDiagnostics(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.RunDiagnostics(r.Context()))
}

func (s *Server) handleAPIDiagnosticBundle(w http.ResponseWriter, r *http.Request) {
	bundle := s.BuildRedactedDiagnosticBundle(r.Context())
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="opentally-diagnostic-bundle.json"`)
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(bundle)
}

func (s *Server) handleAPIGetConfig(w http.ResponseWriter, r *http.Request) {
	cfg := s.getConfig()
	creds, credErr := s.getCredentials()
	paired := credErr == nil && creds.DeviceToken != "" && creds.HMACSecret != ""

	var companies []store.CompanyState
	if s.deps.Store != nil {
		companies, _ = s.deps.Store.ListCompanyStates(r.Context())
	}
	until := s.pausedUntil()
	resp := map[string]any{
		"config":                   cfg,
		"paired":                   paired,
		"agent_id":                 creds.AgentID,
		"paused":                   !until.IsZero(),
		"recovery_key_fingerprint": creds.RecoveryKeyFingerprint,
		"companies":                companies,
	}
	if !until.IsZero() {
		resp["paused_until"] = until.UTC().Format(time.RFC3339)
		resp["paused_until_local"] = until.Local().Format("15:04")
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAPIPair(w http.ResponseWriter, r *http.Request) {
	if s.deps.PairAction == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "PAIR_UNAVAILABLE", "pairing handler not wired")
		return
	}
	var payload struct {
		ServerURL   string `json:"server_url"`
		PairingCode string `json:"pairing_code"`
		PasteBundle string `json:"paste_bundle"`
		AgentName   string `json:"agent_name"`
	}
	if err := decodeRequestBodyOrForm(r, &payload, func(form url.Values) {
		payload.ServerURL = form.Get("server_url")
		payload.PairingCode = form.Get("pairing_code")
		payload.PasteBundle = form.Get("paste_bundle")
		payload.AgentName = form.Get("agent_name")
	}); err != nil {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}

	if strings.TrimSpace(payload.PasteBundle) != "" {
		srv, code, ok := ParseServerCodeBundle(payload.PasteBundle)
		if !ok {
			writeJSONError(w, http.StatusBadRequest, "INVALID_PASTE_BUNDLE", "paste bundle must be formatted as https://server-url|XXXX-XXXX")
			return
		}
		if strings.TrimSpace(payload.ServerURL) == "" {
			payload.ServerURL = srv
		}
		if strings.TrimSpace(payload.PairingCode) == "" {
			payload.PairingCode = code
		}
	}

	serverURL := strings.TrimRight(strings.TrimSpace(payload.ServerURL), "/")
	code := strings.ToUpper(strings.TrimSpace(payload.PairingCode))
	if serverURL == "" || code == "" {
		writeJSONError(w, http.StatusBadRequest, "MISSING_FIELDS", "server_url and pairing_code are required")
		return
	}
	u, err := url.Parse(serverURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		writeJSONError(w, http.StatusBadRequest, "INVALID_SERVER_URL", "server_url must be a valid http(s) URL")
		return
	}

	resp, err := s.deps.PairAction(r.Context(), serverURL, code, strings.TrimSpace(payload.AgentName))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "PAIR_FAILED", store.RedactPII(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "paired",
		"agent_id": resp.AgentID,
	})
}

func (s *Server) handleAPISaveConfig(w http.ResponseWriter, r *http.Request) {
	if s.deps.SaveConfig == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "CONFIG_READONLY", "config persistence not wired")
		return
	}
	var payload struct {
		TallyHost              string                        `json:"tally_host"`
		TallyPort              int                           `json:"tally_port"`
		PollIntervalSeconds    int                           `json:"poll_interval_seconds"`
		BootGraceSeconds       *int                          `json:"boot_grace_seconds"`
		TallyInstances         *[]config.TallyInstanceConfig `json:"tally_instances"`
		ExcludedCompanies      *[]string                     `json:"excluded_companies"`
		CompanyFolderOverrides map[string]string             `json:"company_folder_overrides"`
		CompanyIdentityHash    string                        `json:"company_identity_hash"`
		FolderOverride         string                        `json:"folder_override"`
	}
	if err := decodeRequestBodyOrForm(r, &payload, func(form url.Values) {
		payload.TallyHost = form.Get("tally_host")
		payload.TallyPort, _ = strconv.Atoi(form.Get("tally_port"))
		payload.PollIntervalSeconds, _ = strconv.Atoi(form.Get("poll_interval_seconds"))
		if rawGrace := strings.TrimSpace(form.Get("boot_grace_seconds")); rawGrace != "" {
			if g, err := strconv.Atoi(rawGrace); err == nil {
				payload.BootGraceSeconds = &g
			}
		}
		payload.CompanyIdentityHash = form.Get("company_identity_hash")
		payload.FolderOverride = form.Get("folder_override")
	}); err != nil {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}

	cfg := s.getConfig()
	if strings.TrimSpace(payload.TallyHost) != "" {
		cfg.TallyHost = strings.TrimSpace(payload.TallyHost)
	}
	if payload.TallyPort > 0 {
		cfg.TallyPort = payload.TallyPort
	}
	if payload.PollIntervalSeconds > 0 {
		cfg.PollIntervalSeconds = payload.PollIntervalSeconds
	}
	if payload.BootGraceSeconds != nil {
		cfg.BootGraceSeconds = *payload.BootGraceSeconds
	}
	if payload.TallyInstances != nil {
		cfg.TallyInstances = append([]config.TallyInstanceConfig(nil), (*payload.TallyInstances)...)
		for _, inst := range cfg.TallyInstances {
			if inst.Enabled && inst.Port > 0 {
				if strings.TrimSpace(inst.Host) != "" {
					cfg.TallyHost = strings.TrimSpace(inst.Host)
				}
				cfg.TallyPort = inst.Port
				break
			}
		}
	} else if len(cfg.TallyInstances) == 1 && (strings.TrimSpace(payload.TallyHost) != "" || payload.TallyPort > 0) {
		cfg.TallyInstances[0].Host = cfg.TallyHost
		cfg.TallyInstances[0].Port = cfg.TallyPort
	}
	if payload.ExcludedCompanies != nil {
		cfg.ExcludedCompanies = append([]string(nil), (*payload.ExcludedCompanies)...)
	}
	if cfg.CompanyFolderOverrides == nil {
		cfg.CompanyFolderOverrides = make(map[string]string)
	}
	for k, v := range payload.CompanyFolderOverrides {
		if strings.TrimSpace(v) == "" {
			delete(cfg.CompanyFolderOverrides, k)
		} else {
			cfg.CompanyFolderOverrides[k] = strings.TrimSpace(v)
		}
	}
	if idHash := strings.TrimSpace(payload.CompanyIdentityHash); idHash != "" {
		folder := strings.TrimSpace(payload.FolderOverride)
		if folder == "" {
			delete(cfg.CompanyFolderOverrides, idHash)
		} else {
			cfg.CompanyFolderOverrides[idHash] = folder
		}
		if s.deps.Store != nil {
			_ = s.deps.Store.UpdateCompanyFolderOverride(r.Context(), idHash, folder)
		}
	} else if folder := strings.TrimSpace(payload.FolderOverride); folder != "" {
		cfg.CompanyFolderOverrides["default"] = folder
		if s.deps.Store != nil {
			if companies, err := s.deps.Store.ListCompanyStates(r.Context()); err == nil && len(companies) == 1 {
				cfg.CompanyFolderOverrides[companies[0].IdentityHash] = folder
				_ = s.deps.Store.UpdateCompanyFolderOverride(r.Context(), companies[0].IdentityHash, folder)
			}
		}
	}

	if err := cfg.Validate(); err != nil {
		writeJSONError(w, http.StatusUnprocessableEntity, "INVALID_CONFIG", err.Error())
		return
	}
	if err := s.deps.SaveConfig(cfg); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "SAVE_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "saved",
		"config": cfg,
	})
}

func (s *Server) handleAPIVerifyFolder(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Folder string `json:"folder"`
	}
	if err := decodeRequestBodyOrForm(r, &payload, func(form url.Values) {
		payload.Folder = form.Get("folder")
	}); err != nil {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	cfg := s.getConfig()
	res, err := backup.ValidateCompanyFolder(payload.Folder, backup.DefaultMaxBackupFiles, cfg.MaxBackupBytes)
	if err != nil {
		writeJSONError(w, http.StatusUnprocessableEntity, "INVALID_TALLY_FOLDER", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "valid",
		"sanity": res,
	})
}

func (s *Server) handleAPISync(w http.ResponseWriter, r *http.Request) {
	if s.deps.TriggerSync == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "SYNC_UNAVAILABLE", "sync trigger not wired")
		return
	}
	res, err := s.deps.TriggerSync(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "SYNC_FAILED", store.RedactPII(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "result": res})
}

func (s *Server) handleAPIPause(w http.ResponseWriter, r *http.Request) {
	if s.deps.PauseSync == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "PAUSE_UNAVAILABLE", "pause sync not wired")
		return
	}
	var payload struct {
		Minutes int `json:"minutes"`
	}
	_ = decodeRequestBodyOrForm(r, &payload, func(form url.Values) {
		payload.Minutes, _ = strconv.Atoi(form.Get("minutes"))
	})
	if payload.Minutes <= 0 {
		payload.Minutes = 60
	}
	if payload.Minutes > 1440 {
		payload.Minutes = 1440
	}
	until := s.deps.PauseSync(time.Duration(payload.Minutes) * time.Minute)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":             "paused",
		"paused":             true,
		"minutes":            payload.Minutes,
		"paused_until":       until.UTC().Format(time.RFC3339),
		"paused_until_local": until.Local().Format("15:04"),
	})
}

func (s *Server) handleAPIResume(w http.ResponseWriter, _ *http.Request) {
	if s.deps.ResumeSync == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "RESUME_UNAVAILABLE", "resume sync not wired")
		return
	}
	s.deps.ResumeSync()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "resumed",
		"paused": false,
	})
}

func (s *Server) handleAPIReconcile(w http.ResponseWriter, r *http.Request) {
	if s.deps.TriggerReconcile == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "RECONCILE_UNAVAILABLE", "reconcile trigger not wired")
		return
	}
	res, err := s.deps.TriggerReconcile(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "RECONCILE_FAILED", store.RedactPII(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "result": res})
}

func (s *Server) handleAPIBackup(w http.ResponseWriter, r *http.Request) {
	if s.deps.TriggerBackup == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "BACKUP_UNAVAILABLE", "backup trigger not wired")
		return
	}
	var payload struct {
		CompanyGUID    string `json:"company_guid"`
		FolderOverride string `json:"folder_override"`
		RecoveryKey    string `json:"recovery_key"`
	}
	_ = decodeRequestBodyOrForm(r, &payload, func(form url.Values) {
		payload.CompanyGUID = form.Get("company_guid")
		payload.FolderOverride = form.Get("folder_override")
		payload.RecoveryKey = form.Get("recovery_key")
	})

	res, err := s.deps.TriggerBackup(r.Context(), payload.CompanyGUID, payload.FolderOverride, payload.RecoveryKey)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "BACKUP_FAILED", store.RedactPII(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "backup": res})
}

func (s *Server) handleAPIRestore(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		BackupUUID     string `json:"backup_uuid"`
		FilePath       string `json:"file_path"`
		RecoveryKey    string `json:"recovery_key"`
		DestRoot       string `json:"dest_root"`
		ExpectedSHA256 string `json:"expected_sha256"`
	}
	if err := decodeRequestBodyOrForm(r, &payload, func(form url.Values) {
		payload.BackupUUID = form.Get("backup_uuid")
		payload.FilePath = form.Get("file_path")
		payload.RecoveryKey = form.Get("recovery_key")
		payload.DestRoot = form.Get("dest_root")
		payload.ExpectedSHA256 = form.Get("expected_sha256")
	}); err != nil {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}

	key := strings.TrimSpace(payload.RecoveryKey)
	if key == "" {
		if creds, err := s.getCredentials(); err == nil && creds.RecoveryKey != "" {
			key = creds.RecoveryKey
		}
	}
	if key == "" {
		writeJSONError(w, http.StatusBadRequest, "RECOVERY_KEY_REQUIRED", "recovery_key is required when no local DPAPI recovery key is stored")
		return
	}
	destRoot := strings.TrimSpace(payload.DestRoot)
	if destRoot == "" {
		writeJSONError(w, http.StatusBadRequest, "DEST_ROOT_REQUIRED", "dest_root is required")
		return
	}

	var (
		res *backup.RestoreResult
		err error
	)
	if strings.TrimSpace(payload.FilePath) != "" {
		res, err = s.deps.RestoreLocal(r.Context(), backup.RestoreOptions{
			OTBAKPath:                strings.TrimSpace(payload.FilePath),
			RecoveryKey:              key,
			ExpectedCiphertextSHA256: strings.TrimSpace(payload.ExpectedSHA256),
			DestRoot:                 destRoot,
		})
	} else if strings.TrimSpace(payload.BackupUUID) != "" {
		if s.deps.RestoreCloud != nil {
			res, err = s.deps.RestoreCloud(r.Context(), strings.TrimSpace(payload.BackupUUID), key, destRoot)
		} else if s.deps.CloudClient != nil && s.deps.CloudClient() != nil {
			res, err = backup.RestoreFromCloud(r.Context(), s.deps.CloudClient(), nil, strings.TrimSpace(payload.BackupUUID), key, destRoot, backup.DefaultRestoreCompanyStart)
		} else {
			writeJSONError(w, http.StatusServiceUnavailable, "CLOUD_RESTORE_UNAVAILABLE", "cloud restore client not configured")
			return
		}
	} else {
		writeJSONError(w, http.StatusBadRequest, "SOURCE_REQUIRED", "provide either file_path or backup_uuid")
		return
	}

	if err != nil {
		writeJSONError(w, http.StatusUnprocessableEntity, "RESTORE_FAILED", store.RedactPII(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "restored",
		"result": res,
		"next_steps": fmt.Sprintf(
			"Restored safely to folder %s (live data untouched). Open Tally -> Alt+F3 -> Select Company %s to inspect.",
			res.RestoredCompanyNumber, res.RestoredCompanyNumber,
		),
	})
}

// ParseServerCodeBundle parses fallback "https://example.com|V7KM-4Q9P" pairing strings.
func ParseServerCodeBundle(raw string) (serverURL, code string, ok bool) {
	parts := strings.SplitN(strings.TrimSpace(raw), "|", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	s := strings.TrimRight(strings.TrimSpace(parts[0]), "/")
	c := strings.ToUpper(strings.TrimSpace(parts[1]))
	if s == "" || c == "" {
		return "", "", false
	}
	return s, c, true
}

func (s *Server) getConfig() config.AgentConfig {
	if s.deps.GetConfig != nil {
		return s.deps.GetConfig()
	}
	return config.DefaultAgentConfig()
}

func (s *Server) getCredentials() (config.Credentials, error) {
	if s.deps.GetCredentials != nil {
		return s.deps.GetCredentials()
	}
	return config.Credentials{}, config.ErrCredentialsNotFound
}

func (s *Server) pausedUntil() time.Time {
	if s.deps.PausedUntil != nil {
		return s.deps.PausedUntil()
	}
	return time.Time{}
}

func (s *Server) getTallyClientForPort(host string, port int, isPrimary bool, cfg config.AgentConfig) *tally.Client {
	if s.deps.TallyClientForPort != nil {
		if tc := s.deps.TallyClientForPort(host, port); tc != nil {
			return tc
		}
	}
	if isPrimary && s.deps.TallyClient != nil {
		if tc := s.deps.TallyClient(); tc != nil {
			return tc
		}
	}
	if strings.TrimSpace(host) == "" {
		host = cfg.TallyHost
	}
	if port <= 0 {
		port = cfg.TallyPort
	}
	tcCfg := tally.DefaultClientConfig()
	tcCfg.Host = host
	tcCfg.Port = port
	tcCfg.PingTimeout = 1500 * time.Millisecond
	tcCfg.LightReadTimeout = 5 * time.Second
	return tally.NewClient(tcCfg)
}

func (s *Server) renderHTML(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := s.templates.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

func decodeRequestBodyOrForm(r *http.Request, dst any, fromForm func(url.Values)) error {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "application/x-www-form-urlencoded") || strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseForm(); err != nil {
			return err
		}
		fromForm(r.Form)
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{
		"error":   code,
		"message": message,
	})
}
