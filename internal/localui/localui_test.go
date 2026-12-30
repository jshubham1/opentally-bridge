package localui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opentally/opentally-bridge/internal/backup"
	"github.com/opentally/opentally-bridge/internal/cloud"
	"github.com/opentally/opentally-bridge/internal/config"
	"github.com/opentally/opentally-bridge/internal/store"
	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/mocktally"
)

func TestHostOriginDNSRebindingAndCSRFProtection(t *testing.T) {
	var pairCalls atomic.Int32
	srv, err := NewServer(Dependencies{
		Port: 19450,
		GetConfig: func() config.AgentConfig {
			return config.DefaultAgentConfig()
		},
		PairAction: func(_ context.Context, serverURL, code, _ string) (*cloud.PairResponse, error) {
			pairCalls.Add(1)
			return &cloud.PairResponse{AgentID: 42, DeviceToken: "tok", HMACSecret: "sec"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. DNS rebinding / bad Host headers MUST return 403!
	badHosts := []string{
		"evil.com:19450",
		"127.0.0.1.evil.com:19450",
		"192.168.1.50:19450",
		"localhost:8080",
		"127.0.0.1",
	}
	for _, host := range badHosts {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("Host %q expected 403, got %d", host, rec.Code)
		}
	}

	// 2. Cross-origin (and null) Origin header MUST return 403 even with valid Host!
	badOrigins := []string{
		"null",
		"https://evil.example",
		"http://attacker.local:19450",
		"https://127.0.0.1:19450",
		"http://localhost:9000",
	}
	for _, origin := range badOrigins {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19450/api/config", nil)
		req.Host = "127.0.0.1:19450"
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("Origin %q expected 403, got %d", origin, rec.Code)
		}
	}

	// 3. POST without CSRF token -> 403!
	reqNoCSRF := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19450/api/pair", strings.NewReader(`{"server_url":"https://cloud.example","pairing_code":"V7KM-4Q9P"}`))
	reqNoCSRF.Host = "127.0.0.1:19450"
	reqNoCSRF.Header.Set("Content-Type", "application/json")
	reqNoCSRF.Header.Set("Origin", "http://127.0.0.1:19450")
	recNoCSRF := httptest.NewRecorder()
	h.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("POST without CSRF expected 403, got %d", recNoCSRF.Code)
	}

	// 4. POST with wrong CSRF token -> 403!
	reqBadCSRF := httptest.NewRequest(http.MethodPost, "http://localhost:19450/api/pair", strings.NewReader(`{"server_url":"https://cloud.example","pairing_code":"V7KM-4Q9P"}`))
	reqBadCSRF.Host = "localhost:19450"
	reqBadCSRF.Header.Set("Content-Type", "application/json")
	reqBadCSRF.Header.Set("Origin", "http://localhost:19450")
	reqBadCSRF.Header.Set("X-CSRF-Token", "deadbeef")
	recBadCSRF := httptest.NewRecorder()
	h.ServeHTTP(recBadCSRF, reqBadCSRF)
	if recBadCSRF.Code != http.StatusForbidden {
		t.Fatalf("POST with wrong CSRF expected 403, got %d", recBadCSRF.Code)
	}

	if pairCalls.Load() != 0 {
		t.Fatalf("rejected requests must never invoke PairAction, got %d calls", pairCalls.Load())
	}
}

func TestPairGetPrefillNeverAutoPairsAndPostSucceeds(t *testing.T) {
	var pairCalls atomic.Int32
	var gotServer, gotCode string

	srv, err := NewServer(Dependencies{
		Port: 19450,
		GetConfig: func() config.AgentConfig {
			return config.DefaultAgentConfig()
		},
		PairAction: func(_ context.Context, serverURL, code, _ string) (*cloud.PairResponse, error) {
			pairCalls.Add(1)
			gotServer = serverURL
			gotCode = code
			return &cloud.PairResponse{AgentID: 77, DeviceToken: "dev-tok", HMACSecret: "hmac-sec"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// GET /pair?server=...&code=V7KM-4Q9P pre-fills HTML and NEVER auto-pairs!
	getReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19450/pair?server=https%3A%2F%2Fcloud.example.com&code=V7KM-4Q9P", nil)
	getReq.Host = "127.0.0.1:19450"
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /pair expected 200, got %d", getRec.Code)
	}
	body := getRec.Body.String()
	if !strings.Contains(body, "https://cloud.example.com") || !strings.Contains(body, "V7KM-4Q9P") {
		t.Fatalf("GET /pair did not pre-fill server and code into HTML")
	}
	if !strings.Contains(body, srv.CSRFToken()) {
		t.Fatalf("GET /pair missing embedded CSRF nonce")
	}
	if pairCalls.Load() != 0 {
		t.Fatalf("GET /pair MUST NEVER auto-pair, got %d calls", pairCalls.Load())
	}

	// POST /api/pair with valid CSRF and fallback server|code paste bundle succeeds!
	form := url.Values{}
	form.Set("csrf_token", srv.CSRFToken())
	form.Set("paste_bundle", "https://cloud.example.com/|V7KM-4Q9P")
	postReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19450/api/pair", strings.NewReader(form.Encode()))
	postReq.Host = "127.0.0.1:19450"
	postReq.Header.Set("Origin", "http://127.0.0.1:19450")
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST /api/pair expected 200, got %d: %s", postRec.Code, postRec.Body.String())
	}
	if pairCalls.Load() != 1 || gotServer != "https://cloud.example.com" || gotCode != "V7KM-4Q9P" {
		t.Fatalf("unexpected PairAction invocation: calls=%d server=%q code=%q", pairCalls.Load(), gotServer, gotCode)
	}
}

func TestFourPointDiagnosticsAndPortCollisionAltScan(t *testing.T) {
	mt := mocktally.New()
	defer mt.Close()

	cloudSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer cloudSrv.Close()

	t.Run("all 4 points healthy when cloud and Tally are up", func(t *testing.T) {
		cfg := config.DefaultAgentConfig()
		cfg.ServerURL = cloudSrv.URL
		cfg.TallyHost = mt.Host
		cfg.TallyPort = mt.Port

		srv, err := NewServer(Dependencies{
			Port: 19450,
			GetConfig: func() config.AgentConfig { return cfg },
			GetCredentials: func() (config.Credentials, error) {
				return config.Credentials{AgentID: 5, DeviceToken: "tok", HMACSecret: "sec"}, nil
			},
			TallyClient:     func() *tally.Client { return mt.NewClient(0) },
			CloudPingClient: cloudSrv.Client(),
		})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19450/api/diagnostics", nil)
		req.Host = "127.0.0.1:19450"
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		var diag DiagnosticsReport
		if err := json.Unmarshal(rec.Body.Bytes(), &diag); err != nil {
			t.Fatal(err)
		}
		if diag.OverallStatus != "ok" || len(diag.Checks) != 4 {
			t.Fatalf("expected 4 ok checks, got overall=%s checks=%+v", diag.OverallStatus, diag.Checks)
		}
		if len(diag.LoadedCompanies) != 1 || diag.LoadedCompanies[0].CompanyNumber != "100001" {
			t.Fatalf("expected loaded company 100001, got %+v", diag.LoadedCompanies)
		}
	})

	t.Run("detects port collision, scans alternate Tally port, and surfaces F1 guide", func(t *testing.T) {
		// Non-Tally service colliding on configured port.
		collider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("SonarQube HTTP Service"))
		}))
		defer collider.Close()
		cu, _ := url.Parse(collider.URL)
		colPort := 0
		_, _ = json.Marshal(cu.Port())
		for _, ch := range cu.Port() {
			colPort = colPort*10 + int(ch-'0')
		}

		cfg := config.DefaultAgentConfig()
		cfg.ServerURL = cloudSrv.URL
		cfg.TallyHost = "127.0.0.1"
		cfg.TallyPort = colPort

		srv, err := NewServer(Dependencies{
			Port:            19450,
			GetConfig:       func() config.AgentConfig { return cfg },
			AltPorts:        []int{mt.Port}, // Simulates alternate port 9001/9999 scan finding real Tally!
			CloudPingClient: cloudSrv.Client(),
		})
		if err != nil {
			t.Fatal(err)
		}

		diag := srv.RunDiagnostics(context.Background())
		var portCheck *DiagnosticCheck
		for i := range diag.Checks {
			if diag.Checks[i].Key == "tally_port" {
				portCheck = &diag.Checks[i]
			}
		}
		if portCheck == nil || portCheck.Status != "error" {
			t.Fatalf("expected error tally_port check, got %+v", portCheck)
		}
		if !strings.Contains(strings.ToLower(portCheck.Detail), "collision") {
			t.Fatalf("expected collision detail, got %q", portCheck.Detail)
		}
		if len(portCheck.DetectedAltPorts) != 1 || portCheck.DetectedAltPorts[0] != mt.Port {
			t.Fatalf("expected alt port %d detected, got %v", mt.Port, portCheck.DetectedAltPorts)
		}
		if !strings.Contains(portCheck.Guide, "F1") {
			t.Fatalf("expected F1 connectivity guide, got %q", portCheck.Guide)
		}
	})
}

func TestDiagnosticBundleRedactsAllPIIAndSecrets(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Seed company state with GSTIN & name, plus diagnostic log containing PII/secrets/XML.
	if err := st.UpsertCompanyState(ctx, store.CompanyState{
		IdentityHash:       "id-pii-test",
		TallyCompanyID:     99,
		CompanyGUID:        "guid-99",
		CompanyNumber:      "100001",
		CompanyName:        "Secret Private Traders LLP",
		GSTIN:              "08AABCS1429B1ZU",
		BooksFrom:          "20260401",
		LastMasterAlterID:  12,
		LastVoucherAlterID: 345,
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.AppendDiagnostic(ctx, "error", "outbox", "WRITE_ERR",
		"Bearer super-secret-bearer-token-99999 failed for 08AABCS1429B1ZU email=owner@example.com phone=9829012345 code V7KM-4Q9P <VOUCHER>secret-amount-99999</VOUCHER>",
		map[string]string{
			"party_name": "Confidential Buyer",
			"gstin":      "08AABCS1429B1ZU",
			"hmac":       "super-secret-hmac-key",
			"safe_code":  "ERR_42",
		},
	)

	recoveryKey, _ := backup.GenerateRecoveryKey()
	fp := backup.ComputeKeyFingerprint(recoveryKey)

	cfg := config.DefaultAgentConfig()
	cfg.ServerURL = "https://cloud.example.com"
	cfg.TallyPort = 1 // Unreachable quick fail

	srv, err := NewServer(Dependencies{
		Port:      19450,
		Store:     st,
		GetConfig: func() config.AgentConfig { return cfg },
		GetCredentials: func() (config.Credentials, error) {
			return config.Credentials{
				AgentID:                15,
				DeviceToken:            "MY-TOP-SECRET-DEVICE-TOKEN-XYZ",
				HMACSecret:             "MY-TOP-SECRET-HMAC-KEY-XYZ",
				RecoveryKey:            recoveryKey,
				RecoveryKeyFingerprint: fp,
			}, nil
		},
		AltPorts: []int{},
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19450/api/diagnostics/bundle", nil)
	req.Host = "127.0.0.1:19450"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	rawJSON := rec.Body.String()
	forbidden := []string{
		"MY-TOP-SECRET-DEVICE-TOKEN-XYZ",
		"MY-TOP-SECRET-HMAC-KEY-XYZ",
		recoveryKey,
		"super-secret-bearer-token-99999",
		"super-secret-hmac-key",
		"08AABCS1429B1ZU",
		"owner@example.com",
		"9829012345",
		"V7KM-4Q9P",
		"Confidential Buyer",
		"Secret Private Traders LLP",
		"secret-amount-99999",
	}
	for _, secret := range forbidden {
		if strings.Contains(rawJSON, secret) {
			t.Fatalf("diagnostic bundle leaked forbidden PII/secret %q!\nBundle:\n%s", secret, rawJSON)
		}
	}
	// Non-secret fingerprint & numeric watermark MUST be preserved for support!
	if !strings.Contains(rawJSON, fp) || !strings.Contains(rawJSON, `"last_voucher_alter_id": 345`) {
		t.Fatalf("diagnostic bundle missing expected non-PII diagnostics:\n%s", rawJSON)
	}
}

func TestPowerConfigVerifyFolderAndRestoreAPI(t *testing.T) {
	ctx := context.Background()
	dataRoot := filepath.Join(t.TempDir(), "TallyData")
	companyDir := filepath.Join(dataRoot, "100001")
	_ = os.MkdirAll(companyDir, 0o755)
	_ = os.WriteFile(filepath.Join(companyDir, "Company.1800"), bytes.Repeat([]byte("C"), 4096), 0o644)
	_ = os.WriteFile(filepath.Join(companyDir, "TranMgr.1800"), bytes.Repeat([]byte("T"), 4096), 0o644)

	key, _ := backup.GenerateRecoveryKey()
	otbakPath := filepath.Join(t.TempDir(), "test.otbak")
	eng := backup.NewEngine(nil, nil, nil)
	if _, err := eng.RunBackup(ctx, backup.RunRequest{
		CompanyGUID:        "g1",
		CompanyNumber:      "100001",
		CompanyName:        "Demo Co",
		UserFolderOverride: companyDir,
		RecoveryKey:        key,
		StagingRoot:        filepath.Join(t.TempDir(), "staging"),
		SkipUpload:         true,
		LocalOutputPath:    otbakPath,
	}); err != nil {
		t.Fatal(err)
	}

	activeCfg := config.DefaultAgentConfig()
	srv, err := NewServer(Dependencies{
		Port:       19450,
		GetConfig:  func() config.AgentConfig { return activeCfg },
		SaveConfig: func(c config.AgentConfig) error { activeCfg = c; return nil },
		GetCredentials: func() (config.Credentials, error) {
			return config.Credentials{
				RecoveryKey:            key,
				RecoveryKeyFingerprint: backup.ComputeKeyFingerprint(key),
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify Folder endpoint
	vfReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19450/api/verify-folder", strings.NewReader(`{"folder":`+jsonQuote(companyDir)+`}`))
	vfReq.Host = "127.0.0.1:19450"
	vfReq.Header.Set("Origin", "http://127.0.0.1:19450")
	vfReq.Header.Set("Content-Type", "application/json")
	vfReq.Header.Set("X-CSRF-Token", srv.CSRFToken())
	vfRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(vfRec, vfReq)
	if vfRec.Code != http.StatusOK || !strings.Contains(vfRec.Body.String(), `"status":"valid"`) {
		t.Fatalf("verify-folder failed: %d %s", vfRec.Code, vfRec.Body.String())
	}

	// Side-by-Side Restore endpoint (uses DPAPI-stored RecoveryKey automatically when left blank!)
	restoreBody, _ := json.Marshal(map[string]string{
		"file_path": otbakPath,
		"dest_root": dataRoot,
	})
	rstReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19450/api/restore", bytes.NewReader(restoreBody))
	rstReq.Host = "127.0.0.1:19450"
	rstReq.Header.Set("Origin", "http://127.0.0.1:19450")
	rstReq.Header.Set("Content-Type", "application/json")
	rstReq.Header.Set("X-CSRF-Token", srv.CSRFToken())
	rstRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rstRec, rstReq)
	if rstRec.Code != http.StatusOK || !strings.Contains(rstRec.Body.String(), `"restored_company_number":"900001"`) {
		t.Fatalf("restore API failed: %d %s", rstRec.Code, rstRec.Body.String())
	}

	// Verify POST /api/config saves folder_override even when company_identity_hash is empty ("default" fallback)!
	cfgBody, _ := json.Marshal(map[string]any{
		"tally_host":            "127.0.0.1",
		"tally_port":            9000,
		"poll_interval_seconds": 15,
		"folder_override":       companyDir,
	})
	cfgReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19450/api/config", bytes.NewReader(cfgBody))
	cfgReq.Host = "127.0.0.1:19450"
	cfgReq.Header.Set("Origin", "http://127.0.0.1:19450")
	cfgReq.Header.Set("Content-Type", "application/json")
	cfgReq.Header.Set("X-CSRF-Token", srv.CSRFToken())
	cfgRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cfgRec, cfgReq)
	if cfgRec.Code != http.StatusOK || activeCfg.CompanyFolderOverrides["default"] != companyDir {
		t.Fatalf("expected default folder_override saved, got code=%d overrides=%+v", cfgRec.Code, activeCfg.CompanyFolderOverrides)
	}
}

func TestRecoveryCardGetNeverMutatesAndPostRequiresCSRF(t *testing.T) {
	var stored config.Credentials
	var saveCount atomic.Int32

	srv, err := NewServer(Dependencies{
		Port:            19450,
		GetConfig:       func() config.AgentConfig { return config.DefaultAgentConfig() },
		GetCredentials:  func() (config.Credentials, error) { return stored, nil },
		SaveCredentials: func(c config.Credentials) error { saveCount.Add(1); stored = c; return nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	// GET /recovery-card?generate=1 MUST NOT mutate credentials!
	getReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19450/recovery-card?generate=1", nil)
	getReq.Host = "127.0.0.1:19450"
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 form page, got %d", getRec.Code)
	}
	if got := getRec.Header().Get("Referrer-Policy"); got != "same-origin" {
		t.Fatalf("expected Referrer-Policy: same-origin, got %q", got)
	}
	if saveCount.Load() != 0 || stored.RecoveryKey != "" {
		t.Fatalf("GET /recovery-card?generate=1 MUST NEVER generate/save a key! saves=%d", saveCount.Load())
	}
	body := getRec.Body.String()
	if !strings.Contains(body, `action="/api/recovery-key/generate"`) || !strings.Contains(body, `name="csrf_token"`) {
		t.Fatal("expected progressive-enhancement CSRF-protected POST form on /recovery-card when no key exists")
	}
	if !strings.Contains(body, "fetch('/api/recovery-key/generate'") || !strings.Contains(body, "'X-CSRF-Token'") || !strings.Contains(body, "window.location.reload()") {
		t.Fatal("expected same-origin JS fetch + reload handler on /recovery-card when no key exists")
	}

	// POST /api/recovery-key/generate without CSRF -> 403!
	noCSRF := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19450/api/recovery-key/generate", nil)
	noCSRF.Host = "127.0.0.1:19450"
	noCSRF.Header.Set("Origin", "http://127.0.0.1:19450")
	noCSRFRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(noCSRFRec, noCSRF)
	if noCSRFRec.Code != http.StatusForbidden || saveCount.Load() != 0 {
		t.Fatalf("expected 403 without CSRF, got %d saves=%d", noCSRFRec.Code, saveCount.Load())
	}

	// POST /api/recovery-key/generate WITH valid CSRF (same-origin JS fetch flow) -> 200 and persists key!
	okPost := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19450/api/recovery-key/generate", nil)
	okPost.Host = "127.0.0.1:19450"
	okPost.Header.Set("Origin", "http://127.0.0.1:19450")
	okPost.Header.Set("X-CSRF-Token", srv.CSRFToken())
	okRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(okRec, okPost)
	if okRec.Code != http.StatusOK || saveCount.Load() != 1 || stored.RecoveryKey == "" || len(stored.RecoveryKeyFingerprint) != 16 {
		t.Fatalf("expected key generated on CSRF POST, got code=%d saves=%d creds=%+v", okRec.Code, saveCount.Load(), stored)
	}

	// Subsequent GET /recovery-card (after window.location.reload()) renders the printable Emergency Recovery Card!
	cardReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19450/recovery-card", nil)
	cardReq.Host = "127.0.0.1:19450"
	cardRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cardRec, cardReq)
	if cardRec.Code != http.StatusOK {
		t.Fatalf("expected 200 printable recovery card, got %d", cardRec.Code)
	}
	if !strings.Contains(cardRec.Body.String(), stored.RecoveryKey) || !strings.Contains(cardRec.Body.String(), stored.RecoveryKeyFingerprint) {
		t.Fatalf("expected printable recovery card to contain generated key and fingerprint")
	}
}

func TestReferrerPolicySameOriginAndRecoveryCardFormFallback(t *testing.T) {
	var stored config.Credentials
	var saveCount atomic.Int32

	srv, err := NewServer(Dependencies{
		Port:            19450,
		GetConfig:       func() config.AgentConfig { return config.DefaultAgentConfig() },
		GetCredentials:  func() (config.Credentials, error) { return stored, nil },
		SaveCredentials: func(c config.Credentials) error { saveCount.Add(1); stored = c; return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// All Local UI routes must emit Referrer-Policy: same-origin so Chromium sends real loopback Origin on native form POSTs.
	for _, path := range []string{"/pair", "/recovery-card", "/api/config"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19450"+path, nil)
		req.Host = "127.0.0.1:19450"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Referrer-Policy"); got != "same-origin" {
			t.Fatalf("GET %s expected Referrer-Policy: same-origin, got %q", path, got)
		}
	}

	// Progressive-enhancement HTML <form method="post"> fallback with same-origin Origin + form csrf_token redirects 303 to /recovery-card.
	form := url.Values{}
	form.Set("csrf_token", srv.CSRFToken())
	formReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19450/api/recovery-key/generate", strings.NewReader(form.Encode()))
	formReq.Host = "127.0.0.1:19450"
	formReq.Header.Set("Origin", "http://127.0.0.1:19450")
	formReq.Header.Set("Accept", "text/html,application/xhtml+xml")
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formRec := httptest.NewRecorder()
	h.ServeHTTP(formRec, formReq)
	if formRec.Code != http.StatusSeeOther || formRec.Header().Get("Location") != "/recovery-card" {
		t.Fatalf("expected 303 redirect to /recovery-card on form POST, got %d location=%q body=%s", formRec.Code, formRec.Header().Get("Location"), formRec.Body.String())
	}
	if saveCount.Load() != 1 || stored.RecoveryKey == "" {
		t.Fatalf("expected recovery key saved via form fallback, saves=%d key=%q", saveCount.Load(), stored.RecoveryKey)
	}
}

func TestCheckCloudHTTPSProbesUpAndFallsBackToRoot(t *testing.T) {
	if cloudProbeTimeout != 8*time.Second {
		t.Fatalf("expected cloudProbeTimeout to be 8s, got %v", cloudProbeTimeout)
	}

	t.Run("probes /up first and skips / when /up returns 200", func(t *testing.T) {
		var mu sync.Mutex
		var paths []string

		cloudSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.Method+" "+r.URL.Path)
			mu.Unlock()
			if r.URL.Path == "/up" {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer cloudSrv.Close()

		srv, err := NewServer(Dependencies{
			Port:            19450,
			GetConfig:       func() config.AgentConfig { return config.DefaultAgentConfig() },
			CloudPingClient: cloudSrv.Client(),
		})
		if err != nil {
			t.Fatal(err)
		}

		check := srv.checkCloudHTTPS(context.Background(), cloudSrv.URL+"/", true)
		if check.Status != "ok" || !strings.Contains(check.Detail, "HTTP 200") {
			t.Fatalf("expected ok HTTP 200 via /up, got %+v", check)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(paths) != 1 || paths[0] != "HEAD /up" {
			t.Fatalf("expected single HEAD /up probe, got %v", paths)
		}
	})

	t.Run("falls back to / when /up returns 404", func(t *testing.T) {
		var mu sync.Mutex
		var paths []string

		cloudSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.Method+" "+r.URL.Path)
			mu.Unlock()
			if r.URL.Path == "/up" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer cloudSrv.Close()

		srv, err := NewServer(Dependencies{
			Port:            19450,
			GetConfig:       func() config.AgentConfig { return config.DefaultAgentConfig() },
			CloudPingClient: cloudSrv.Client(),
		})
		if err != nil {
			t.Fatal(err)
		}

		check := srv.checkCloudHTTPS(context.Background(), cloudSrv.URL, true)
		if check.Status != "ok" || !strings.Contains(check.Detail, "HTTP 200") {
			t.Fatalf("expected ok HTTP 200 via fallback /, got %+v", check)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(paths) != 2 || paths[0] != "HEAD /up" || paths[1] != "HEAD /" {
			t.Fatalf("expected [HEAD /up, HEAD /], got %v", paths)
		}
	})

	t.Run("falls back to / when /up returns non-2xx status", func(t *testing.T) {
		var mu sync.Mutex
		var paths []string

		cloudSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.Method+" "+r.URL.Path)
			mu.Unlock()
			if r.URL.Path == "/up" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer cloudSrv.Close()

		srv, err := NewServer(Dependencies{
			Port:            19450,
			GetConfig:       func() config.AgentConfig { return config.DefaultAgentConfig() },
			CloudPingClient: cloudSrv.Client(),
		})
		if err != nil {
			t.Fatal(err)
		}

		check := srv.checkCloudHTTPS(context.Background(), cloudSrv.URL, true)
		if check.Status != "ok" || !strings.Contains(check.Detail, "HTTP 200") {
			t.Fatalf("expected ok HTTP 200 via fallback / after 405, got %+v", check)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(paths) != 2 || paths[0] != "HEAD /up" || paths[1] != "HEAD /" {
			t.Fatalf("expected [HEAD /up, HEAD /], got %v", paths)
		}
	})
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestDualTallyDiagnosticsPauseResumeAndConfigAPI(t *testing.T) {
	mtPakka := mocktally.New()
	defer mtPakka.Close()
	mtPakka.SetCompany("Pakka Traders Pvt Ltd", "100001", "guid-pakka-1")

	mtKaccha := mocktally.New()
	defer mtKaccha.Close()
	mtKaccha.SetCompany("Kaccha Estimate Books", "100002", "guid-kaccha-2")

	cloudSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer cloudSrv.Close()

	cfg := config.DefaultAgentConfig()
	cfg.ServerURL = cloudSrv.URL
	cfg.TallyHost = mtPakka.Host
	cfg.TallyPort = mtPakka.Port
	cfg.TallyInstances = []config.TallyInstanceConfig{
		{Label: "Pakka Tally", Host: mtPakka.Host, Port: mtPakka.Port, Enabled: true},
		{Label: "Kaccha Tally", Host: mtKaccha.Host, Port: mtKaccha.Port, Enabled: true},
	}
	cfg.ExcludedCompanies = []string{mtKaccha.Company.IdentityHash}

	var pausedUntil time.Time
	srv, err := NewServer(Dependencies{
		Port:       19450,
		GetConfig:  func() config.AgentConfig { return cfg },
		SaveConfig: func(c config.AgentConfig) error { cfg = c; return nil },
		GetCredentials: func() (config.Credentials, error) {
			return config.Credentials{AgentID: 12, DeviceToken: "tok", HMACSecret: "sec"}, nil
		},
		TallyClientForPort: func(_ string, port int) *tally.Client {
			if port == mtKaccha.Port {
				return mtKaccha.NewClient(0)
			}
			return mtPakka.NewClient(0)
		},
		PauseSync: func(d time.Duration) time.Time {
			pausedUntil = time.Now().Add(d)
			return pausedUntil
		},
		ResumeSync: func() {
			pausedUntil = time.Time{}
		},
		PausedUntil: func() time.Time {
			return pausedUntil
		},
		CloudPingClient: cloudSrv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Diagnostics reports BOTH instances and BOTH loaded companies with SourcePort & Excluded flags.
	diagReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19450/api/diagnostics", nil)
	diagReq.Host = "127.0.0.1:19450"
	diagRec := httptest.NewRecorder()
	h.ServeHTTP(diagRec, diagReq)
	if diagRec.Code != http.StatusOK {
		t.Fatalf("GET /api/diagnostics expected 200, got %d", diagRec.Code)
	}
	var diag DiagnosticsReport
	if err := json.Unmarshal(diagRec.Body.Bytes(), &diag); err != nil {
		t.Fatal(err)
	}
	if diag.OverallStatus != "ok" || len(diag.Instances) != 2 || len(diag.LoadedCompanies) != 2 {
		t.Fatalf("expected 2 online instances & 2 companies, got overall=%s instances=%d companies=%d", diag.OverallStatus, len(diag.Instances), len(diag.LoadedCompanies))
	}
	if diag.LoadedCompanies[0].SourcePort != mtPakka.Port || diag.LoadedCompanies[0].Excluded {
		t.Fatalf("unexpected Pakka company diagnostics: %+v", diag.LoadedCompanies[0])
	}
	if diag.LoadedCompanies[1].SourcePort != mtKaccha.Port || !diag.LoadedCompanies[1].Excluded {
		t.Fatalf("unexpected Kaccha company diagnostics: %+v", diag.LoadedCompanies[1])
	}

	// 2. Dashboard renders Dual-Tally controls, preset button, boot_grace_seconds, and pause button.
	dashReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19450/", nil)
	dashReq.Host = "127.0.0.1:19450"
	dashRec := httptest.NewRecorder()
	h.ServeHTTP(dashRec, dashReq)
	if dashRec.Code != http.StatusOK {
		t.Fatalf("GET / expected 200, got %d", dashRec.Code)
	}
	html := dashRec.Body.String()
	for _, want := range []string{"+ Add Second Tally (Port 9001 — Kaccha)", "Pause Sync (1 Hour)", "boot_grace_seconds", "Pakka Traders Pvt Ltd", "Kaccha Estimate Books", "Paused Locally"} {
		if !strings.Contains(html, want) {
			t.Fatalf("dashboard HTML missing %q", want)
		}
	}

	// 3. POST /api/pause and POST /api/resume work with CSRF protection.
	pauseReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19450/api/pause", strings.NewReader(`{"minutes":60}`))
	pauseReq.Host = "127.0.0.1:19450"
	pauseReq.Header.Set("Origin", "http://127.0.0.1:19450")
	pauseReq.Header.Set("Content-Type", "application/json")
	pauseReq.Header.Set("X-CSRF-Token", srv.CSRFToken())
	pauseRec := httptest.NewRecorder()
	h.ServeHTTP(pauseRec, pauseReq)
	if pauseRec.Code != http.StatusOK || pausedUntil.IsZero() {
		t.Fatalf("POST /api/pause failed: code=%d body=%s", pauseRec.Code, pauseRec.Body.String())
	}

	resumeReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19450/api/resume", strings.NewReader(`{}`))
	resumeReq.Host = "127.0.0.1:19450"
	resumeReq.Header.Set("Origin", "http://127.0.0.1:19450")
	resumeReq.Header.Set("Content-Type", "application/json")
	resumeReq.Header.Set("X-CSRF-Token", srv.CSRFToken())
	resumeRec := httptest.NewRecorder()
	h.ServeHTTP(resumeRec, resumeReq)
	if resumeRec.Code != http.StatusOK || !pausedUntil.IsZero() {
		t.Fatalf("POST /api/resume failed: code=%d body=%s", resumeRec.Code, resumeRec.Body.String())
	}

	// 4. POST /api/config persists BootGraceSeconds=0, TallyInstances, and ExcludedCompanies.
	savePayload, _ := json.Marshal(map[string]any{
		"poll_interval_seconds": 60,
		"boot_grace_seconds":    0,
		"tally_instances": []config.TallyInstanceConfig{
			{Label: "Pakka Tally", Host: "127.0.0.1", Port: 9000, Enabled: true},
			{Label: "Kaccha Tally", Host: "127.0.0.1", Port: 9001, Enabled: true},
		},
		"excluded_companies": []string{"hash-skip-1"},
	})
	saveReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19450/api/config", bytes.NewReader(savePayload))
	saveReq.Host = "127.0.0.1:19450"
	saveReq.Header.Set("Origin", "http://127.0.0.1:19450")
	saveReq.Header.Set("Content-Type", "application/json")
	saveReq.Header.Set("X-CSRF-Token", srv.CSRFToken())
	saveRec := httptest.NewRecorder()
	h.ServeHTTP(saveRec, saveReq)
	if saveRec.Code != http.StatusOK || cfg.BootGraceSeconds != 0 || len(cfg.TallyInstances) != 2 || len(cfg.ExcludedCompanies) != 1 {
		t.Fatalf("POST /api/config dual-Tally save failed: code=%d cfg=%+v body=%s", saveRec.Code, cfg, saveRec.Body.String())
	}
}
