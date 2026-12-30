package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/opentally/opentally-bridge/internal/backup"
	"github.com/opentally/opentally-bridge/internal/cloud"
	"github.com/opentally/opentally-bridge/internal/config"
	"github.com/opentally/opentally-bridge/internal/syncer"
	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
	"github.com/opentally/opentally-bridge/internal/tally/mocktally"
	"github.com/opentally/opentally-bridge/internal/tally/parsers"
	"github.com/opentally/opentally-bridge/internal/tray"
)

func TestCLIVersionAndEndToEndOnceCycle(t *testing.T) {
	ctx := context.Background()

	// 1. --version check
	var verOut, verErr bytes.Buffer
	if code := run(ctx, []string{"--version"}, &verOut, &verErr); code != 0 {
		t.Fatalf("--version exit %d: %s", code, verErr.String())
	}
	if !strings.Contains(verOut.String(), "opentally-bridge "+config.AgentVersion) {
		t.Fatalf("unexpected --version output: %q", verOut.String())
	}

	// 2. Seed Mock Tally + real local Tally data directory
	mt := mocktally.New()
	defer mt.Close()

	dataRoot := filepath.Join(t.TempDir(), "TallyData")
	companyDir := filepath.Join(dataRoot, "100001")
	if err := os.MkdirAll(companyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	origCompanyFile := bytes.Repeat([]byte("COMP1800"), 512)
	if err := os.WriteFile(filepath.Join(companyDir, "Company.1800"), origCompanyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(companyDir, "TranMgr.1800"), bytes.Repeat([]byte("TRAN1800"), 1024), 0o644); err != nil {
		t.Fatal(err)
	}
	mt.Company.Directory = companyDir

	// 3. Spin up a strict Wire Protocol v1.1 Mock Cloud Server
	const issuedToken = "e2e-device-token-abc"
	const issuedSecret = "e2e-hmac-secret-xyz"

	var (
		mu              sync.Mutex
		gotHeartbeat    int
		gotMasters      int
		gotVouchers     int
		gotBalances     int
		gotReports      int
		gotOutboxAck    cloud.OutboxAckRequest
		outboxLeased    bool
		backupChunks    = make(map[int][]byte)
		backupCompleted bool
		backupVerifiedSHA string
	)

	receiptPayload, _ := json.Marshal(envelopes.VoucherWriteRequest{
		CompanyName:     mt.Company.Name,
		EntityType:      envelopes.VoucherReceipt,
		RemoteID:        "ot-e2e-rcpt-001",
		GUID:            "ot-e2e-rcpt-001",
		Date:            "20260620",
		VoucherTypeName: "Receipt",
		IsOptional:      true,
		PartyLedgerName: "Apex Interior Works",
		Narration:       "E2E test receipt",
		LedgerEntries: []envelopes.VoucherLedgerLeg{
			{LedgerName: "Apex Interior Works", IsPartyLedger: true, IsDeemedPositive: false, AmountPaise: 250000},
			{LedgerName: "Primary Bank Current A/c", IsPartyLedger: false, IsDeemedPositive: true, AmountPaise: -250000},
		},
	})

	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)

		if r.URL.Path == "/api/tally-sync/v1/pair" {
			var pr cloud.PairRequest
			_ = json.Unmarshal(rawBody, &pr)
			if pr.PairingCode != "V7KM-4Q9P" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(cloud.PairResponse{
				AgentID:     101,
				DeviceToken: issuedToken,
				HMACSecret:  issuedSecret,
			})
			return
		}

		// Verify Bearer + canonical Wire Protocol v1.1 HMAC signature on all authenticated endpoints!
		if r.Header.Get("Authorization") != "Bearer "+issuedToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var bodySHA string
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/chunks/") {
			bodySHA = r.Header.Get("X-Chunk-Sha256")
			sum := sha256.Sum256(rawBody)
			if bodySHA != hex.EncodeToString(sum[:]) {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
		} else {
			sum := sha256.Sum256(rawBody)
			bodySHA = hex.EncodeToString(sum[:])
		}
		wantSig := cloud.ComputeCanonicalSignature(
			issuedSecret, r.Method, r.URL.Path,
			r.Header.Get("X-Tally-Timestamp"),
			r.Header.Get("X-Tally-Nonce"),
			r.Header.Get("X-Idempotency-Key"),
			bodySHA,
		)
		if r.Header.Get("X-Tally-Signature") != wantSig {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		decodedBody := rawBody
		if r.Header.Get("Content-Encoding") == "gzip" {
			gr, err := gzip.NewReader(bytes.NewReader(rawBody))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			decodedBody, _ = io.ReadAll(gr)
			_ = gr.Close()
		}

		mu.Lock()
		defer mu.Unlock()

		switch {
		case r.URL.Path == "/api/tally-sync/v1/heartbeat":
			gotHeartbeat++
			_ = json.NewEncoder(w).Encode(cloud.HeartbeatResponse{
				AgentID:          101,
				HasPendingOutbox: true,
			})
		case r.URL.Path == "/api/tally-sync/v1/companies/register":
			_ = json.NewEncoder(w).Encode(cloud.CompanyRegisterResponse{
				TallyCompanyID: 7,
				IdentityHash:   mt.Company.IdentityHash,
				CompanyGUID:    mt.Company.GUID,
				CompanyNumber:  mt.Company.CompanyNumber,
				Name:           mt.Company.Name,
				SyncEnabled:    true,
			})
		case r.URL.Path == "/api/tally-sync/v1/ingest/masters":
			gotMasters++
			_ = json.NewEncoder(w).Encode(cloud.IngestResponse{Status: "ok", CursorAdvanced: true})
		case r.URL.Path == "/api/tally-sync/v1/ingest/vouchers":
			gotVouchers++
			_ = json.NewEncoder(w).Encode(cloud.IngestResponse{Status: "ok", CursorAdvanced: true})
		case r.URL.Path == "/api/tally-sync/v1/ingest/balances":
			gotBalances++
			_ = json.NewEncoder(w).Encode(cloud.IngestResponse{Status: "ok"})
		case r.URL.Path == "/api/tally-sync/v1/ingest/reports":
			var req cloud.IngestReportsRequest
			_ = json.Unmarshal(decodedBody, &req)
			gotReports += len(req.Reports)
			_ = json.NewEncoder(w).Encode(cloud.IngestResponse{Status: "ok"})
		case r.URL.Path == "/api/tally-sync/v1/outbox/lease":
			if !outboxLeased {
				outboxLeased = true
				_ = json.NewEncoder(w).Encode(cloud.OutboxLeaseResponse{
					Jobs: []cloud.LeasedOutboxJob{
						{
							JobID:          501,
							TallyCompanyID: 7,
							IdentityHash:   mt.Company.IdentityHash,
							IdempotencyKey: "e2e-job-501",
							RemoteID:       "ot-e2e-rcpt-001",
							EntityType:     "receipt",
							PostingMode:    "optional",
							VoucherDate:    "2026-06-20",
							LeaseToken:     "lease-e2e-1",
							Payload:        receiptPayload,
						},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(cloud.OutboxLeaseResponse{})
		case r.URL.Path == "/api/tally-sync/v1/outbox/501/ack":
			_ = json.Unmarshal(decodedBody, &gotOutboxAck)
			_ = json.NewEncoder(w).Encode(cloud.OutboxAckResponse{JobID: 501, Status: gotOutboxAck.Status})
		case r.URL.Path == "/api/tally-sync/v1/backups/init":
			var req cloud.BackupInitRequest
			_ = json.Unmarshal(decodedBody, &req)
			_ = json.NewEncoder(w).Encode(cloud.BackupInitResponse{
				BackupUUID:     req.BackupUUID,
				UploadMode:     "relay",
				ChunkSizeBytes: 8 << 20,
			})
		case strings.Contains(r.URL.Path, "/chunks/"):
			idxStr := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			idx, _ := strconv.Atoi(idxStr)
			backupChunks[idx] = append([]byte(nil), rawBody...)
			var done []int
			for k := range backupChunks {
				done = append(done, k)
			}
			sort.Ints(done)
			_ = json.NewEncoder(w).Encode(cloud.BackupChunkResponse{
				ChunkIndex:     idx,
				ChunkSHA256:    bodySHA,
				UploadedChunks: done,
			})
		case strings.HasSuffix(r.URL.Path, "/complete"):
			var req cloud.BackupCompleteRequest
			_ = json.Unmarshal(decodedBody, &req)
			var buf bytes.Buffer
			for i := 0; i < len(backupChunks); i++ {
				buf.Write(backupChunks[i])
			}
			sum := sha256.Sum256(buf.Bytes())
			backupVerifiedSHA = hex.EncodeToString(sum[:])
			if backupVerifiedSHA != req.CiphertextSHA256 {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			backupCompleted = true
			_ = json.NewEncoder(w).Encode(cloud.BackupCompleteResponse{
				Status:        "verified",
				RetentionTier: "daily",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cloudSrv.Close()

	appDataDir := t.TempDir()

	// 4. Pair via CLI subcommand!
	var pairOut, pairErr bytes.Buffer
	if code := run(ctx, []string{"pair", "--server", cloudSrv.URL, "--code", "V7KM-4Q9P", "--data-dir", appDataDir}, &pairOut, &pairErr); code != 0 {
		t.Fatalf("pair failed (%d): %s", code, pairErr.String())
	}

	// Point config at mocktally's ephemeral port with 0ms pacing for fast E2E test.
	cfgPath := filepath.Join(appDataDir, "config.json")
	cfg, err := config.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("load config after pair: %v", err)
	}
	cfg.TallyHost = mt.Host
	cfg.TallyPort = mt.Port
	cfg.MinRequestSpacingMs = 0
	cfg.GentleBackfillPauseMs = 0
	if err := config.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	// 5. Execute --cli --once --include-reports --backup end-to-end!
	var onceOut, onceErr bytes.Buffer
	if code := run(ctx, []string{"--cli", "--once", "--include-reports", "--backup", "--data-dir", appDataDir}, &onceOut, &onceErr); code != 0 {
		t.Fatalf("--cli --once failed (%d): %s", code, onceErr.String())
	}

	var summary OnceCycleSummary
	if err := json.Unmarshal(onceOut.Bytes(), &summary); err != nil {
		t.Fatalf("decode --cli --once JSON: %v\nraw:\n%s", err, onceOut.String())
	}
	if !summary.HeartbeatSent || len(summary.SyncResults) != 1 {
		t.Fatalf("unexpected sync summary: %+v", summary)
	}
	if summary.SyncResults[0].MastersSynced == 0 || summary.SyncResults[0].VouchersSynced == 0 || !summary.SyncResults[0].BalancesRefreshed || summary.SyncResults[0].ReportsSynced != 13 {
		t.Fatalf("incomplete sync cycle result: %+v", summary.SyncResults[0])
	}
	if len(summary.OutboxResults) != 1 || summary.OutboxResults[0].Status != "confirmed" || summary.OutboxResults[0].ReadbackVerdict != "confirmed" {
		t.Fatalf("unexpected outbox result: %+v", summary.OutboxResults)
	}
	if len(summary.BackupResults) != 1 || summary.BackupResults[0].Complete == nil || summary.BackupResults[0].Complete.Status != "verified" {
		t.Fatalf("unexpected backup result: %+v", summary.BackupResults)
	}

	mu.Lock()
	if gotHeartbeat != 1 || gotMasters == 0 || gotVouchers == 0 || gotBalances == 0 || gotReports != 13 || gotOutboxAck.Status != "confirmed" || !backupCompleted || backupVerifiedSHA == "" {
		t.Fatalf("cloud server observations incomplete: hb=%d m=%d v=%d b=%d r=%d ack=%s bk=%v", gotHeartbeat, gotMasters, gotVouchers, gotBalances, gotReports, gotOutboxAck.Status, backupCompleted)
	}
	mu.Unlock()

	// 6. Test standalone backup (--no-upload) + restore CLI subcommands!
	rk, _ := backup.GenerateRecoveryKey()
	localOTBAK := filepath.Join(t.TempDir(), "local.otbak")
	var bkOut, bkErr bytes.Buffer
	if code := run(ctx, []string{"backup", "--company", mt.Company.GUID, "--dir", companyDir, "--key", rk, "--out", localOTBAK, "--no-upload", "--data-dir", appDataDir}, &bkOut, &bkErr); code != 0 {
		t.Fatalf("backup CLI failed (%d): %s", code, bkErr.String())
	}

	var rstOut, rstErr bytes.Buffer
	if code := run(ctx, []string{"restore", "--file", localOTBAK, "--key", rk, "--dest", dataRoot}, &rstOut, &rstErr); code != 0 {
		t.Fatalf("restore CLI failed (%d): %s", code, rstErr.String())
	}
	var rstRes backup.RestoreResult
	if err := json.Unmarshal(rstOut.Bytes(), &rstRes); err != nil {
		t.Fatalf("parse restore output: %v", err)
	}
	if rstRes.RestoredCompanyNumber != "900001" {
		t.Fatalf("expected restored folder 900001, got %s", rstRes.RestoredCompanyNumber)
	}
	restoredData, err := os.ReadFile(filepath.Join(rstRes.TargetDir, "Company.1800"))
	if err != nil || !bytes.Equal(restoredData, origCompanyFile) {
		t.Fatalf("restored Company.1800 mismatch: err=%v", err)
	}
}

func TestNextPollDelayHonorsFollowUp(t *testing.T) {
	if got := nextPollDelay(20, nil); got != 20*time.Second {
		t.Fatalf("expected 20s default delay, got %v", got)
	}
	summary := &OnceCycleSummary{
		SyncResults: []syncer.CycleResult{
			{NeedsFollowUp: true, FollowUpAfter: 5 * time.Second},
		},
	}
	if got := nextPollDelay(20, summary); got != 5*time.Second {
		t.Fatalf("expected 5s follow-up delay, got %v", got)
	}
}

func TestShouldRunBackupForCompanySelectiveVsGlobal(t *testing.T) {
	coA := parsers.CompanyInfo{IdentityHash: "hash-a", GUID: "guid-a", CompanyNumber: "100001"}
	coB := parsers.CompanyInfo{IdentityHash: "hash-b", GUID: "guid-b", CompanyNumber: "100002"}

	// Selective per-company flag: only Company A runs when Companies[] flags A=true, B=false.
	selective := &cloud.HeartbeatResponse{
		BackupRequested: true,
		Companies: []cloud.CloudCompanyState{
			{IdentityHash: "hash-a", BackupRequested: true},
			{IdentityHash: "hash-b", BackupRequested: false},
		},
	}
	if !shouldRunBackupForCompany(false, selective, coA) {
		t.Fatalf("expected Company A backup requested")
	}
	if shouldRunBackupForCompany(false, selective, coB) {
		t.Fatalf("expected Company B skipped when only Company A requested backup")
	}

	// Global-only flag (no per-company entries): triggers for loaded company.
	globalOnly := &cloud.HeartbeatResponse{BackupRequested: true}
	if !shouldRunBackupForCompany(false, globalOnly, coA) {
		t.Fatalf("expected global BackupRequested=true to trigger backup")
	}
	if shouldRunBackupForCompany(false, &cloud.HeartbeatResponse{BackupRequested: false}, coA) {
		t.Fatalf("expected BackupRequested=false to skip backup")
	}
}

func TestPollLoopAutoBackupTriggeredByHeartbeat(t *testing.T) {
	ctx := context.Background()

	mt := mocktally.New()
	defer mt.Close()

	dataRoot := filepath.Join(t.TempDir(), "TallyData")
	companyDir := filepath.Join(dataRoot, "100001")
	if err := os.MkdirAll(companyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	origCompanyFile := bytes.Repeat([]byte("AUTOBK18"), 512)
	if err := os.WriteFile(filepath.Join(companyDir, "Company.1800"), origCompanyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(companyDir, "TranMgr.1800"), bytes.Repeat([]byte("TRAN1800"), 1024), 0o644); err != nil {
		t.Fatal(err)
	}
	mt.Company.Directory = companyDir

	const issuedToken = "poll-auto-token"
	const issuedSecret = "poll-auto-secret"

	var (
		mu              sync.Mutex
		backupPending   = true
		backupChunks    = make(map[int][]byte)
		backupCompleted bool
		backupCipher    []byte
		backupSHA       string
	)
	doneCh := make(chan struct{}, 1)

	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/api/tally-sync/v1/pair" {
			_ = json.NewEncoder(w).Encode(cloud.PairResponse{
				AgentID:     202,
				DeviceToken: issuedToken,
				HMACSecret:  issuedSecret,
			})
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+issuedToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		decodedBody := rawBody
		if r.Header.Get("Content-Encoding") == "gzip" {
			gr, err := gzip.NewReader(bytes.NewReader(rawBody))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			decodedBody, _ = io.ReadAll(gr)
			_ = gr.Close()
		}

		mu.Lock()
		defer mu.Unlock()

		switch {
		case r.URL.Path == "/api/tally-sync/v1/heartbeat":
			_ = json.NewEncoder(w).Encode(cloud.HeartbeatResponse{
				AgentID:         202,
				BackupRequested: backupPending,
				Companies: []cloud.CloudCompanyState{
					{
						TallyCompanyID:  9,
						IdentityHash:    mt.Company.IdentityHash,
						CompanyGUID:     mt.Company.GUID,
						CompanyNumber:   mt.Company.CompanyNumber,
						BackupRequested: backupPending,
					},
				},
			})
		case r.URL.Path == "/api/tally-sync/v1/companies/register":
			_ = json.NewEncoder(w).Encode(cloud.CompanyRegisterResponse{
				TallyCompanyID: 9,
				IdentityHash:   mt.Company.IdentityHash,
				CompanyGUID:    mt.Company.GUID,
				CompanyNumber:  mt.Company.CompanyNumber,
				Name:           mt.Company.Name,
				SyncEnabled:    true,
			})
		case r.URL.Path == "/api/tally-sync/v1/ingest/masters",
			r.URL.Path == "/api/tally-sync/v1/ingest/vouchers",
			r.URL.Path == "/api/tally-sync/v1/ingest/balances",
			r.URL.Path == "/api/tally-sync/v1/ingest/reports":
			_ = json.NewEncoder(w).Encode(cloud.IngestResponse{Status: "ok", CursorAdvanced: true})
		case r.URL.Path == "/api/tally-sync/v1/outbox/lease":
			_ = json.NewEncoder(w).Encode(cloud.OutboxLeaseResponse{})
		case r.URL.Path == "/api/tally-sync/v1/backups/init":
			var req cloud.BackupInitRequest
			_ = json.Unmarshal(decodedBody, &req)
			backupPending = false
			_ = json.NewEncoder(w).Encode(cloud.BackupInitResponse{
				BackupUUID:     req.BackupUUID,
				UploadMode:     "relay",
				ChunkSizeBytes: 8 << 20,
			})
		case strings.Contains(r.URL.Path, "/chunks/"):
			idxStr := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			idx, _ := strconv.Atoi(idxStr)
			backupChunks[idx] = append([]byte(nil), rawBody...)
			var done []int
			for k := range backupChunks {
				done = append(done, k)
			}
			sort.Ints(done)
			_ = json.NewEncoder(w).Encode(cloud.BackupChunkResponse{
				ChunkIndex:     idx,
				ChunkSHA256:    r.Header.Get("X-Chunk-Sha256"),
				UploadedChunks: done,
			})
		case strings.HasSuffix(r.URL.Path, "/complete"):
			var req cloud.BackupCompleteRequest
			_ = json.Unmarshal(decodedBody, &req)
			var buf bytes.Buffer
			for i := 0; i < len(backupChunks); i++ {
				buf.Write(backupChunks[i])
			}
			backupCipher = append([]byte(nil), buf.Bytes()...)
			sum := sha256.Sum256(backupCipher)
			backupSHA = hex.EncodeToString(sum[:])
			if backupSHA != req.CiphertextSHA256 {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			backupCompleted = true
			select {
			case doneCh <- struct{}{}:
			default:
			}
			_ = json.NewEncoder(w).Encode(cloud.BackupCompleteResponse{
				Status:        "verified",
				RetentionTier: "daily",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cloudSrv.Close()

	appDataDir := t.TempDir()
	app, err := openBridgeApp(ctx, "", appDataDir, false)
	if err != nil {
		t.Fatalf("openBridgeApp failed: %v", err)
	}
	defer app.Close()

	if _, err := app.Pair(ctx, cloudSrv.URL, "V7KM-4Q9P", "AUTO-BK-PC"); err != nil {
		t.Fatalf("Pair failed: %v", err)
	}
	cfg := app.Config()
	cfg.TallyHost = mt.Host
	cfg.TallyPort = mt.Port
	cfg.MinRequestSpacingMs = 0
	cfg.GentleBackfillPauseMs = 0
	cfg.PollIntervalSeconds = 5
	cfg.BootGraceSeconds = 0
	if err := app.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	// Run pollLoop directly without any manual click — HeartbeatResponse.BackupRequested MUST fire RunBackup!
	loopCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		app.pollLoop(loopCtx, nil)
	}()

	select {
	case <-doneCh:
		cancel()
	case <-loopCtx.Done():
		t.Fatalf("timed out waiting for pollLoop to auto-execute BackupRequested")
	}
	<-loopDone

	mu.Lock()
	completed := backupCompleted
	cipherBytes := backupCipher
	gotSHA := backupSHA
	mu.Unlock()

	if !completed || len(cipherBytes) == 0 || gotSHA == "" {
		t.Fatalf("expected pollLoop automated backup completed, got completed=%v bytes=%d sha=%s", completed, len(cipherBytes), gotSHA)
	}

	// Verify DPAPI/ProtectedFileStore persisted RecoveryKey and decrypts uploaded .otbak cleanly!
	creds, err := app.credStore.Load()
	if err != nil || creds.RecoveryKey == "" {
		t.Fatalf("expected persisted RecoveryKey in credential store, err=%v", err)
	}
	otbakPath := filepath.Join(t.TempDir(), "poll-auto.otbak")
	if err := os.WriteFile(otbakPath, cipherBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	restoreDest := t.TempDir()
	rstRes, err := backup.RestoreFromFile(ctx, backup.RestoreOptions{
		OTBAKPath:                otbakPath,
		RecoveryKey:              creds.RecoveryKey,
		ExpectedCiphertextSHA256: gotSHA,
		DestRoot:                 restoreDest,
	})
	if err != nil {
		t.Fatalf("restore of pollLoop auto-backup failed: %v", err)
	}
	restoredData, err := os.ReadFile(filepath.Join(rstRes.TargetDir, "Company.1800"))
	if err != nil || !bytes.Equal(restoredData, origCompanyFile) {
		t.Fatalf("restored Company.1800 mismatch: err=%v", err)
	}
}

type fakeTrayController struct {
	mu       sync.Mutex
	statuses []tray.Status
}

func (f *fakeTrayController) Run(ctx context.Context) error { <-ctx.Done(); return nil }
func (f *fakeTrayController) UpdateStatus(st tray.Status) {
	f.mu.Lock()
	f.statuses = append(f.statuses, st)
	f.mu.Unlock()
}
func (f *fakeTrayController) Stop() {}
func (f *fakeTrayController) LastStatus() tray.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.statuses) == 0 {
		return tray.Status{}
	}
	return f.statuses[len(f.statuses)-1]
}

func TestSingletonAlreadyRunningOpensBrowserAndExitsZero(t *testing.T) {
	dataDir := t.TempDir()
	cfg := config.DefaultAgentConfig()
	cfg.LocalUIPort = 19555
	if err := config.SaveConfig(filepath.Join(dataDir, "config.json"), cfg); err != nil {
		t.Fatal(err)
	}

	origAcquire := acquireSingletonFunc
	origOpen := openBrowserFunc
	defer func() {
		acquireSingletonFunc = origAcquire
		openBrowserFunc = origOpen
	}()

	var gotMutexName, gotOpenedURL string
	acquireSingletonFunc = func(name string) (tray.SingleInstanceLock, error) {
		gotMutexName = name
		return nil, tray.ErrAlreadyRunning
	}
	openBrowserFunc = func(rawURL string) error {
		gotOpenedURL = rawURL
		return nil
	}

	var outBuf, errBuf bytes.Buffer
	code := run(context.Background(), []string{"--data-dir", dataDir}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 on ErrAlreadyRunning, got %d (stderr=%s)", code, errBuf.String())
	}
	if gotMutexName != tray.SingletonMutexName {
		t.Fatalf("expected mutex %q, got %q", tray.SingletonMutexName, gotMutexName)
	}
	if gotOpenedURL != "http://127.0.0.1:19555" {
		t.Fatalf("expected browser opened to http://127.0.0.1:19555, got %q", gotOpenedURL)
	}
}

func TestSharedTallyGateReuseAcrossCallers(t *testing.T) {
	ctx := context.Background()
	app, err := openBridgeApp(ctx, "", t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	c1 := app.primaryTallyClient()
	c2 := app.getTallyClient("127.0.0.1", 9000)
	c3 := app.tallyClientForPort(9000)
	if c1 != c2 || c1 != c3 || c1.Gate() != c2.Gate() {
		t.Fatalf("expected shared persistent tally.Client & TallyGate for 127.0.0.1:9000")
	}

	// Second port gets its own distinct shared client & gate.
	c9001 := app.getTallyClient("127.0.0.1", 9001)
	if c9001 == c1 || c9001.Gate() == c1.Gate() {
		t.Fatalf("expected distinct tally.Client & TallyGate for port 9001")
	}
	if app.getTallyClient("127.0.0.1", 9001) != c9001 {
		t.Fatalf("expected port 9001 client cached across calls")
	}

	// Changing MinRequestSpacingMs rebuilds cached clients with updated pacing.
	cfg := app.Config()
	cfg.MinRequestSpacingMs = 1200
	if err := app.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	cAfter := app.primaryTallyClient()
	if cAfter == c1 {
		t.Fatalf("expected cached tally.Client rebuilt after MinRequestSpacingMs change")
	}
}

func TestBootGraceDelayStartupProbeCachingAndPauseResume(t *testing.T) {
	ctx := context.Background()
	mt := mocktally.New()
	defer mt.Close()

	var (
		mu             sync.Mutex
		heartbeatCount int
		registerCount  int
	)
	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/tally-sync/v1/pair":
			_ = json.NewEncoder(w).Encode(cloud.PairResponse{AgentID: 301, DeviceToken: "tok", HMACSecret: "sec"})
		case "/api/tally-sync/v1/heartbeat":
			heartbeatCount++
			_ = json.NewEncoder(w).Encode(cloud.HeartbeatResponse{AgentID: 301})
		case "/api/tally-sync/v1/companies/register":
			registerCount++
			_ = json.NewEncoder(w).Encode(cloud.CompanyRegisterResponse{
				TallyCompanyID: 31,
				IdentityHash:   mt.Company.IdentityHash,
				CompanyGUID:    mt.Company.GUID,
				CompanyNumber:  mt.Company.CompanyNumber,
				Name:           mt.Company.Name,
				SyncEnabled:    true,
			})
		case "/api/tally-sync/v1/ingest/masters",
			"/api/tally-sync/v1/ingest/vouchers",
			"/api/tally-sync/v1/ingest/balances":
			_ = json.NewEncoder(w).Encode(cloud.IngestResponse{Status: "ok", CursorAdvanced: true})
		case "/api/tally-sync/v1/outbox/lease":
			_ = json.NewEncoder(w).Encode(cloud.OutboxLeaseResponse{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cloudSrv.Close()

	app, err := openBridgeApp(ctx, "", t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	fakeNow := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	app.nowFn = func() time.Time { return fakeNow }

	if _, err := app.Pair(ctx, cloudSrv.URL, "V7KM-4Q9P", "GRACE-PC"); err != nil {
		t.Fatal(err)
	}
	cfg := app.Config()
	cfg.TallyHost = mt.Host
	cfg.TallyPort = mt.Port
	cfg.MinRequestSpacingMs = 0
	cfg.GentleBackfillPauseMs = 0
	cfg.BootGraceSeconds = 15
	cfg.PollIntervalSeconds = 60
	if err := app.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	fakeTray := &fakeTrayController{}

	// Tick 1 (t=0s): offline -> online transition fires Ping ONLY, defers sync for 15s boot grace!
	mt.ClearRequests()
	delay1 := app.runPollTick(ctx, fakeTray)
	if delay1 != 15*time.Second {
		t.Fatalf("expected 15s boot grace delay on first online sight, got %v", delay1)
	}
	reqs1 := mt.Requests()
	if len(reqs1) != 1 || reqs1[0].Method != http.MethodGet {
		t.Fatalf("expected strictly 1 GET Ping during boot grace trigger, got %d requests", len(reqs1))
	}
	mu.Lock()
	if heartbeatCount != 0 {
		t.Fatalf("expected 0 heartbeats during boot grace, got %d", heartbeatCount)
	}
	mu.Unlock()

	// Tick 2 (t=+5s): still inside boot grace -> ZERO requests to Tally, returns remaining 10s!
	fakeNow = fakeNow.Add(5 * time.Second)
	mt.ClearRequests()
	delay2 := app.runPollTick(ctx, fakeTray)
	if delay2 != 10*time.Second {
		t.Fatalf("expected 10s remaining boot grace, got %v", delay2)
	}
	if got := len(mt.Requests()); got != 0 {
		t.Fatalf("expected 0 Tally requests while waiting inside boot grace, got %d", got)
	}

	// Tick 3 (t=+16s): boot grace elapsed -> runs StartupProbe (cached 15m) + full initial sync!
	fakeNow = fakeNow.Add(11 * time.Second)
	mt.ClearRequests()
	delay3 := app.runPollTick(ctx, fakeTray)
	if delay3 != 60*time.Second {
		t.Fatalf("expected 60s poll interval after clean sync, got %v", delay3)
	}
	mu.Lock()
	if heartbeatCount != 1 || registerCount != 1 {
		t.Fatalf("expected 1 heartbeat & 1 register after boot grace, got hb=%d reg=%d", heartbeatCount, registerCount)
	}
	mu.Unlock()

	// Tick 4 (t=+76s, idle): cached StartupProbe + idle fast-path -> ONLY 1 CompanyDiscovery call to Tally!
	fakeNow = fakeNow.Add(60 * time.Second)
	mt.ClearRequests()
	_ = app.runPollTick(ctx, fakeTray)
	reqsIdle := mt.Requests()
	if len(reqsIdle) != 1 || !strings.Contains(reqsIdle[0].Decoded, "OpenTallyCompanyDiscovery") {
		t.Fatalf("expected strictly 1 CompanyDiscovery call on idle tick, got %d requests", len(reqsIdle))
	}
	mu.Lock()
	if registerCount != 1 {
		t.Fatalf("expected RegisterCompany skipped on idle tick, total reg=%d", registerCount)
	}
	mu.Unlock()

	// Pause Sync (1 Hour): ZERO Tally requests and tooltip updated with "Paused until"!
	mt.ClearRequests()
	until := app.PauseFor(time.Hour)
	if !app.IsPaused() || !app.PausedUntil().Equal(until) {
		t.Fatalf("expected IsPaused=true until %v", until)
	}
	_ = app.runPollTick(ctx, fakeTray)
	if got := len(mt.Requests()); got != 0 {
		t.Fatalf("expected 0 Tally requests while paused, got %d", got)
	}
	if tip := fakeTray.LastStatus().Tooltip; !strings.Contains(tip, "Paused until") {
		t.Fatalf("expected tray tooltip to mention 'Paused until', got %q", tip)
	}

	// Resume Sync Now: clears pause and polls Tally again!
	app.ResumeSync()
	if app.IsPaused() {
		t.Fatalf("expected IsPaused=false after ResumeSync")
	}
	mt.ClearRequests()
	_ = app.runPollTick(ctx, fakeTray)
	if got := len(mt.Requests()); got != 1 {
		t.Fatalf("expected resumed idle tick to issue 1 CompanyDiscovery call, got %d", got)
	}
}

func TestDualTallyMultiPortSyncPartialOfflineExcludedAndPortIsolatedOutbox(t *testing.T) {
	ctx := context.Background()

	// Port 1: Pakka Tally
	mtPakka := mocktally.New()
	defer mtPakka.Close()
	mtPakka.SetCompany("Pakka Hardware Pvt Ltd", "100001", "guid-pakka-9000")

	// Port 2: Kaccha Tally
	mtKaccha := mocktally.New()
	defer mtKaccha.Close()
	mtKaccha.SetCompany("Kaccha Counter Books", "100002", "guid-kaccha-9001")

	pakkaReceipt, _ := json.Marshal(envelopes.VoucherWriteRequest{
		CompanyName:     mtPakka.Company.Name,
		EntityType:      envelopes.VoucherReceipt,
		RemoteID:        "ot-dual-pakka-rcpt",
		GUID:            "ot-dual-pakka-rcpt",
		Date:            "20260620",
		VoucherTypeName: "Receipt",
		IsOptional:      true,
		PartyLedgerName: "Apex Interior Works",
		Narration:       "Pakka receipt",
		LedgerEntries: []envelopes.VoucherLedgerLeg{
			{LedgerName: "Apex Interior Works", IsPartyLedger: true, IsDeemedPositive: false, AmountPaise: 150000},
			{LedgerName: "Primary Bank Current A/c", IsPartyLedger: false, IsDeemedPositive: true, AmountPaise: -150000},
		},
	})
	kacchaReceipt, _ := json.Marshal(envelopes.VoucherWriteRequest{
		CompanyName:     mtKaccha.Company.Name,
		EntityType:      envelopes.VoucherReceipt,
		RemoteID:        "ot-dual-kaccha-rcpt",
		GUID:            "ot-dual-kaccha-rcpt",
		Date:            "20260620",
		VoucherTypeName: "Receipt",
		IsOptional:      true,
		PartyLedgerName: "Apex Interior Works",
		Narration:       "Kaccha receipt",
		LedgerEntries: []envelopes.VoucherLedgerLeg{
			{LedgerName: "Apex Interior Works", IsPartyLedger: true, IsDeemedPositive: false, AmountPaise: 90000},
			{LedgerName: "Primary Bank Current A/c", IsPartyLedger: false, IsDeemedPositive: true, AmountPaise: -90000},
		},
	})

	var (
		mu             sync.Mutex
		lastHeartbeat  cloud.HeartbeatRequest
		regByGUID      = make(map[string]cloud.CompanyRegisterRequest)
		leasedPakka    bool
		leasedKaccha   bool
		acksByJob      = make(map[int64]string)
	)

	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		decoded := rawBody
		if r.Header.Get("Content-Encoding") == "gzip" {
			gr, _ := gzip.NewReader(bytes.NewReader(rawBody))
			decoded, _ = io.ReadAll(gr)
			_ = gr.Close()
		}
		mu.Lock()
		defer mu.Unlock()

		switch {
		case r.URL.Path == "/api/tally-sync/v1/pair":
			_ = json.NewEncoder(w).Encode(cloud.PairResponse{AgentID: 401, DeviceToken: "tok", HMACSecret: "sec"})
		case r.URL.Path == "/api/tally-sync/v1/heartbeat":
			_ = json.Unmarshal(decoded, &lastHeartbeat)
			_ = json.NewEncoder(w).Encode(cloud.HeartbeatResponse{AgentID: 401, HasPendingOutbox: true})
		case r.URL.Path == "/api/tally-sync/v1/companies/register":
			var req cloud.CompanyRegisterRequest
			_ = json.Unmarshal(decoded, &req)
			regByGUID[req.CompanyGUID] = req
			id := int64(101)
			hash := mtPakka.Company.IdentityHash
			if req.CompanyGUID == mtKaccha.Company.GUID {
				id = 102
				hash = mtKaccha.Company.IdentityHash
			}
			_ = json.NewEncoder(w).Encode(cloud.CompanyRegisterResponse{
				TallyCompanyID: id,
				IdentityHash:   hash,
				CompanyGUID:    req.CompanyGUID,
				CompanyNumber:  req.CompanyNumber,
				Name:           req.Name,
				SyncEnabled:    true,
			})
		case r.URL.Path == "/api/tally-sync/v1/ingest/masters",
			r.URL.Path == "/api/tally-sync/v1/ingest/vouchers",
			r.URL.Path == "/api/tally-sync/v1/ingest/balances":
			_ = json.NewEncoder(w).Encode(cloud.IngestResponse{Status: "ok", CursorAdvanced: true})
		case r.URL.Path == "/api/tally-sync/v1/outbox/lease":
			var req cloud.OutboxLeaseRequest
			_ = json.Unmarshal(decoded, &req)
			if req.TallyCompanyID == 101 && !leasedPakka {
				leasedPakka = true
				_ = json.NewEncoder(w).Encode(cloud.OutboxLeaseResponse{Jobs: []cloud.LeasedOutboxJob{{
					JobID: 701, TallyCompanyID: 101, IdentityHash: mtPakka.Company.IdentityHash,
					IdempotencyKey: "dual-701", RemoteID: "ot-dual-pakka-rcpt", EntityType: "receipt",
					PostingMode: "optional", VoucherDate: "2026-06-20", LeaseToken: "l-701", Payload: pakkaReceipt,
				}}})
				return
			}
			if req.TallyCompanyID == 102 && !leasedKaccha {
				leasedKaccha = true
				_ = json.NewEncoder(w).Encode(cloud.OutboxLeaseResponse{Jobs: []cloud.LeasedOutboxJob{{
					JobID: 702, TallyCompanyID: 102, IdentityHash: mtKaccha.Company.IdentityHash,
					IdempotencyKey: "dual-702", RemoteID: "ot-dual-kaccha-rcpt", EntityType: "receipt",
					PostingMode: "optional", VoucherDate: "2026-06-20", LeaseToken: "l-702", Payload: kacchaReceipt,
				}}})
				return
			}
			_ = json.NewEncoder(w).Encode(cloud.OutboxLeaseResponse{})
		case strings.HasPrefix(r.URL.Path, "/api/tally-sync/v1/outbox/") && strings.HasSuffix(r.URL.Path, "/ack"):
			trimmed := strings.TrimPrefix(r.URL.Path, "/api/tally-sync/v1/outbox/")
			idStr := strings.TrimSuffix(trimmed, "/ack")
			jid, _ := strconv.ParseInt(idStr, 10, 64)
			var ack cloud.OutboxAckRequest
			_ = json.Unmarshal(decoded, &ack)
			acksByJob[jid] = ack.Status
			_ = json.NewEncoder(w).Encode(cloud.OutboxAckResponse{JobID: jid, Status: ack.Status})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cloudSrv.Close()

	app, err := openBridgeApp(ctx, "", t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	if _, err := app.Pair(ctx, cloudSrv.URL, "V7KM-4Q9P", "DUAL-PC"); err != nil {
		t.Fatal(err)
	}
	cfg := app.Config()
	cfg.TallyHost = mtPakka.Host
	cfg.TallyPort = mtPakka.Port
	cfg.TallyInstances = []config.TallyInstanceConfig{
		{Label: "Pakka Tally", Host: mtPakka.Host, Port: mtPakka.Port, Enabled: true},
		{Label: "Kaccha Tally", Host: mtKaccha.Host, Port: mtKaccha.Port, Enabled: true},
	}
	cfg.MinRequestSpacingMs = 0
	cfg.GentleBackfillPauseMs = 0
	cfg.BootGraceSeconds = 0
	if err := app.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	// 1. Both ports open -> sync both companies & strictly isolate outbox writes per port!
	summary, err := app.RunOnceCycle(ctx, false, false)
	if err != nil {
		t.Fatalf("dual-Tally RunOnceCycle failed: %v", err)
	}
	if len(summary.SyncResults) != 2 {
		t.Fatalf("expected 2 synced companies across both ports, got %d", len(summary.SyncResults))
	}
	if len(summary.OutboxResults) != 2 {
		t.Fatalf("expected 2 outbox executions, got %+v", summary.OutboxResults)
	}

	mu.Lock()
	if regByGUID[mtPakka.Company.GUID].SourcePort != mtPakka.Port || regByGUID[mtPakka.Company.GUID].SourceLabel != "Pakka Tally" {
		t.Fatalf("unexpected Pakka register source metadata: %+v", regByGUID[mtPakka.Company.GUID])
	}
	if regByGUID[mtKaccha.Company.GUID].SourcePort != mtKaccha.Port || regByGUID[mtKaccha.Company.GUID].SourceLabel != "Kaccha Tally" {
		t.Fatalf("unexpected Kaccha register source metadata: %+v", regByGUID[mtKaccha.Company.GUID])
	}
	if len(lastHeartbeat.LoadedCompanies) != 2 || lastHeartbeat.LoadedCompanies[0].SourcePort != mtPakka.Port || lastHeartbeat.LoadedCompanies[1].SourcePort != mtKaccha.Port {
		t.Fatalf("expected both source ports in Heartbeat, got %+v", lastHeartbeat.LoadedCompanies)
	}
	if acksByJob[701] != "confirmed" || acksByJob[702] != "confirmed" {
		t.Fatalf("expected both outbox jobs confirmed, got %+v", acksByJob)
	}
	mu.Unlock()

	// CRITICAL port-isolation check: Pakka voucher ONLY exists in mtPakka, Kaccha voucher ONLY exists in mtKaccha!
	hasRemote := func(mt *mocktally.Server, remoteID string) bool {
		for _, v := range mt.Vouchers {
			if v.RemoteID == remoteID {
				return true
			}
		}
		return false
	}
	if !hasRemote(mtPakka, "ot-dual-pakka-rcpt") || hasRemote(mtPakka, "ot-dual-kaccha-rcpt") {
		t.Fatalf("PORT ISOLATION VIOLATION on mtPakka!")
	}
	if !hasRemote(mtKaccha, "ot-dual-kaccha-rcpt") || hasRemote(mtKaccha, "ot-dual-pakka-rcpt") {
		t.Fatalf("PORT ISOLATION VIOLATION on mtKaccha!")
	}

	// Verify SQLite persisted source_port & source_label for each company.
	stP, _ := app.store.GetCompanyState(ctx, mtPakka.Company.IdentityHash)
	stK, _ := app.store.GetCompanyState(ctx, mtKaccha.Company.IdentityHash)
	if stP.SourcePort != mtPakka.Port || stP.SourceLabel != "Pakka Tally" || stK.SourcePort != mtKaccha.Port || stK.SourceLabel != "Kaccha Tally" {
		t.Fatalf("SQLite source_port/label mismatch: pakka=%+v kaccha=%+v", stP, stK)
	}

	// 2. ExcludedCompanies skips excluded company cleanly while syncing the other!
	cfg = app.Config()
	cfg.ExcludedCompanies = []string{mtPakka.Company.IdentityHash}
	if err := app.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	sumEx, err := app.RunOnceCycle(ctx, false, false)
	if err != nil {
		t.Fatalf("RunOnceCycle with ExcludedCompanies failed: %v", err)
	}
	if len(sumEx.SyncResults) != 1 || sumEx.SyncResults[0].IdentityHash != mtKaccha.Company.IdentityHash {
		t.Fatalf("expected only Kaccha synced when Pakka excluded, got %+v", sumEx.SyncResults)
	}

	// 3. Partial offline resilience: close Kaccha while Pakka is open -> cycle still succeeds cleanly!
	cfg = app.Config()
	cfg.ExcludedCompanies = nil
	if err := app.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	mtKaccha.Close()
	sumPartial, err := app.RunOnceCycle(ctx, false, false)
	if err != nil {
		t.Fatalf("expected cycle to succeed when Pakka is open and Kaccha is closed, got %v", err)
	}
	if len(sumPartial.SyncResults) != 1 || sumPartial.SyncResults[0].IdentityHash != mtPakka.Company.IdentityHash {
		t.Fatalf("expected only reachable Pakka synced, got %+v", sumPartial.SyncResults)
	}
}
