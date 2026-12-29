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
