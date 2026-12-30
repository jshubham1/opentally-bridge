package syncer_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/opentally/opentally-bridge/internal/cloud"
	"github.com/opentally/opentally-bridge/internal/store"
	"github.com/opentally/opentally-bridge/internal/syncer"
	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
	"github.com/opentally/opentally-bridge/internal/tally/mocktally"
	"github.com/opentally/opentally-bridge/internal/tally/parsers"
)

type recordingSink struct {
	mu                 sync.Mutex
	nextCompanyID      int64
	companyIDByHash    map[string]int64
	registerReqs       []cloud.CompanyRegisterRequest
	mastersBatches     []cloud.IngestMastersRequest
	voucherBatches     []cloud.IngestVouchersRequest
	balanceBatches     []cloud.IngestBalancesRequest
	reconcileBatches   []cloud.IngestReconcileRequest
	reportBatches      []cloud.IngestReportsRequest
	failNextVouchers   bool
}

func newRecordingSink() *recordingSink {
	return &recordingSink{
		nextCompanyID:   100,
		companyIDByHash: make(map[string]int64),
	}
}

func (r *recordingSink) RegisterCompany(_ context.Context, req cloud.CompanyRegisterRequest) (*cloud.CompanyRegisterResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.registerReqs = append(r.registerReqs, req)
	hash := tally.CompanyIdentityHash(req.CompanyGUID, req.CompanyNumber, req.BooksFrom)
	id, ok := r.companyIDByHash[hash]
	if !ok {
		r.nextCompanyID++
		id = r.nextCompanyID
		r.companyIDByHash[hash] = id
	}
	return &cloud.CompanyRegisterResponse{
		TallyCompanyID: id,
		IdentityHash:   hash,
		CompanyGUID:    req.CompanyGUID,
		CompanyNumber:  req.CompanyNumber,
		Name:           req.Name,
		BooksFrom:      req.BooksFrom,
		SyncEnabled:    true,
	}, nil
}

func (r *recordingSink) IngestMasters(_ context.Context, _ string, req cloud.IngestMastersRequest) (*cloud.IngestResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mastersBatches = append(r.mastersBatches, req)
	return &cloud.IngestResponse{Status: "ok", CursorAdvanced: true, LastMasterAlterID: req.AlterIDTo}, nil
}

func (r *recordingSink) IngestVouchers(_ context.Context, _ string, req cloud.IngestVouchersRequest) (*cloud.IngestResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failNextVouchers {
		r.failNextVouchers = false
		return nil, errors.New("simulated cloud 500 before ACK")
	}
	r.voucherBatches = append(r.voucherBatches, req)
	return &cloud.IngestResponse{Status: "ok", RowsUpserted: len(req.Vouchers), CursorAdvanced: true, LastVoucherAlterID: req.AlterIDTo}, nil
}

func (r *recordingSink) IngestBalances(_ context.Context, _ string, req cloud.IngestBalancesRequest) (*cloud.IngestResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.balanceBatches = append(r.balanceBatches, req)
	return &cloud.IngestResponse{Status: "ok"}, nil
}

func (r *recordingSink) IngestReconcile(_ context.Context, _ string, req cloud.IngestReconcileRequest) (*cloud.IngestResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reconcileBatches = append(r.reconcileBatches, req)
	return &cloud.IngestResponse{Status: "ok", RowsDeleted: len(req.DeletedVoucherGUIDs)}, nil
}

func (r *recordingSink) IngestReports(_ context.Context, _ string, req cloud.IngestReportsRequest) (*cloud.IngestResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reportBatches = append(r.reportBatches, req)
	return &cloud.IngestResponse{Status: "ok"}, nil
}

func TestPlanDateBatchesAvoidsSparseAlterIDGaps(t *testing.T) {
	counts := []parsers.DateVoucherCount{
		{Date: "20260401", Count: 200},
		{Date: "20260415", Count: 250},
		{Date: "20260501", Count: 150},
		{Date: "20260610", Count: 300},
		{Date: "20260611", Count: 600}, // Single busy day > 500 stays isolated in its own window
	}
	windows := syncer.PlanDateBatches(counts, 500)
	if len(windows) != 3 {
		t.Fatalf("expected 3 packed date windows, got %d: %+v", len(windows), windows)
	}
	if windows[0].From != "20260401" || windows[0].To != "20260415" || windows[0].Count != 450 {
		t.Fatalf("unexpected window 0: %+v", windows[0])
	}
	if windows[1].From != "20260501" || windows[1].To != "20260610" || windows[1].Count != 450 {
		t.Fatalf("unexpected window 1: %+v", windows[1])
	}
	if windows[2].From != "20260611" || windows[2].To != "20260611" || windows[2].Count != 600 {
		t.Fatalf("unexpected window 2: %+v", windows[2])
	}
}

func TestSyncOnceAtomicCursorCommitAndAll13ReportsAndPairedExtent(t *testing.T) {
	ctx := context.Background()
	mock := mocktally.New()
	defer mock.Close()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "sync.db"))
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}
	defer st.Close()

	sink := newRecordingSink()
	s := syncer.New(mock.NewClient(0), sink, st, syncer.Config{
		MaxChunkRows:  500,
		FollowUpDelay: 5 * time.Second,
	})

	// 1. Atomic post-ACK rule: fail voucher cloud ingest -> voucher watermark MUST NOT advance!
	sink.failNextVouchers = true
	if _, err := s.SyncOnce(ctx, false); err == nil {
		t.Fatalf("expected SyncOnce to fail when voucher ingest fails")
	}
	coSt, err := st.GetCompanyState(ctx, mock.Company.IdentityHash)
	if err != nil {
		t.Fatalf("GetCompanyState failed: %v", err)
	}
	if coSt.LastMasterAlterID != mock.Company.AltMstID {
		t.Fatalf("master watermark should have committed (%d), got %d", mock.Company.AltMstID, coSt.LastMasterAlterID)
	}
	if coSt.LastVoucherAlterID != 0 {
		t.Fatalf("voucher watermark MUST NOT advance without cloud ACK; got %d", coSt.LastVoucherAlterID)
	}

	// 2. Retry SyncOnce WITH reports -> succeeds, commits voucher watermark, refreshes balances & all 13 reports!
	results, err := s.SyncOnce(ctx, true)
	if err != nil {
		t.Fatalf("SyncOnce failed: %v", err)
	}
	if len(results) != 1 || results[0].VouchersSynced != 2 || !results[0].BalancesRefreshed || results[0].ReportsSynced != 13 {
		t.Fatalf("unexpected sync result: %+v", results)
	}
	coSt, _ = st.GetCompanyState(ctx, mock.Company.IdentityHash)
	if coSt.LastVoucherAlterID != mock.Company.AltVchID {
		t.Fatalf("expected voucher watermark %d, got %d", mock.Company.AltVchID, coSt.LastVoucherAlterID)
	}
	if coSt.VoucherNumberingJSON == "[]" || coSt.VoucherNumberingJSON == "" {
		t.Fatalf("expected VOUCHERNUMBERSERIES metadata cached in SQLite")
	}

	// 3. Paired-extent rule for bounded delta: if Tally bumps AltVchId mid-delta,
	// commit openingExtent AND schedule 5s follow-up (NeedsFollowUp=true)!
	mock.Company.AltVchID = 360
	mock.Vouchers = append(mock.Vouchers, mocktally.StoredVoucher{
		GUID: "vch-new-3", MasterID: 1003, AlterID: 360, Date: "20260616",
		VoucherTypeName: "Receipt", VoucherParent: "Receipt", VoucherNumber: "RCPT/002",
		AccountingMode: true,
		LedgerEntries: []parsers.VoucherLedgerEntry{
			{EntryIndex: 0, LedgerName: "Apex Interior Works", IsPartyLedger: true, SignedPaise: 100000},
			{EntryIndex: 1, LedgerName: "Primary Bank Current A/c", IsDebit: true, SignedPaise: -100000},
		},
	})
	mock.MutateAltVchOnNextRead = true // Simulates live counter billing mid-export!
	res2, err := s.SyncCompanyCycle(ctx, mock.Company, false)
	if err != nil {
		t.Fatalf("bounded delta with mid-read mutation should still commit openingExtent cleanly: %v", err)
	}
	if !res2.NeedsFollowUp || res2.FollowUpAfter != 5*time.Second {
		t.Fatalf("expected NeedsFollowUp=true (5s), got %+v", res2)
	}
	coSt, _ = st.GetCompanyState(ctx, mock.Company.IdentityHash)
	if coSt.LastVoucherAlterID != 360 {
		t.Fatalf("expected watermark committed at openingExtent 360, got %d", coSt.LastVoucherAlterID)
	}

	// 4. Paired-extent STRICT rule for point-in-time snapshots (Balances & Reports):
	// Mid-read mutation MUST discard snapshot and return ErrExtentChanged (zero corrupt upload)!
	beforeBalCount := len(sink.balanceBatches)
	mock.MutateAltVchOnNextRead = true
	if err := s.SyncBalancesAndBills(ctx, coSt, mock.Company, "20260401", "20270331"); !errors.Is(err, syncer.ErrExtentChanged) {
		t.Fatalf("expected ErrExtentChanged on mid-read balance mutation, got %v", err)
	}
	if len(sink.balanceBatches) != beforeBalCount {
		t.Fatalf("corrupt balance snapshot was uploaded despite extent change!")
	}

	beforeRptCount := len(sink.reportBatches)
	mock.MutateAltVchOnNextRead = true
	if _, err := s.SyncReports(ctx, coSt, mock.Company, "20260401", "20270331", []envelopes.ReportType{envelopes.ReportProfitAndLoss}); !errors.Is(err, syncer.ErrExtentChanged) {
		t.Fatalf("expected ErrExtentChanged on mid-read report mutation, got %v", err)
	}
	if len(sink.reportBatches) != beforeRptCount {
		t.Fatalf("corrupt report snapshot was uploaded despite extent change!")
	}
}

func Test3TierReconciliationBackupRollbackAndFYSplit(t *testing.T) {
	ctx := context.Background()
	mock := mocktally.New()
	defer mock.Close()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "recon.db"))
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}
	defer st.Close()

	sink := newRecordingSink()
	s := syncer.New(mock.NewClient(0), sink, st, syncer.Config{})

	// Initial sync + baseline monthly SHA-256 buckets.
	if _, err := s.SyncOnce(ctx, false); err != nil {
		t.Fatalf("initial SyncOnce failed: %v", err)
	}
	coSt, _ := st.GetCompanyState(ctx, mock.Company.IdentityHash)
	if del, shifts, err := s.ReconcileCompany(ctx, coSt, mock.Company, "20260401", "20270331", true); err != nil || del != 0 || shifts != 0 {
		t.Fatalf("baseline reconcile should detect 0 diffs, got del=%d shifts=%d err=%v", del, shifts, err)
	}

	// Tier-2: Simulate Alt+D hard delete of vch-rcpt-2 AND Automatic _vchnumber shift on vch-inv-1!
	mock.SimulateAltD("vch-rcpt-2")
	mock.SimulateAutoRenumberShift("vch-inv-1", "INV/26-27/0099")

	del, shifts, err := s.ReconcileCompany(ctx, coSt, mock.Company, "20260401", "20270331", true)
	if err != nil {
		t.Fatalf("ReconcileCompany failed: %v", err)
	}
	if del != 1 || shifts != 1 {
		t.Fatalf("expected 1 Alt+D tombstone and 1 _vchnumber shift, got del=%d shifts=%d", del, shifts)
	}
	lastRec := sink.reconcileBatches[len(sink.reconcileBatches)-1]
	if len(lastRec.DeletedVoucherGUIDs) != 1 || lastRec.DeletedVoucherGUIDs[0] != "vch-rcpt-2" {
		t.Fatalf("expected deleted tombstone vch-rcpt-2, got %+v", lastRec.DeletedVoucherGUIDs)
	}
	if len(lastRec.VoucherNumberPatches) != 1 || lastRec.VoucherNumberPatches[0].VoucherNumber != "INV/26-27/0099" {
		t.Fatalf("expected _vchnumber patch INV/26-27/0099, got %+v", lastRec.VoucherNumberPatches)
	}

	// Tier-3: Closing-Balance Checksum Guardrail triggers automatic Tier-2 sweep when drift > 1 paise!
	mock.SimulateAltD("vch-inv-1")
	mock.SimulateLedgerDrift("led-buyer-1", -50000)
	authBals := []parsers.LedgerBalance{{
		GUID:                "led-buyer-1",
		OpeningBalancePaise: 0,
		ClosingBalancePaise: -1168800,
	}}
	drifted, trigDel, _, err := s.CheckClosingBalanceDrift(ctx, coSt, mock.Company, "20260401", "20270331", authBals, map[string]int64{
		"led-buyer-1": -1118800, // 50000 paise drift > 1 paise threshold!
	})
	if err != nil || len(drifted) != 1 || trigDel != 1 {
		t.Fatalf("expected Tier-3 drift to trigger Tier-2 sweep removing vch-inv-1, got drifted=%v del=%d err=%v", drifted, trigDel, err)
	}

	// Backup-Rollback Detection (AltVchID < stored cursor on SAME identity_hash).
	mock.SimulateBackupRollback(50, 100)
	rbRes, err := s.SyncCompanyCycle(ctx, mock.Company, false)
	if err != nil {
		t.Fatalf("backup rollback sync failed: %v", err)
	}
	if !rbRes.BackupRollback {
		t.Fatalf("expected BackupRollback=true")
	}

	// FY-Split Detection (new GUID + new BooksFrom -> brand-new identity_hash).
	oldHash := mock.Company.IdentityHash
	mock.SimulateFYSplit("new-fy-2027-guid", "20270401", "20280331")
	if mock.Company.IdentityHash == oldHash {
		t.Fatalf("FY split should produce a distinct identity_hash")
	}
	fyRes, err := s.SyncCompanyCycle(ctx, mock.Company, false)
	if err != nil {
		t.Fatalf("FY split sync failed: %v", err)
	}
	if !fyRes.FYSplitDetected || fyRes.IdentityHash == oldHash {
		t.Fatalf("expected FYSplitDetected=true with new identity_hash, got %+v", fyRes)
	}
}

func TestIdlePollFastPathSkipsRegisterAndBookExtent(t *testing.T) {
	if syncer.DefaultFollowUpDelay != 30*time.Second {
		t.Fatalf("expected DefaultFollowUpDelay=30s, got %v", syncer.DefaultFollowUpDelay)
	}
	if syncer.DefaultMaxChunkRows != 200 {
		t.Fatalf("expected DefaultMaxChunkRows=200, got %d", syncer.DefaultMaxChunkRows)
	}

	ctx := context.Background()
	mock := mocktally.New()
	defer mock.Close()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "idle.db"))
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}
	defer st.Close()

	sink := newRecordingSink()
	session := syncer.NewSessionRegistry()
	s := syncer.New(mock.NewClient(0), sink, st, syncer.Config{Session: session})

	// 1. Initial sync registers company with SourcePort/SourceLabel and commits watermarks.
	res1, err := s.SyncCompanyCycleWithOptions(ctx, mock.Company, syncer.CycleOptions{
		SourcePort:  9001,
		SourceLabel: "Kaccha Tally",
	})
	if err != nil {
		t.Fatalf("initial sync failed: %v", err)
	}
	if res1.IdleSkipped || res1.SourcePort != 9001 || res1.SourceLabel != "Kaccha Tally" {
		t.Fatalf("unexpected initial cycle result: %+v", res1)
	}
	if len(sink.registerReqs) != 1 || sink.registerReqs[0].SourcePort != 9001 || sink.registerReqs[0].SourceLabel != "Kaccha Tally" {
		t.Fatalf("expected SourcePort=9001 & SourceLabel in RegisterCompany, got %+v", sink.registerReqs)
	}

	// 2. Idle tick (same session, unchanged AlterIDs) MUST skip RegisterCompany AND both fetchExtent calls!
	mock.ClearRequests()
	sink.registerReqs = nil
	s2 := syncer.New(mock.NewClient(0), sink, st, syncer.Config{Session: session})
	res2, err := s2.SyncCompanyCycleWithOptions(ctx, mock.Company, syncer.CycleOptions{
		SourcePort:  9001,
		SourceLabel: "Kaccha Tally",
	})
	if err != nil {
		t.Fatalf("idle sync failed: %v", err)
	}
	if !res2.IdleSkipped {
		t.Fatalf("expected IdleSkipped=true on unchanged AlterIDs, got %+v", res2)
	}
	if len(sink.registerReqs) != 0 {
		t.Fatalf("expected 0 RegisterCompany calls on idle tick, got %d", len(sink.registerReqs))
	}
	if got := len(mock.Requests()); got != 0 {
		t.Fatalf("expected 0 Tally fetchExtent requests on idle tick, got %d", got)
	}

	// 3. ForceReRegister with unchanged AlterIDs runs opening fetchExtent ONLY (skips closing fetchExtent!).
	mock.ClearRequests()
	sink.registerReqs = nil
	res3, err := s2.SyncCompanyCycleWithOptions(ctx, mock.Company, syncer.CycleOptions{
		ForceReRegister: true,
		SourcePort:      9001,
		SourceLabel:     "Kaccha Tally",
	})
	if err != nil {
		t.Fatalf("force re-register sync failed: %v", err)
	}
	if res3.IdleSkipped || len(sink.registerReqs) != 1 {
		t.Fatalf("expected 1 RegisterCompany on ForceReRegister, got idle=%v regs=%d", res3.IdleSkipped, len(sink.registerReqs))
	}
	if got := len(mock.Requests()); got != 1 {
		t.Fatalf("expected strictly 1 opening fetchExtent (closing skipped when unchanged), got %d", got)
	}
}
