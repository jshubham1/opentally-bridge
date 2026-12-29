package syncer

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/opentally/opentally-bridge/internal/cloud"
	"github.com/opentally/opentally-bridge/internal/store"
	"github.com/opentally/opentally-bridge/internal/tally/mocktally"
)

type spyCloudSink struct {
	syncEnabled      bool
	mastersCalls     int
	vouchersCalls    int
	balancesCalls    int
	lastBalancesReq  cloud.IngestBalancesRequest
	lastReportsReq   cloud.IngestReportsRequest
}

func (s *spyCloudSink) RegisterCompany(_ context.Context, req cloud.CompanyRegisterRequest) (*cloud.CompanyRegisterResponse, error) {
	return &cloud.CompanyRegisterResponse{
		TallyCompanyID: 42,
		CompanyGUID:    req.CompanyGUID,
		CompanyNumber:  req.CompanyNumber,
		Name:           req.Name,
		SyncEnabled:    s.syncEnabled,
	}, nil
}
func (s *spyCloudSink) IngestMasters(_ context.Context, _ string, _ cloud.IngestMastersRequest) (*cloud.IngestResponse, error) {
	s.mastersCalls++
	return &cloud.IngestResponse{Status: "ok", CursorAdvanced: true}, nil
}
func (s *spyCloudSink) IngestVouchers(_ context.Context, _ string, _ cloud.IngestVouchersRequest) (*cloud.IngestResponse, error) {
	s.vouchersCalls++
	return &cloud.IngestResponse{Status: "ok", CursorAdvanced: true}, nil
}
func (s *spyCloudSink) IngestBalances(_ context.Context, _ string, req cloud.IngestBalancesRequest) (*cloud.IngestResponse, error) {
	s.balancesCalls++
	s.lastBalancesReq = req
	return &cloud.IngestResponse{Status: "ok"}, nil
}
func (s *spyCloudSink) IngestReconcile(_ context.Context, _ string, _ cloud.IngestReconcileRequest) (*cloud.IngestResponse, error) {
	return &cloud.IngestResponse{Status: "ok"}, nil
}
func (s *spyCloudSink) IngestReports(_ context.Context, _ string, req cloud.IngestReportsRequest) (*cloud.IngestResponse, error) {
	s.lastReportsReq = req
	return &cloud.IngestResponse{Status: "ok"}, nil
}

func TestSyncEnabledFalseSkipsSyncAndBillLedgerGUIDFallback(t *testing.T) {
	ctx := context.Background()
	mt := mocktally.New()
	defer mt.Close()

	// 1. When SyncEnabled=false, SyncCompanyCycle must NOT ingest masters/vouchers/balances/reports.
	st1, _ := store.Open(ctx, ":memory:")
	defer st1.Close()
	sinkPaused := &spyCloudSink{syncEnabled: false}
	syn1 := New(mt.NewClient(0), sinkPaused, st1, Config{})
	res, err := syn1.SyncCompanyCycle(ctx, mt.Company, true)
	if err != nil {
		t.Fatalf("paused sync returned error: %v", err)
	}
	if sinkPaused.mastersCalls != 0 || sinkPaused.vouchersCalls != 0 || sinkPaused.balancesCalls != 0 || res.ReportsSynced != 0 {
		t.Fatalf("sync_enabled=false must skip all ingest calls, got m=%d v=%d b=%d r=%d", sinkPaused.mastersCalls, sinkPaused.vouchersCalls, sinkPaused.balancesCalls, res.ReportsSynced)
	}

	// 2. When a PendingBill arrives from Tally with empty LedgerGUID, SyncBalancesAndBills
	// fills LedgerGUID by matching PartyName against ledgerBals so PHP never 422s!
	mt.Bills[0].LedgerGUID = ""
	st2, _ := store.Open(ctx, ":memory:")
	defer st2.Close()
	sinkActive := &spyCloudSink{syncEnabled: true}
	syn2 := New(mt.NewClient(0), sinkActive, st2, Config{})
	if _, err := syn2.SyncCompanyCycle(ctx, mt.Company, true); err != nil {
		t.Fatalf("active sync failed: %v", err)
	}
	if len(sinkActive.lastBalancesReq.Bills) == 0 || sinkActive.lastBalancesReq.Bills[0].LedgerGUID != "led-buyer-1" {
		t.Fatalf("expected PendingBill.LedgerGUID populated from ledgerBals, got %+v", sinkActive.lastBalancesReq.Bills)
	}
	if len(sinkActive.lastReportsReq.Reports) == 0 || sinkActive.lastReportsReq.Reports[0].PayloadJSON == "" {
		t.Fatalf("expected ReportSnapshotPayload.PayloadJSON populated for verbatim PHP checksum check")
	}

	// 3. Verify IngestResponse unmarshals PHP's `idempotent_replay` JSON field.
	var ir cloud.IngestResponse
	if err := json.Unmarshal([]byte(`{"status":"ok","idempotent_replay":true}`), &ir); err != nil || !ir.Replayed {
		t.Fatalf("expected idempotent_replay=true decoded into IngestResponse.Replayed, got %+v err=%v", ir, err)
	}
}
