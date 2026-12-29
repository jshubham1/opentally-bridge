package outbox_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/opentally/opentally-bridge/internal/cloud"
	"github.com/opentally/opentally-bridge/internal/outbox"
	"github.com/opentally/opentally-bridge/internal/store"
	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
	"github.com/opentally/opentally-bridge/internal/tally/mocktally"
	"github.com/opentally/opentally-bridge/internal/tally/parsers"
)

type fakeCloudOutbox struct {
	mu      sync.Mutex
	pending []cloud.LeasedOutboxJob
	acks    map[int64]cloud.OutboxAckRequest
}

func newFakeCloudOutbox() *fakeCloudOutbox {
	return &fakeCloudOutbox{acks: make(map[int64]cloud.OutboxAckRequest)}
}

func (f *fakeCloudOutbox) Enqueue(jobs ...cloud.LeasedOutboxJob) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending = append(f.pending, jobs...)
}

func (f *fakeCloudOutbox) LeaseOutbox(_ context.Context, _ cloud.OutboxLeaseRequest) (*cloud.OutboxLeaseResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.pending
	f.pending = nil
	return &cloud.OutboxLeaseResponse{Jobs: out}, nil
}

func (f *fakeCloudOutbox) AckOutbox(_ context.Context, jobID int64, req cloud.OutboxAckRequest) (*cloud.OutboxAckResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.acks[jobID] = req
	return &cloud.OutboxAckResponse{JobID: jobID, Status: req.Status}, nil
}

func setupCompanyState(t *testing.T, ctx context.Context, st *store.Store, mock *mocktally.Server) store.CompanyState {
	t.Helper()
	vtJSON, _ := json.Marshal(mock.VoucherTypes)
	co := store.CompanyState{
		IdentityHash:         mock.Company.IdentityHash,
		TallyCompanyID:       1,
		CompanyGUID:          mock.Company.GUID,
		CompanyNumber:        mock.Company.CompanyNumber,
		CompanyName:          mock.Company.Name,
		BooksFrom:            mock.Company.BooksFrom,
		StartingFrom:         mock.Company.StartingFrom,
		EndingAt:             mock.Company.EndingAt,
		LastVoucherDate:      mock.Company.LastVoucherDate, // "20260615"
		MinWritableDate:      "20260601",
		VoucherNumberingJSON: string(vtJSON),
	}
	if err := st.UpsertCompanyState(ctx, co); err != nil {
		t.Fatalf("UpsertCompanyState failed: %v", err)
	}
	return co
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	return b
}

func TestOutboxAll14VouchersMastersSafeCancelAndReadBack(t *testing.T) {
	ctx := context.Background()
	mock := mocktally.New()
	defer mock.Close()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "outbox.db"))
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}
	defer st.Close()

	co := setupCompanyState(t, ctx, st, mock)
	cc := newFakeCloudOutbox()
	exec := outbox.NewExecutor(mock.NewClient(0), cc, st)
	env := &tally.Environment{SchemaProfile: tally.SchemaPrime3Plus}

	// Queue all 14 Livekeeping voucher types cleanly!
	voucherPayloads := []envelopes.VoucherWriteRequest{
		{
			CompanyName: co.CompanyName, CompanyStateCode: "08", EntityType: envelopes.VoucherSalesInvoice,
			VoucherTypeName: "Tax Invoice", // Auto Retain series (client VoucherNumber will be stripped cleanly!)
			RemoteID: "ot-1-sinv-1", Date: "20260615", VoucherNumber: "CLIENT-IGNORED", IsOptional: true,
			PartyLedgerName: "Apex Interior Works", PartyGSTIN: "08AABCS1429B1ZU", PlaceOfSupply: "Rajasthan",
			LedgerEntries: []envelopes.VoucherLedgerLeg{
				{LedgerName: "Apex Interior Works", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -1180000},
				{LedgerName: "Output CGST 9%", IsDeemedPositive: false, TaxComponent: "cgst", AmountPaise: 90000},
				{LedgerName: "Output SGST 9%", IsDeemedPositive: false, TaxComponent: "sgst", AmountPaise: 90000},
			},
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Mortise Handle Set Matte Black", IsDeemedPositive: false, ActualQty: "10 Set", BilledQty: "10 Set", AccountingLedgerName: "Sales GST 18%", AmountPaise: 1000000},
			},
		},
		{
			CompanyName: co.CompanyName, EntityType: envelopes.VoucherQuotation, RemoteID: "ot-1-qtn-2", Date: "20260615",
			PartyLedgerName: "Apex Interior Works",
			LedgerEntries:   []envelopes.VoucherLedgerLeg{{LedgerName: "Apex Interior Works", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -500000}},
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Mortise Handle Set Matte Black", IsDeemedPositive: false, AccountingLedgerName: "Sales GST 18%", AmountPaise: 500000},
			},
		},
		{
			CompanyName: co.CompanyName, EntityType: envelopes.VoucherSalesOrder, RemoteID: "ot-1-so-3", Date: "20260615", IsOptional: true,
			PartyLedgerName: "Apex Interior Works",
			LedgerEntries:   []envelopes.VoucherLedgerLeg{{LedgerName: "Apex Interior Works", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -500000}},
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Mortise Handle Set Matte Black", IsDeemedPositive: false, AccountingLedgerName: "Sales GST 18%", AmountPaise: 500000},
			},
		},
		{
			CompanyName: co.CompanyName, EntityType: envelopes.VoucherDeliveryNote, RemoteID: "ot-1-dn-4", Date: "20260615", IsOptional: true,
			PartyLedgerName: "Apex Interior Works",
			LedgerEntries:   []envelopes.VoucherLedgerLeg{{LedgerName: "Apex Interior Works", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -500000}},
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Mortise Handle Set Matte Black", IsDeemedPositive: false, AccountingLedgerName: "Sales GST 18%", AmountPaise: 500000},
			},
		},
		{
			CompanyName: co.CompanyName, EntityType: envelopes.VoucherCreditNote, RemoteID: "ot-1-cn-5", Date: "20260615", IsOptional: true,
			PartyLedgerName: "Apex Interior Works", OrigVoucherNo: "INV/001", OrigVoucherDate: "20260610",
			LedgerEntries: []envelopes.VoucherLedgerLeg{{LedgerName: "Apex Interior Works", IsDeemedPositive: false, IsPartyLedger: true, AmountPaise: 200000}},
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Mortise Handle Set Matte Black", IsDeemedPositive: true, AccountingLedgerName: "Sales GST 18%", AmountPaise: -200000},
			},
		},
		{
			CompanyName: co.CompanyName, EntityType: envelopes.VoucherReceipt, RemoteID: "ot-1-rcpt-6", Date: "20260616",
			PartyLedgerName: "Apex Interior Works",
			LedgerEntries: []envelopes.VoucherLedgerLeg{
				{LedgerName: "Apex Interior Works", IsDeemedPositive: false, IsPartyLedger: true, AmountPaise: 300000},
				{LedgerName: "Primary Bank Current A/c", IsDeemedPositive: true, AmountPaise: -300000},
			},
		},
		{
			CompanyName: co.CompanyName, EntityType: envelopes.VoucherPurchase, RemoteID: "ot-1-purc-7", Date: "20260616", IsOptional: true,
			PartyLedgerName: "Precision Fittings Co",
			LedgerEntries:   []envelopes.VoucherLedgerLeg{{LedgerName: "Precision Fittings Co", IsDeemedPositive: false, IsPartyLedger: true, AmountPaise: 500000}},
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Soft Close Hinge 110deg", IsDeemedPositive: true, AccountingLedgerName: "Purchase IGST 18%", AmountPaise: -500000},
			},
		},
		{
			CompanyName: co.CompanyName, EntityType: envelopes.VoucherPurchaseOrder, RemoteID: "ot-1-po-8", Date: "20260616", IsOptional: true,
			PartyLedgerName: "Precision Fittings Co",
			LedgerEntries:   []envelopes.VoucherLedgerLeg{{LedgerName: "Precision Fittings Co", IsDeemedPositive: false, IsPartyLedger: true, AmountPaise: 500000}},
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Soft Close Hinge 110deg", IsDeemedPositive: true, AccountingLedgerName: "Purchase IGST 18%", AmountPaise: -500000},
			},
		},
		{
			CompanyName: co.CompanyName, EntityType: envelopes.VoucherReceiptNote, RemoteID: "ot-1-rn-9", Date: "20260616", IsOptional: true,
			PartyLedgerName: "Precision Fittings Co",
			LedgerEntries:   []envelopes.VoucherLedgerLeg{{LedgerName: "Precision Fittings Co", IsDeemedPositive: false, IsPartyLedger: true, AmountPaise: 500000}},
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Soft Close Hinge 110deg", IsDeemedPositive: true, AccountingLedgerName: "Purchase IGST 18%", AmountPaise: -500000},
			},
		},
		{
			CompanyName: co.CompanyName, EntityType: envelopes.VoucherDebitNote, RemoteID: "ot-1-dbn-10", Date: "20260616", IsOptional: true,
			PartyLedgerName: "Precision Fittings Co",
			LedgerEntries:   []envelopes.VoucherLedgerLeg{{LedgerName: "Precision Fittings Co", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -100000}},
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Soft Close Hinge 110deg", IsDeemedPositive: false, AccountingLedgerName: "Purchase IGST 18%", AmountPaise: 100000},
			},
		},
		{
			CompanyName: co.CompanyName, EntityType: envelopes.VoucherPayment, RemoteID: "ot-1-paym-11", Date: "20260616", IsOptional: true,
			PartyLedgerName: "Precision Fittings Co",
			LedgerEntries: []envelopes.VoucherLedgerLeg{
				{LedgerName: "Precision Fittings Co", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -200000},
				{LedgerName: "Primary Bank Current A/c", IsDeemedPositive: false, AmountPaise: 200000},
			},
		},
		{
			CompanyName: co.CompanyName, EntityType: envelopes.VoucherContra, RemoteID: "ot-1-cntr-12", Date: "20260616", IsOptional: true,
			LedgerEntries: []envelopes.VoucherLedgerLeg{
				{LedgerName: "Cash", IsDeemedPositive: false, AmountPaise: 100000},
				{LedgerName: "Primary Bank Current A/c", IsDeemedPositive: true, AmountPaise: -100000},
			},
		},
		{
			CompanyName: co.CompanyName, EntityType: envelopes.VoucherJournal, RemoteID: "ot-1-jrnl-13", Date: "20260616", IsOptional: true,
			LedgerEntries: []envelopes.VoucherLedgerLeg{
				{LedgerName: "Discount Allowed", IsDeemedPositive: true, AmountPaise: -5000},
				{LedgerName: "Apex Interior Works", IsDeemedPositive: false, IsPartyLedger: true, AmountPaise: 5000},
			},
		},
		{
			CompanyName: co.CompanyName, EntityType: envelopes.VoucherStockJournal, RemoteID: "ot-1-sj-14", Date: "20260616", IsOptional: true,
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Mortise Handle Set Matte Black", Direction: "out", IsDeemedPositive: false, AmountPaise: 95000},
				{StockItemName: "Mortise Handle Set Matte Black", Direction: "in", IsDeemedPositive: true, AmountPaise: -95000},
			},
		},
	}

	for i, vp := range voucherPayloads {
		jobID := int64(100 + i)
		mode := "optional"
		if !vp.IsOptional && vp.EntityType != envelopes.VoucherQuotation {
			mode = "regular"
		}
		cc.Enqueue(cloud.LeasedOutboxJob{
			JobID:          jobID,
			TallyCompanyID: 1,
			IdempotencyKey: vp.RemoteID,
			RemoteID:       vp.RemoteID,
			EntityType:     string(vp.EntityType),
			PostingMode:    mode,
			VoucherDate:    vp.Date,
			LeaseToken:     "lease-" + vp.RemoteID,
			Payload:        mustJSON(t, vp),
		})
	}

	// Enqueue Party Ledger + Stock Item creates (Mock Tally returns LASTMID=0 -> read-back MUST capture GUID & MasterID!).
	cc.Enqueue(
		cloud.LeasedOutboxJob{
			JobID: 201, TallyCompanyID: 1, IdempotencyKey: "ot-led-201", RemoteID: "ot-led-201",
			EntityType: "ledger", PostingMode: "regular", LeaseToken: "lease-201",
			Payload: mustJSON(t, envelopes.LedgerWriteRequest{
				CompanyName: co.CompanyName, RemoteID: "ot-led-201", Name: "Horizon Builders", Parent: "Sundry Debtors",
				ApplicableFrom: "20260401", State: "Rajasthan", GSTRegistrationType: "Unregistered/Consumer",
			}),
		},
		cloud.LeasedOutboxJob{
			JobID: 202, TallyCompanyID: 1, IdempotencyKey: "ot-si-202", RemoteID: "ot-si-202",
			EntityType: "stock_item", PostingMode: "regular", LeaseToken: "lease-202",
			Payload: mustJSON(t, envelopes.StockItemWriteRequest{
				CompanyName: co.CompanyName, RemoteID: "ot-si-202", Name: "Tower Bolt SS 304 6in", Parent: "Door Hardware",
				BaseUnits: "Pcs", ApplicableFrom: "20260401", GSTApplicable: true, IGSTRate: 18, HSNCode: "83024110",
			}),
		},
	)

	sums, err := exec.ProcessPending(ctx, env, co, 20)
	if err != nil {
		t.Fatalf("ProcessPending failed: %v", err)
	}
	if len(sums) != 16 {
		t.Fatalf("expected 16 executed jobs (14 vouchers + 2 masters), got %d", len(sums))
	}
	for _, s := range sums {
		if s.Status != "confirmed" {
			t.Fatalf("job %d expected confirmed, got status=%s errCode=%s ack=%+v", s.JobID, s.Status, s.ErrorCode, cc.acks[s.JobID])
		}
		if s.TallyGUID == "" || s.TallyMasterID == "" || s.TallyMasterID == "0" {
			t.Fatalf("job %d missing read-back TallyGUID/TallyMasterID: %+v", s.JobID, s)
		}
	}

	// Verify Auto Retain stripped client VoucherNumber on Job 100!
	if strings.Contains(cc.acks[100].RequestXML, "CLIENT-IGNORED") {
		t.Fatalf("Auto Retain series should have omitted client VoucherNumber")
	}

	// Safe Cancel (ACTION="Cancel") on Job 100 using its audited full RequestXML!
	cc.Enqueue(cloud.LeasedOutboxJob{
		JobID: 300, TallyCompanyID: 1, IdempotencyKey: "ot-cancel-300", RemoteID: "ot-1-sinv-1",
		EntityType: "voucher_cancel", PostingMode: "cancel", VoucherDate: "20260615", LeaseToken: "lease-300",
		Payload: mustJSON(t, outbox.CancelPayload{
			CompanyName:     co.CompanyName,
			GUID:            "ot-1-sinv-1",
			RemoteID:        "ot-1-sinv-1",
			VoucherDate:     "20260615",
			OriginalXML:     cc.acks[100].RequestXML,
			CancelNarration: "Safe cancel test",
		}),
	})
	cancelSums, err := exec.ProcessPending(ctx, env, co, 5)
	if err != nil || len(cancelSums) != 1 {
		t.Fatalf("Safe Cancel failed: sums=%+v err=%v", cancelSums, err)
	}
	if cancelSums[0].Status != "confirmed" || cancelSums[0].ReadbackVerdict != "cancelled_verified" {
		t.Fatalf("expected Safe Cancel confirmed/cancelled_verified, got %+v ack=%+v", cancelSums[0], cc.acks[300])
	}
	if cc.acks[300].Counters == nil || cc.acks[300].Counters.Altered != 1 || cc.acks[300].Counters.Cancelled != 0 {
		t.Fatalf("expected empirically verified ALTERED=1/CANCELLED=0 counters, got %+v", cc.acks[300].Counters)
	}
}

func TestOutbox10LayerAntiCorruptionGuardsAndCrashRecovery(t *testing.T) {
	ctx := context.Background()
	mock := mocktally.New()
	defer mock.Close()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "guards.db"))
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}
	defer st.Close()

	co := setupCompanyState(t, ctx, st, mock)
	cc := newFakeCloudOutbox()
	exec := outbox.NewExecutor(mock.NewClient(0), cc, st)
	prodEnv := &tally.Environment{SchemaProfile: tally.SchemaPrime3Plus}

	baseSales := func(remoteID, date string, isOptional bool) envelopes.VoucherWriteRequest {
		return envelopes.VoucherWriteRequest{
			CompanyName: co.CompanyName, EntityType: envelopes.VoucherSalesInvoice,
			VoucherTypeName: "Sales", // Automatic + Auto Renumber!
			RemoteID: remoteID, Date: date, IsOptional: isOptional,
			PartyLedgerName: "Apex Interior Works",
			LedgerEntries:   []envelopes.VoucherLedgerLeg{{LedgerName: "Apex Interior Works", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -100000}},
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Mortise Handle Set Matte Black", IsDeemedPositive: false, AccountingLedgerName: "Sales GST 18%", AmountPaise: 100000},
			},
		}
	}

	// 1. Educational Mode BLOCKS production write when IsSandbox=false!
	eduEnv := &tally.Environment{SchemaProfile: tally.SchemaPrime3Plus, IsEducationalMode: true}
	sum, err := exec.ExecuteLeasedJob(ctx, eduEnv, co, cloud.LeasedOutboxJob{
		JobID: 401, TallyCompanyID: 1, IdempotencyKey: "edu-1", RemoteID: "edu-1",
		EntityType: "sales_invoice", PostingMode: "optional", VoucherDate: "20260601", LeaseToken: "l-401",
		Payload: mustJSON(t, baseSales("edu-1", "20260601", true)),
	})
	if err != nil || sum.ErrorCode != "EDUCATIONAL_MODE_BLOCKED" {
		t.Fatalf("expected EDUCATIONAL_MODE_BLOCKED, got %+v err=%v", sum, err)
	}

	// 2. Closed GST Period Lock (20260525 < min_writable_date 20260601)!
	sum, err = exec.ExecuteLeasedJob(ctx, prodEnv, co, cloud.LeasedOutboxJob{
		JobID: 402, TallyCompanyID: 1, IdempotencyKey: "lock-1", RemoteID: "lock-1",
		EntityType: "sales_invoice", PostingMode: "optional", VoucherDate: "20260525", LeaseToken: "l-402",
		Payload: mustJSON(t, baseSales("lock-1", "20260525", true)),
	})
	if err != nil || sum.ErrorCode != "CLOSED_PERIOD_LOCKED" {
		t.Fatalf("expected CLOSED_PERIOD_LOCKED, got %+v err=%v", sum, err)
	}

	// 3. VOUCHERNUMBERSERIES Auto Renumber BLOCKS back-dated Regular create (20260610 < last_voucher_date 20260615)!
	sum, err = exec.ExecuteLeasedJob(ctx, prodEnv, co, cloud.LeasedOutboxJob{
		JobID: 403, TallyCompanyID: 1, IdempotencyKey: "renum-1", RemoteID: "renum-1",
		EntityType: "sales_invoice", PostingMode: "regular", VoucherDate: "20260610", LeaseToken: "l-403",
		Payload: mustJSON(t, baseSales("renum-1", "20260610", false)),
	})
	if err != nil || sum.ErrorCode != "AUTO_RENUMBER_BACKDATE_BLOCKED" {
		t.Fatalf("expected AUTO_RENUMBER_BACKDATE_BLOCKED, got %+v err=%v", sum, err)
	}

	// 4. Hard-disallowed ACTION="Delete"!
	sum, err = exec.ExecuteLeasedJob(ctx, prodEnv, co, cloud.LeasedOutboxJob{
		JobID: 404, TallyCompanyID: 1, IdempotencyKey: "del-1", RemoteID: "del-1",
		EntityType: "sales_invoice", PostingMode: "delete", VoucherDate: "20260616", LeaseToken: "l-404",
		Payload: mustJSON(t, baseSales("del-1", "20260616", true)),
	})
	if err != nil || sum.ErrorCode != "DELETE_ACTION_FORBIDDEN" {
		t.Fatalf("expected DELETE_ACTION_FORBIDDEN, got %+v err=%v", sum, err)
	}

	// 5. Silent EXCEPTIONS=1 refusal caught cleanly!
	mock.InjectSilentException = true
	sum, err = exec.ExecuteLeasedJob(ctx, prodEnv, co, cloud.LeasedOutboxJob{
		JobID: 405, TallyCompanyID: 1, IdempotencyKey: "exc-1", RemoteID: "exc-1",
		EntityType: "sales_invoice", PostingMode: "optional", VoucherDate: "20260616", LeaseToken: "l-405",
		Payload: mustJSON(t, baseSales("exc-1", "20260616", true)),
	})
	if err != nil || sum.Status != "failed" || sum.ErrorCode != "TALLY_IMPORT_EXCEPTION" {
		t.Fatalf("expected TALLY_IMPORT_EXCEPTION, got %+v err=%v", sum, err)
	}

	// 6. Missing Tally master transitions cleanly to waiting_dependency!
	mock.InjectMissingMasterErr = "Ledger 'Output CGST 9%' does not exist!"
	sum, err = exec.ExecuteLeasedJob(ctx, prodEnv, co, cloud.LeasedOutboxJob{
		JobID: 406, TallyCompanyID: 1, IdempotencyKey: "dep-1", RemoteID: "dep-1",
		EntityType: "sales_invoice", PostingMode: "optional", VoucherDate: "20260616", LeaseToken: "l-406",
		Payload: mustJSON(t, baseSales("dep-1", "20260616", true)),
	})
	if err != nil || sum.Status != "waiting_dependency" || sum.ErrorCode != "MISSING_TALLY_MASTER" {
		t.Fatalf("expected waiting_dependency, got %+v err=%v", sum, err)
	}

	// 7. Fault-Injection Crash Recovery (POSTING -> VERIFYING):
	// Suppose the agent crashed right after POSTing to Tally (so voucher IS already in Tally,
	// and local SQLite still has state=POSTING, must_verify=1). Recovery MUST skip duplicate POST!
	crashReq := baseSales("crash-rec-407", "20260616", true)
	mock.Vouchers = append(mock.Vouchers, mocktally.StoredVoucher{
		GUID: "crash-rec-407", MasterID: 9999, AlterID: 400, RemoteID: "crash-rec-407",
		Date: "20260616", VoucherTypeName: "Sales", VoucherNumber: "INV/CRASH/1",
		PartyName: "Apex Interior Works", IsInvoice: true, IsOptional: true,
		LedgerEntries: []parsers.VoucherLedgerEntry{
			{EntryIndex: 0, LedgerName: "Apex Interior Works", IsPartyLedger: true, IsDebit: true, SignedPaise: -100000},
		},
	})
	if err := st.UpsertOutboxJob(ctx, store.LocalOutboxJob{
		JobID: 407, IdentityHash: co.IdentityHash, TallyCompanyID: 1,
		IdempotencyKey: "crash-rec-407", RemoteID: "crash-rec-407",
		EntityType: "sales_invoice", PostingMode: "optional", VoucherDate: "20260616",
		LeaseToken: "lease-407", State: store.OutboxStatePosting, MustVerify: true,
		PayloadJSON: string(mustJSON(t, crashReq)),
	}); err != nil {
		t.Fatalf("seed crashed local outbox job failed: %v", err)
	}

	beforeVchCount := len(mock.Vouchers)
	recSums, err := exec.RecoverLocalJobs(ctx, prodEnv, co)
	if err != nil || len(recSums) != 1 {
		t.Fatalf("RecoverLocalJobs failed: sums=%+v err=%v", recSums, err)
	}
	if recSums[0].Status != "confirmed" || !recSums[0].SkippedPost {
		t.Fatalf("expected crashed job confirmed with SkippedPost=true (zero duplicate!), got %+v", recSums[0])
	}
	if len(mock.Vouchers) != beforeVchCount {
		t.Fatalf("duplicate voucher was posted during crash recovery! before=%d after=%d", beforeVchCount, len(mock.Vouchers))
	}
}
