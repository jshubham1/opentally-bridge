package outbox

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/opentally/opentally-bridge/internal/cloud"
	"github.com/opentally/opentally-bridge/internal/store"
	"github.com/opentally/opentally-bridge/internal/tally/mocktally"
)

type stubAckCloud struct {
	acks []cloud.OutboxAckRequest
}

func (s *stubAckCloud) LeaseOutbox(_ context.Context, _ cloud.OutboxLeaseRequest) (*cloud.OutboxLeaseResponse, error) {
	return &cloud.OutboxLeaseResponse{}, nil
}

func (s *stubAckCloud) AckOutbox(_ context.Context, jobID int64, req cloud.OutboxAckRequest) (*cloud.OutboxAckResponse, error) {
	s.acks = append(s.acks, req)
	return &cloud.OutboxAckResponse{JobID: jobID, Status: req.Status}, nil
}

func TestPHPWireContractVoucherCancelAndDeleteGuard(t *testing.T) {
	ctx := context.Background()
	mt := mocktally.New()
	defer mt.Close()

	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cc := &stubAckCloud{}
	exec := NewExecutor(mt.NewClient(0), cc, st)
	env, err := mt.NewClient(0).StartupProbe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	co := store.CompanyState{
		IdentityHash:    mt.Company.IdentityHash,
		TallyCompanyID:  7,
		CompanyGUID:     mt.Company.GUID,
		CompanyNumber:   mt.Company.CompanyNumber,
		CompanyName:     mt.Company.Name,
		GSTIN:           mt.Company.GSTIN,
		StateName:       mt.Company.StateName,
		BooksFrom:       mt.Company.BooksFrom,
		EndingAt:        mt.Company.EndingAt,
		LastVoucherDate: mt.Company.LastVoucherDate,
	}

	// 1. Exact PHP QuotationService / OutboxWriteService "sales" payload with PHP JSON keys!
	phpSalesPayload := json.RawMessage(`{
		"voucher_type": "Sales",
		"voucher_date": "2026-06-20",
		"reference_no": "QTN-2026-001",
		"party_name": "Apex Interior Works",
		"party_gstin": "08AABCS1429B1ZU",
		"place_of_supply": "Rajasthan",
		"allow_round_off_override": true,
		"narration": "Converted from Quotation QTN-2026-001",
		"lines": [
			{"item_name": "Mortise Handle Set Matte Black", "qty": 10, "rate": 998, "unit": "Set"}
		],
		"ledger_entries": [
			{"ledger_name": "Apex Interior Works", "is_party_ledger": true, "is_debit": true, "signed_amount_paise": -1180150},
			{"ledger_name": "Sales Accounts", "is_party_ledger": false, "is_debit": false, "signed_amount_paise": 1000000},
			{"ledger_name": "Output CGST", "is_party_ledger": false, "is_debit": false, "tax_type": "cgst", "signed_amount_paise": 90000},
			{"ledger_name": "Output SGST", "is_party_ledger": false, "is_debit": false, "tax_type": "sgst", "signed_amount_paise": 90000},
			{"ledger_name": "Rounding Adjustment", "is_party_ledger": false, "is_debit": false, "is_round_off": true, "signed_amount_paise": 150}
		]
	}`)

	sum, err := exec.ExecuteLeasedJob(ctx, env, co, cloud.LeasedOutboxJob{
		JobID:          801,
		TallyCompanyID: 7,
		IdempotencyKey: "php-sales-801",
		RemoteID:       "ot-7-sales-php801",
		EntityType:     "sales",
		PostingMode:    "optional",
		VoucherDate:    "2026-06-20",
		LeaseToken:     "lease-801",
		Payload:        phpSalesPayload,
	})
	if err != nil {
		t.Fatalf("PHP sales job error: %v", err)
	}
	if sum.Status != "confirmed" || sum.ReadbackVerdict != "confirmed" {
		t.Fatalf("expected PHP sales job confirmed, got %+v (ack=%+v)", sum, cc.acks[len(cc.acks)-1])
	}
	originalXML := cc.acks[len(cc.acks)-1].RequestXML
	if !strings.Contains(originalXML, "<REFERENCE>QTN-2026-001</REFERENCE>") {
		t.Fatalf("expected reference_no mapped into <REFERENCE>, got:\n%s", originalXML)
	}

	// 2. Exact PHP enqueueCancel() payload (target_tally_guid, original_request_xml, reason)!
	phpCancelPayload, _ := json.Marshal(map[string]any{
		"tally_action":         "Cancel",
		"target_tally_guid":    sum.TallyGUID,
		"voucher_date":         "2026-06-20",
		"reason":               "Customer revised order quantities",
		"original_request_xml": originalXML,
		"remote_id":            "ot-7-sales-php801",
	})
	cancelSum, err := exec.ExecuteLeasedJob(ctx, env, co, cloud.LeasedOutboxJob{
		JobID:          802,
		TallyCompanyID: 7,
		IdempotencyKey: "php-cancel-802",
		RemoteID:       "ot-7-sales-php801",
		EntityType:     "voucher_cancel",
		PostingMode:    "cancel",
		VoucherDate:    "2026-06-20",
		LeaseToken:     "lease-802",
		Payload:        phpCancelPayload,
	})
	if err != nil {
		t.Fatalf("PHP cancel job error: %v", err)
	}
	if cancelSum.Status != "confirmed" || cancelSum.ReadbackVerdict != "cancelled_verified" {
		t.Fatalf("expected PHP cancel confirmed+cancelled_verified, got %+v (ack=%+v)", cancelSum, cc.acks[len(cc.acks)-1])
	}

	// 3. Hard-reject tally_action="delete" across voucher, cancel, ledger, and stock_item!
	for idx, tc := range []struct {
		entityType string
		payload    string
	}{
		{"sales", `{"tally_action":"Delete","voucher_date":"2026-06-20","ledger_entries":[]}`},
		{"voucher_cancel", `{"tally_action":"Delete","target_tally_guid":"g1","original_request_xml":"<ENVELOPE/>"}`},
		{"ledger", `{"tally_action":"delete","name":"Evil Ledger","parent_group":"Sundry Debtors"}`},
		{"stock_item", `{"tally_action":"DELETE","name":"Evil Item","base_unit":"Pcs"}`},
	} {
		delSum, err := exec.ExecuteLeasedJob(ctx, env, co, cloud.LeasedOutboxJob{
			JobID:          int64(810 + idx),
			TallyCompanyID: 7,
			IdempotencyKey: "del-" + tc.entityType,
			RemoteID:       "ot-del-" + tc.entityType,
			EntityType:     tc.entityType,
			PostingMode:    "optional",
			LeaseToken:     "lease-del",
			Payload:        json.RawMessage(tc.payload),
		})
		if err != nil {
			t.Fatalf("delete guard %s returned err: %v", tc.entityType, err)
		}
		if delSum.Status != "failed" || delSum.ErrorCode != "DELETE_ACTION_FORBIDDEN" {
			t.Fatalf("expected DELETE_ACTION_FORBIDDEN for %s, got %+v", tc.entityType, delSum)
		}
	}
}
