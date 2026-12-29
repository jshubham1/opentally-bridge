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
			{"item_name": "Mortise Handle Set Matte Black", "qty": 10, "rate": 1000, "unit": "Set"}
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
	for _, want := range []string{
		"<REFERENCE>QTN-2026-001</REFERENCE>",
		"<ISINVOICE>Yes</ISINVOICE>",
		`<PERSISTEDVIEW>Invoice Voucher View</PERSISTEDVIEW>`,
		"<LEDGERENTRIES.LIST>",
		"<ALLINVENTORYENTRIES.LIST>",
		"<STOCKITEMNAME>Mortise Handle Set Matte Black</STOCKITEMNAME>",
		"<LEDGERNAME>Sales Accounts</LEDGERNAME>",
	} {
		if !strings.Contains(originalXML, want) {
			t.Fatalf("expected PHP sales XML to contain %s, got:\n%s", want, originalXML)
		}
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

func TestPHPWireContractPartyLedgerGSTINAddressAndAlter(t *testing.T) {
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

	// 1. Create Party Ledger using PHP aliases party_gstin + address_text (multiline with CRLF & blank lines).
	createLedgerPayload := json.RawMessage(`{
		"name": "Jaipur Glass & Hardware",
		"parent_group": "Sundry Debtors",
		"party_gstin": "08AABCS1429B1ZU",
		"state_name": "Rajasthan",
		"mobile": "9829099999",
		"email": "orders@jaipurglass.example",
		"address_text": "Shop 12, MI Road\r\n  \nJaipur 302001\n",
		"credit_days": 30
	}`)
	sum, err := exec.ExecuteLeasedJob(ctx, env, co, cloud.LeasedOutboxJob{
		JobID:          901,
		TallyCompanyID: 7,
		IdempotencyKey: "php-led-create-901",
		RemoteID:       "ot-7-led-901",
		EntityType:     "ledger",
		PostingMode:    "regular",
		LeaseToken:     "lease-901",
		Payload:        createLedgerPayload,
	})
	if err != nil {
		t.Fatalf("ledger create error: %v", err)
	}
	if sum.Status != "confirmed" || sum.ReadbackVerdict != "confirmed" {
		t.Fatalf("expected ledger create confirmed, got %+v ack=%+v", sum, cc.acks[len(cc.acks)-1])
	}
	createXML := cc.acks[len(cc.acks)-1].RequestXML
	for _, want := range []string{
		`ACTION="Create"`,
		"<GSTIN>08AABCS1429B1ZU</GSTIN>",
		"<ADDRESS>Shop 12, MI Road</ADDRESS>",
		"<ADDRESS>Jaipur 302001</ADDRESS>",
		"<BILLCREDITPERIOD>30 Days</BILLCREDITPERIOD>",
	} {
		if !strings.Contains(createXML, want) {
			t.Fatalf("ledger create XML missing %s:\n%s", want, createXML)
		}
	}

	// 2. Alter existing Party Ledger using tally_action: "alter" + gstin + address_lines[].
	alterLedgerPayload := json.RawMessage(`{
		"tally_action": "alter",
		"name": "Jaipur Glass & Hardware",
		"parent_group": "Sundry Debtors",
		"gstin": "08AABCS1429B1ZU",
		"state_name": "Rajasthan",
		"mobile": "9829088888",
		"address_lines": ["Plot 45, Vishwakarma Industrial Area", "Jaipur 302013"]
	}`)
	alterSum, err := exec.ExecuteLeasedJob(ctx, env, co, cloud.LeasedOutboxJob{
		JobID:          902,
		TallyCompanyID: 7,
		IdempotencyKey: "php-led-alter-902",
		RemoteID:       "ot-7-led-902",
		EntityType:     "ledger",
		PostingMode:    "regular",
		LeaseToken:     "lease-902",
		Payload:        alterLedgerPayload,
	})
	if err != nil {
		t.Fatalf("ledger alter error: %v", err)
	}
	if alterSum.Status != "confirmed" || alterSum.SkippedPost {
		t.Fatalf("expected ledger alter confirmed with SkippedPost=false, got %+v ack=%+v", alterSum, cc.acks[len(cc.acks)-1])
	}
	alterAck := cc.acks[len(cc.acks)-1]
	if !strings.Contains(alterAck.RequestXML, `ACTION="Alter"`) ||
		!strings.Contains(alterAck.RequestXML, "<ADDRESS>Plot 45, Vishwakarma Industrial Area</ADDRESS>") {
		t.Fatalf("expected ACTION=Alter and updated address_lines:\n%s", alterAck.RequestXML)
	}
	if alterAck.Counters == nil || alterAck.Counters.Altered != 1 || alterAck.Counters.Created != 0 {
		t.Fatalf("expected ALTERED=1/CREATED=0 for ledger alter, got %+v", alterAck.Counters)
	}

	// 3. Alter existing Stock Item using tally_action: "alter".
	alterItemPayload := json.RawMessage(`{
		"tally_action": "alter",
		"name": "Mortise Handle Set Matte Black",
		"stock_group_name": "Door Hardware",
		"base_unit": "Set",
		"hsn_code": "83024190",
		"gst_rate": 18
	}`)
	itemSum, err := exec.ExecuteLeasedJob(ctx, env, co, cloud.LeasedOutboxJob{
		JobID:          903,
		TallyCompanyID: 7,
		IdempotencyKey: "php-si-alter-903",
		RemoteID:       "ot-7-si-903",
		EntityType:     "stock_item",
		PostingMode:    "regular",
		LeaseToken:     "lease-903",
		Payload:        alterItemPayload,
	})
	if err != nil {
		t.Fatalf("stock_item alter error: %v", err)
	}
	if itemSum.Status != "confirmed" || itemSum.SkippedPost {
		t.Fatalf("expected stock_item alter confirmed with SkippedPost=false, got %+v ack=%+v", itemSum, cc.acks[len(cc.acks)-1])
	}
	itemAck := cc.acks[len(cc.acks)-1]
	if !strings.Contains(itemAck.RequestXML, `ACTION="Alter"`) || !strings.Contains(itemAck.RequestXML, "<HSNCODE>83024190</HSNCODE>") {
		t.Fatalf("expected ACTION=Alter and HSN 83024190 on stock_item:\n%s", itemAck.RequestXML)
	}
	if itemAck.Counters == nil || itemAck.Counters.Altered != 1 {
		t.Fatalf("expected ALTERED=1 for stock_item alter, got %+v", itemAck.Counters)
	}
}

func TestPHPWireContractItemInvoiceStockJournalAgstRefBankAndCNDN(t *testing.T) {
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

	// 1. BOQ / Converted Quotation "sales" payload with balanced ledger_entries + lines[] (rate_paise, taxable_paise, godown_name).
	boqSalesPayload := json.RawMessage(`{
		"voucher_type": "Sales",
		"voucher_date": "2026-06-21",
		"reference_no": "BOQ-2026-009",
		"party_name": "Apex Interior Works",
		"party_gstin": "08AABCS1429B1ZU",
		"place_of_supply": "Rajasthan",
		"bill_allocations": [
			{"bill_name": "BOQ-2026-009", "bill_type": "new_ref", "credit_days": 15, "amount_paise": 1770000}
		],
		"lines": [
			{"stock_item_name": "Mortise Handle Set Matte Black", "godown_name": "Main Location", "hsn_code": "83024110", "unit": "Set", "qty": 10, "rate_paise": 100000, "taxable_paise": 1000000},
			{"stock_item_name": "Soft Close Hinge 110deg", "godown_name": "Main Location", "hsn_code": "83024110", "unit": "Pcs", "qty": 20, "rate_paise": 25000, "taxable_paise": 500000}
		],
		"ledger_entries": [
			{"ledger_name": "Apex Interior Works", "is_party_ledger": true, "is_debit": true, "signed_amount_paise": -1770000},
			{"ledger_name": "Sales Accounts", "is_party_ledger": false, "is_debit": false, "signed_amount_paise": 1500000},
			{"ledger_name": "Output CGST", "is_party_ledger": false, "is_debit": false, "tax_type": "cgst", "signed_amount_paise": 135000},
			{"ledger_name": "Output SGST", "is_party_ledger": false, "is_debit": false, "tax_type": "sgst", "signed_amount_paise": 135000}
		]
	}`)
	salesSum, err := exec.ExecuteLeasedJob(ctx, env, co, cloud.LeasedOutboxJob{
		JobID: 911, TallyCompanyID: 7, IdempotencyKey: "php-boq-911", RemoteID: "ot-7-boq-911",
		EntityType: "sales", PostingMode: "optional", VoucherDate: "2026-06-21", LeaseToken: "lease-911",
		Payload: boqSalesPayload,
	})
	if err != nil || salesSum.Status != "confirmed" {
		t.Fatalf("BOQ sales invoice failed: sum=%+v err=%v ack=%+v", salesSum, err, cc.acks[len(cc.acks)-1])
	}
	salesXML := cc.acks[len(cc.acks)-1].RequestXML
	for _, want := range []string{
		`<ISINVOICE>Yes</ISINVOICE>`,
		`<PERSISTEDVIEW>Invoice Voucher View</PERSISTEDVIEW>`,
		`<STOCKITEMNAME>Mortise Handle Set Matte Black</STOCKITEMNAME>`,
		`<STOCKITEMNAME>Soft Close Hinge 110deg</STOCKITEMNAME>`,
		`<RATE>1000.00/Set</RATE>`,
		`<GODOWNNAME>Main Location</GODOWNNAME>`,
		`<ACCOUNTINGALLOCATIONS.LIST>`,
		`<BILLTYPE>New Ref</BILLTYPE>`,
		`<BILLCREDITPERIOD>15 Days</BILLCREDITPERIOD>`,
	} {
		if !strings.Contains(salesXML, want) {
			t.Fatalf("BOQ sales XML missing %s:\n%s", want, salesXML)
		}
	}
	// Verify Sales Accounts was absorbed into ACCOUNTINGALLOCATIONS.LIST and NOT duplicated in top-level LEDGERENTRIES.LIST.
	if strings.Count(salesXML, "<LEDGERNAME>Sales Accounts</LEDGERNAME>") != 2 {
		t.Fatalf("expected Sales Accounts exactly once per inventory line (2 total, zero top-level duplicate):\n%s", salesXML)
	}

	// 2. Stock Journal with direction="out" and is_inward=true + godowns.
	stockJournalPayload := json.RawMessage(`{
		"voucher_type": "Stock Journal",
		"voucher_date": "2026-06-22",
		"narration": "Transfer from North Warehouse to Main Location",
		"lines": [
			{"stock_item_name": "Mortise Handle Set Matte Black", "godown_name": "North Warehouse", "direction": "out", "qty": 5, "rate": 950, "unit": "Set"},
			{"stock_item_name": "Mortise Handle Set Matte Black", "godown_name": "Main Location", "is_inward": true, "qty": 5, "rate": 950, "unit": "Set"}
		],
		"ledger_entries": []
	}`)
	sjSum, err := exec.ExecuteLeasedJob(ctx, env, co, cloud.LeasedOutboxJob{
		JobID: 912, TallyCompanyID: 7, IdempotencyKey: "php-sj-912", RemoteID: "ot-7-sj-912",
		EntityType: "stock_journal", PostingMode: "optional", VoucherDate: "2026-06-22", LeaseToken: "lease-912",
		Payload: stockJournalPayload,
	})
	if err != nil || sjSum.Status != "confirmed" {
		t.Fatalf("stock_journal failed: sum=%+v err=%v ack=%+v", sjSum, err, cc.acks[len(cc.acks)-1])
	}
	sjXML := cc.acks[len(cc.acks)-1].RequestXML
	for _, want := range []string{
		`OBJVIEW="Consumption Voucher View"`,
		"<INVENTORYENTRIESOUT.LIST>",
		"<INVENTORYENTRIESIN.LIST>",
		"<GODOWNNAME>North Warehouse</GODOWNNAME>",
		"<GODOWNNAME>Main Location</GODOWNNAME>",
	} {
		if !strings.Contains(sjXML, want) {
			t.Fatalf("stock_journal XML missing %s:\n%s", want, sjXML)
		}
	}

	// 3. Receipt with top-level Agst Ref + Advance bill_allocations and UPI bank_allocations.
	receiptPayload := json.RawMessage(`{
		"voucher_type": "Receipt",
		"voucher_date": "2026-06-23",
		"party_name": "Apex Interior Works",
		"bill_allocations": [
			{"bill_name": "INV/26-27/0001", "bill_type": "agst_ref", "amount_paise": 400000},
			{"bill_name": "ADV/01", "bill_type": "advance", "amount_paise": 100000}
		],
		"bank_allocations": [
			{"payment_mode": "UPI", "instrument_no": "UTR20260623001", "instrument_date": "2026-06-23"}
		],
		"ledger_entries": [
			{"ledger_name": "Apex Interior Works", "is_party_ledger": true, "is_debit": false, "signed_amount_paise": 500000},
			{"ledger_name": "Primary Bank Current A/c", "is_party_ledger": false, "is_debit": true, "signed_amount_paise": -500000}
		]
	}`)
	rcptSum, err := exec.ExecuteLeasedJob(ctx, env, co, cloud.LeasedOutboxJob{
		JobID: 913, TallyCompanyID: 7, IdempotencyKey: "php-rcpt-913", RemoteID: "ot-7-rcpt-913",
		EntityType: "receipt", PostingMode: "optional", VoucherDate: "2026-06-23", LeaseToken: "lease-913",
		Payload: receiptPayload,
	})
	if err != nil || rcptSum.Status != "confirmed" {
		t.Fatalf("receipt with bill+bank allocations failed: sum=%+v err=%v ack=%+v", rcptSum, err, cc.acks[len(cc.acks)-1])
	}
	rcptXML := cc.acks[len(cc.acks)-1].RequestXML
	for _, want := range []string{
		"<BILLALLOCATIONS.LIST>",
		"<NAME>INV/26-27/0001</NAME>",
		"<BILLTYPE>Agst Ref</BILLTYPE>",
		"<BILLTYPE>Advance</BILLTYPE>",
		"<BANKALLOCATIONS.LIST>",
		"<TRANSACTIONTYPE>e-Fund Transfer</TRANSACTIONTYPE>",
		"<TRANSFERMODE>UPI</TRANSFERMODE>",
		"<INSTRUMENTNUMBER>UTR20260623001</INSTRUMENTNUMBER>",
		"<INSTRUMENTDATE>20260623</INSTRUMENTDATE>",
	} {
		if !strings.Contains(rcptXML, want) {
			t.Fatalf("receipt XML missing %s:\n%s", want, rcptXML)
		}
	}

	// 4. Credit Note with original_invoice_no / original_invoice_date / gst_reason + Agst Ref + returned lines[].
	cnPayload := json.RawMessage(`{
		"voucher_type": "Credit Note",
		"voucher_date": "2026-06-24",
		"party_name": "Apex Interior Works",
		"party_gstin": "08AABCS1429B1ZU",
		"place_of_supply": "Rajasthan",
		"original_invoice_no": "INV/26-27/0001",
		"original_invoice_date": "2026-06-10",
		"gst_reason": "01-Sales Return",
		"bill_allocations": [
			{"bill_name": "INV/26-27/0001", "bill_type": "Agst Ref", "amount_paise": 236000}
		],
		"lines": [
			{"stock_item_name": "Mortise Handle Set Matte Black", "godown_name": "Main Location", "qty": 2, "rate": 1000, "unit": "Set"}
		],
		"ledger_entries": [
			{"ledger_name": "Apex Interior Works", "is_party_ledger": true, "is_debit": false, "signed_amount_paise": 236000},
			{"ledger_name": "Sales Accounts", "is_party_ledger": false, "is_debit": true, "signed_amount_paise": -200000},
			{"ledger_name": "Output CGST", "is_party_ledger": false, "is_debit": true, "tax_type": "cgst", "signed_amount_paise": -18000},
			{"ledger_name": "Output SGST", "is_party_ledger": false, "is_debit": true, "tax_type": "sgst", "signed_amount_paise": -18000}
		]
	}`)
	cnSum, err := exec.ExecuteLeasedJob(ctx, env, co, cloud.LeasedOutboxJob{
		JobID: 914, TallyCompanyID: 7, IdempotencyKey: "php-cn-914", RemoteID: "ot-7-cn-914",
		EntityType: "credit_note", PostingMode: "optional", VoucherDate: "2026-06-24", LeaseToken: "lease-914",
		Payload: cnPayload,
	})
	if err != nil || cnSum.Status != "confirmed" {
		t.Fatalf("credit_note failed: sum=%+v err=%v ack=%+v", cnSum, err, cc.acks[len(cc.acks)-1])
	}
	cnXML := cc.acks[len(cc.acks)-1].RequestXML
	for _, want := range []string{
		"<ORIGVCHNO>INV/26-27/0001</ORIGVCHNO>",
		"<ORIGVCHDATE>20260610</ORIGVCHDATE>",
		"<GSTREASONFORISSUINGNOTE>01-Sales Return</GSTREASONFORISSUINGNOTE>",
		"<BILLTYPE>Agst Ref</BILLTYPE>",
		"<ALLINVENTORYENTRIES.LIST>",
		"<STOCKITEMNAME>Mortise Handle Set Matte Black</STOCKITEMNAME>",
	} {
		if !strings.Contains(cnXML, want) {
			t.Fatalf("credit_note XML missing %s:\n%s", want, cnXML)
		}
	}
}
