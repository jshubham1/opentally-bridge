package parsers_test

import (
	"context"
	"errors"
	"testing"

	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
	"github.com/opentally/opentally-bridge/internal/tally/mocktally"
	"github.com/opentally/opentally-bridge/internal/tally/parsers"
)

func TestPaiseAndOptionalPaiseParsing(t *testing.T) {
	cases := []struct {
		raw  string
		want int64
	}{
		{"-11188.00", -1118800},
		{"853.29", 85329},
		{"1,25,000.50", 12500050},
		{"500.00 Dr", -50000},
		{"500.00 Cr", 50000},
		{"(250.25)", -25025},
		{"₹1,000.05", 100005},
		{"0.00", 0},
	}
	for _, tc := range cases {
		got, err := parsers.ParsePaise(tc.raw)
		if err != nil {
			t.Fatalf("ParsePaise(%q) failed: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("ParsePaise(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}

	emptyOpt, err := parsers.ParseOptionalPaise("")
	if err != nil || emptyOpt.Present {
		t.Fatalf("expected empty OptionalPaise Present=false, got %+v err=%v", emptyOpt, err)
	}
	zeroOpt, err := parsers.ParseOptionalPaise("0.00")
	if err != nil || !zeroOpt.Present || zeroOpt.Value != 0 {
		t.Fatalf("expected 0.00 OptionalPaise Present=true Value=0, got %+v err=%v", zeroOpt, err)
	}
}

func TestDualShapeProfitAndLossBalanceSheetAndTrialBalanceParsers(t *testing.T) {
	ctx := context.Background()
	mock := mocktally.New()
	defer mock.Close()
	client := mock.NewClient(0)

	// 1. Profit and Loss (DSPACCNAME + PLAMT with empty PLSUBAMT vs explicit 0.00!).
	plEnv, _ := envelopes.ReportEnvelope(envelopes.ReportProfitAndLoss, mock.Company.Name, "20260401", "20270331")
	rawPL, err := client.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, plEnv)
	if err != nil {
		t.Fatalf("send P&L failed: %v", err)
	}
	pl, err := parsers.ParseProfitAndLoss(rawPL)
	if err != nil {
		t.Fatalf("ParseProfitAndLoss failed: %v", err)
	}
	if len(pl.Rows) != 4 {
		t.Fatalf("expected 4 P&L rows, got %d", len(pl.Rows))
	}
	// Row 0: Sales Accounts -> PLSUBAMT empty, BSMAINAMT = 4520000.00
	if pl.Rows[0].SubAmount.Present || !pl.Rows[0].MainAmount.Present || pl.Rows[0].MainAmount.Value != 452000000 {
		t.Fatalf("unexpected P&L row 0 (empty vs present): %+v", pl.Rows[0])
	}
	// Row 2: Indirect Expenses -> PLSUBAMT explicit 0.00 (Present=true!), BSMAINAMT = -420000.00
	if !pl.Rows[2].SubAmount.Present || pl.Rows[2].SubAmount.Value != 0 || pl.Rows[2].MainAmount.Value != -42000000 {
		t.Fatalf("expected P&L row 2 explicit 0.00 preserved as Present=true: %+v", pl.Rows[2])
	}

	// 2. Balance Sheet (BSNAME wrapper + BSAMT).
	bsEnv, _ := envelopes.ReportEnvelope(envelopes.ReportBalanceSheet, mock.Company.Name, "20260401", "20270331")
	rawBS, err := client.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, bsEnv)
	if err != nil {
		t.Fatalf("send BS failed: %v", err)
	}
	bs, err := parsers.ParseBalanceSheet(rawBS)
	if err != nil {
		t.Fatalf("ParseBalanceSheet failed: %v", err)
	}
	if len(bs.Rows) != 3 || bs.Rows[0].Name != "Capital Account" || bs.Rows[0].MainAmount.Value != 100000000 {
		t.Fatalf("unexpected Balance Sheet rows: %+v", bs.Rows)
	}

	// 3. Trial Balance (structured inline TDL + IsBalanced).
	tbEnv, _ := envelopes.ReportEnvelope(envelopes.ReportTrialBalance, mock.Company.Name, "20260401", "20270331")
	rawTB, err := client.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, tbEnv)
	if err != nil {
		t.Fatalf("send TB failed: %v", err)
	}
	tb, err := parsers.ParseTrialBalance(rawTB)
	if err != nil {
		t.Fatalf("ParseTrialBalance failed: %v", err)
	}
	if !tb.IsBalanced || len(tb.Rows) != 3 || tb.TotalClosingDiff != 0 {
		t.Fatalf("expected balanced Trial Balance, got %+v", tb)
	}
}

func TestERP9StockGroupHSNFallbackAndInvoiceAccountingVoucherUnification(t *testing.T) {
	ctx := context.Background()
	mock := mocktally.New()
	defer mock.Close()
	mock.Profile = tally.SchemaLegacyERP9
	mock.AppName = "Tally.ERP 9"
	mock.AppVersion = "Release 6.6.3"
	client := mock.NewClient(0)

	rawSG, err := client.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, envelopes.StockGroups(mock.Company.Name, 0, 500, tally.SchemaLegacyERP9))
	if err != nil {
		t.Fatalf("fetch stock groups failed: %v", err)
	}
	sgs, err := parsers.ParseStockGroups(rawSG)
	if err != nil || len(sgs) == 0 {
		t.Fatalf("ParseStockGroups failed: %v", err)
	}
	fb := map[string]parsers.HSNGSTFallback{
		"door hardware": {HSNCode: sgs[0].HSNCode, GSTRate: sgs[0].GSTRate, GSTTaxability: sgs[0].Taxability},
	}

	siEnv, _ := envelopes.StockItems(mock.Company.Name, "20260401", "20270331", 0, 500, tally.SchemaLegacyERP9)
	rawSI, err := client.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, siEnv)
	if err != nil {
		t.Fatalf("ERP 9 StockItems failed (did it mistakenly send $$GetHSNCode?): %v", err)
	}
	items, err := parsers.ParseStockItems(rawSI, fb)
	if err != nil || len(items) != 2 {
		t.Fatalf("ParseStockItems failed: len=%d err=%v", len(items), err)
	}
	// Item 2 had empty HSN on item -> MUST inherit "83024110" from StockGroup "Door Hardware"!
	if items[1].HSNCode != "83024110" || items[1].ClosingQty != 150 {
		t.Fatalf("expected ERP 9 StockGroup HSN fallback 83024110 and ClosingQty 150, got %+v", items[1])
	}

	// Invoice Mode + Accounting Mode unification.
	vEnv, _ := envelopes.VouchersBounded(mock.Company.Name, "20260401", "20270331", 0, 500)
	rawV, err := client.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, vEnv)
	if err != nil {
		t.Fatalf("fetch vouchers failed: %v", err)
	}
	vouchers, err := parsers.ParseVouchers(rawV)
	if err != nil || len(vouchers) != 2 {
		t.Fatalf("ParseVouchers failed: len=%d err=%v", len(vouchers), err)
	}
	// Voucher 0: Invoice Mode Sales (4 top-level LEDGERENTRIES + 1 synthesized Sales GST 18% from ALLINVENTORYENTRIES).
	if vouchers[0].TotalAmountPaise != 1118800 || len(vouchers[0].Lines) != 1 || len(vouchers[0].LedgerEntries) != 5 {
		t.Fatalf("unexpected Invoice Mode voucher unification: %+v", vouchers[0])
	}
	// Voucher 1: Accounting Mode Receipt (ALLLEDGERENTRIES.LIST).
	if vouchers[1].TotalAmountPaise != 500000 || len(vouchers[1].LedgerEntries) != 2 {
		t.Fatalf("unexpected Accounting Mode voucher unification: %+v", vouchers[1])
	}
}

func TestStrict7CounterImportResultParser(t *testing.T) {
	// 1. Silent EXCEPTIONS=1 with ERRORS=0 and zero LINEERROR MUST fail!
	silentExc := `<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>0</CREATED><ALTERED>0</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>0</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>1</EXCEPTIONS></IMPORTRESULT></DATA></BODY></ENVELOPE>`
	res, err := parsers.ParseImportResult([]byte(silentExc))
	if err != nil {
		t.Fatalf("ParseImportResult failed: %v", err)
	}
	if err := res.ValidateCreate(); !errors.Is(err, parsers.ErrSilentImportException) {
		t.Fatalf("expected ErrSilentImportException, got %v", err)
	}

	// 2. Empirically verified TallyPrime ACTION="Cancel": ALTERED=1, CANCELLED=0.
	cancelOK := `<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>0</CREATED><ALTERED>1</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>0</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>0</EXCEPTIONS><LASTVCHID>1001</LASTVCHID></IMPORTRESULT></DATA></BODY></ENVELOPE>`
	cRes, err := parsers.ParseImportResult([]byte(cancelOK))
	if err != nil {
		t.Fatalf("ParseImportResult cancel failed: %v", err)
	}
	if err := cRes.ValidateCancel(); err != nil {
		t.Fatalf("expected ALTERED=1/CANCELLED=0 to pass ValidateCancel, got %v", err)
	}

	// 3. Classic ERP 9 <RESPONSE> create result.
	erpResp := `<RESPONSE><CREATED>1</CREATED><ALTERED>0</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>0</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>0</EXCEPTIONS><LASTVCHID>44</LASTVCHID></RESPONSE>`
	eRes, err := parsers.ParseImportResult([]byte(erpResp))
	if err != nil {
		t.Fatalf("ParseImportResult ERP9 failed: %v", err)
	}
	if err := eRes.ValidateCreate(); err != nil || eRes.LastVchID != 44 {
		t.Fatalf("expected ERP9 create valid, got err=%v res=%+v", err, eRes)
	}

	// 4. Missing master dependency detection.
	depErr := `<ENVELOPE><HEADER><STATUS>0</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>0</CREATED><ERRORS>1</ERRORS></IMPORTRESULT><LINEERROR>Ledger 'Output CGST 9%' does not exist!</LINEERROR></DATA></BODY></ENVELOPE>`
	dRes, err := parsers.ParseImportResult([]byte(depErr))
	if err != nil || !dRes.IsMissingDependencyError() {
		t.Fatalf("expected IsMissingDependencyError=true, got err=%v res=%+v", err, dRes)
	}
}
