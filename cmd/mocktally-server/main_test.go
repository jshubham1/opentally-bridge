package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/opentally/opentally-bridge/internal/backup"
	"github.com/opentally/opentally-bridge/internal/config"
	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
	"github.com/opentally/opentally-bridge/internal/tally/mocktally"
	"github.com/opentally/opentally-bridge/internal/tally/parsers"
)

func newTestClient(t *testing.T, addr string) *tally.Client {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split addr %q: %v", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port %q: %v", portStr, err)
	}
	gateCfg := tally.DefaultGateConfig()
	gateCfg.MinSpacing = 0
	cfg := tally.DefaultClientConfig()
	cfg.Host = host
	cfg.Port = port
	cfg.Gate = tally.NewTallyGate(gateCfg)
	cfg.ProbeBaseBackoff = 5 * time.Millisecond
	cfg.ProbeMaxBackoff = 20 * time.Millisecond
	return tally.NewClient(cfg)
}

func TestCLIValidationAndVersion(t *testing.T) {
	ctx := context.Background()

	var stdout, stderr bytes.Buffer
	if code := run(ctx, []string{"--version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("--version exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "mocktally-server "+config.AgentVersion) {
		t.Fatalf("unexpected --version output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(ctx, []string{"--mode", "invalid"}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 for invalid mode, got %d", code)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(ctx, []string{"--encoding", "latin1"}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 for invalid encoding, got %d", code)
	}
}

func TestPrimeModeLiveRequestsReportsWriteAndCancel(t *testing.T) {
	ctx := context.Background()
	var logBuf bytes.Buffer

	srv, err := startServer(serverConfig{
		Addr:          "127.0.0.1:0",
		Mode:          "prime",
		Company:       "Demo Hardware Pvt Ltd",
		CompanyNumber: "100042",
		CompanyGUID:   defaultCompanyGUID,
		Encoding:      mocktally.EncodingUTF16LEBOM,
	}, &logBuf)
	if err != nil {
		t.Fatalf("startServer prime: %v", err)
	}
	defer func() { _ = srv.Shutdown(ctx) }()

	client := newTestClient(t, srv.Addr)

	env, err := client.StartupProbe(ctx)
	if err != nil {
		t.Fatalf("StartupProbe: %v", err)
	}
	if env.SchemaProfile != tally.SchemaPrime3Plus || env.AppName != "TallyPrime" {
		t.Fatalf("unexpected prime env: %+v", env)
	}

	rawCo, err := client.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyDiscovery())
	if err != nil {
		t.Fatalf("CompanyDiscovery: %v", err)
	}
	cos, err := parsers.ParseCompanies(rawCo)
	if err != nil || len(cos) != 1 {
		t.Fatalf("ParseCompanies: cos=%+v err=%v", cos, err)
	}
	if cos[0].Name != "Demo Hardware Pvt Ltd" || cos[0].CompanyNumber != "100042" {
		t.Fatalf("unexpected company: %+v", cos[0])
	}

	// Masters + Vouchers + Pending Bills + Reports (P&L, BS, TB)
	fromDate := tally.TallyDate("20260401")
	toDate := tally.TallyDate("20270331")

	itemsEnv, err := envelopes.StockItems(cos[0].Name, fromDate, toDate, 0, 999, tally.SchemaPrime3Plus)
	if err != nil {
		t.Fatalf("StockItems envelope: %v", err)
	}
	rawItems, err := client.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, itemsEnv)
	if err != nil {
		t.Fatalf("StockItems: %v", err)
	}
	items, err := parsers.ParseStockItems(rawItems, nil)
	if err != nil || len(items) < 2 {
		t.Fatalf("ParseStockItems: len=%d err=%v", len(items), err)
	}

	vchEnv, err := envelopes.VouchersBounded(cos[0].Name, fromDate, toDate, 0, 999)
	if err != nil {
		t.Fatalf("VouchersBounded envelope: %v", err)
	}
	rawVchs, err := client.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, vchEnv)
	if err != nil {
		t.Fatalf("VouchersBounded: %v", err)
	}
	vchs, err := parsers.ParseVouchers(rawVchs)
	if err != nil || len(vchs) < 2 {
		t.Fatalf("ParseVouchers: len=%d err=%v", len(vchs), err)
	}

	billsEnv, err := envelopes.PendingBills(cos[0].Name, fromDate, toDate)
	if err != nil {
		t.Fatalf("PendingBills envelope: %v", err)
	}
	rawBills, err := client.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, billsEnv)
	if err != nil {
		t.Fatalf("PendingBills: %v", err)
	}
	bills, err := parsers.ParsePendingBills(rawBills)
	if err != nil || len(bills) == 0 {
		t.Fatalf("ParsePendingBills: len=%d err=%v", len(bills), err)
	}

	plEnv, err := envelopes.ReportEnvelope(envelopes.ReportProfitAndLoss, cos[0].Name, fromDate, toDate)
	if err != nil {
		t.Fatalf("ProfitAndLoss envelope: %v", err)
	}
	rawPL, err := client.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, plEnv)
	if err != nil {
		t.Fatalf("ProfitAndLoss: %v", err)
	}
	plRep, err := parsers.ParseProfitAndLoss(rawPL)
	if err != nil || len(plRep.Rows) == 0 {
		t.Fatalf("ParseProfitAndLoss: rep=%+v err=%v", plRep, err)
	}

	bsEnv, err := envelopes.ReportEnvelope(envelopes.ReportBalanceSheet, cos[0].Name, fromDate, toDate)
	if err != nil {
		t.Fatalf("BalanceSheet envelope: %v", err)
	}
	rawBS, err := client.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, bsEnv)
	if err != nil {
		t.Fatalf("BalanceSheet: %v", err)
	}
	bsRep, err := parsers.ParseBalanceSheet(rawBS)
	if err != nil || len(bsRep.Rows) == 0 {
		t.Fatalf("ParseBalanceSheet: rep=%+v err=%v", bsRep, err)
	}

	tbEnv, err := envelopes.ReportEnvelope(envelopes.ReportTrialBalance, cos[0].Name, fromDate, toDate)
	if err != nil {
		t.Fatalf("TrialBalance envelope: %v", err)
	}
	rawTB, err := client.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, tbEnv)
	if err != nil {
		t.Fatalf("TrialBalance: %v", err)
	}
	tb, err := parsers.ParseTrialBalance(rawTB)
	if err != nil || len(tb.Rows) == 0 || !tb.IsBalanced {
		t.Fatalf("ParseTrialBalance: tb=%+v err=%v", tb, err)
	}

	// Write a receipt voucher and then cancel it using full-body ACTION="Cancel"
	writeXML, err := envelopes.BuildVoucherCreateEnvelope(envelopes.VoucherWriteRequest{
		CompanyName:     cos[0].Name,
		EntityType:      envelopes.VoucherReceipt,
		RemoteID:        "cli-mock-rcpt-001",
		GUID:            "cli-mock-rcpt-001",
		Date:            "20260618",
		VoucherTypeName: "Receipt",
		IsOptional:      true,
		PartyLedgerName: "Apex Interior Works",
		Narration:       "Local dev test receipt",
		LedgerEntries: []envelopes.VoucherLedgerLeg{
			{LedgerName: "Apex Interior Works", IsPartyLedger: true, IsDeemedPositive: false, AmountPaise: 150000},
			{LedgerName: "Primary Bank Current A/c", IsPartyLedger: false, IsDeemedPositive: true, AmountPaise: -150000},
		},
	})
	if err != nil {
		t.Fatalf("BuildVoucherCreateEnvelope: %v", err)
	}
	rawImp, err := client.SendXML(ctx, tally.PriorityWrite, tally.RetrySingleAttempt, 0, writeXML)
	if err != nil {
		t.Fatalf("Import voucher: %v", err)
	}
	impRes, err := parsers.ParseImportResult(rawImp)
	if err != nil || impRes.Created != 1 || impRes.Errors != 0 {
		t.Fatalf("unexpected import result: %+v err=%v", impRes, err)
	}

	cancelXML, err := envelopes.BuildVoucherCancelEnvelope(writeXML, "Local dev cancel test")
	if err != nil {
		t.Fatalf("BuildVoucherCancelEnvelope: %v", err)
	}
	rawCancel, err := client.SendXML(ctx, tally.PriorityWrite, tally.RetrySingleAttempt, 0, cancelXML)
	if err != nil {
		t.Fatalf("Cancel voucher: %v", err)
	}
	cancelRes, err := parsers.ParseImportResult(rawCancel)
	if err != nil || cancelRes.Altered != 1 || cancelRes.Errors != 0 {
		t.Fatalf("unexpected cancel result: %+v err=%v", cancelRes, err)
	}

	if !strings.Contains(logBuf.String(), "OpenTallyCompanyDiscovery") || !strings.Contains(logBuf.String(), "Import:VoucherCancel") {
		t.Fatalf("expected structured access logs, got:\n%s", logBuf.String())
	}
}

func TestERP9ModeAndEducationalGuard(t *testing.T) {
	ctx := context.Background()
	srv, err := startServer(serverConfig{
		Addr:          "127.0.0.1:0",
		Mode:          "erp9",
		Company:       "Legacy Trading Co",
		CompanyNumber: "100001",
		CompanyGUID:   defaultCompanyGUID,
		Encoding:      mocktally.EncodingUTF8Plain,
		Educational:   true,
		Quiet:         true,
	}, io.Discard)
	if err != nil {
		t.Fatalf("startServer erp9: %v", err)
	}
	defer func() { _ = srv.Shutdown(ctx) }()

	client := newTestClient(t, srv.Addr)
	env, err := client.StartupProbe(ctx)
	if err != nil {
		t.Fatalf("StartupProbe erp9: %v", err)
	}
	if env.SchemaProfile != tally.SchemaLegacyERP9 || !env.IsEducationalMode {
		t.Fatalf("expected legacy_erp9 + educational mode, got %+v", env)
	}

	// ERP 9 schema fetch works cleanly without $$GetHSNCode
	erpItemsEnv, err := envelopes.StockItems("Legacy Trading Co", tally.TallyDate("20260401"), tally.TallyDate("20270331"), 0, 999, tally.SchemaLegacyERP9)
	if err != nil {
		t.Fatalf("ERP 9 StockItems envelope: %v", err)
	}
	rawItems, err := client.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, erpItemsEnv)
	if err != nil {
		t.Fatalf("ERP 9 StockItems: %v", err)
	}
	items, err := parsers.ParseStockItems(rawItems, nil)
	if err != nil || len(items) < 2 {
		t.Fatalf("ERP 9 ParseStockItems: len=%d err=%v", len(items), err)
	}

	// Educational mode rejects voucher dated 15th
	writeXML, err := envelopes.BuildVoucherCreateEnvelope(envelopes.VoucherWriteRequest{
		CompanyName:     "Legacy Trading Co",
		EntityType:      envelopes.VoucherReceipt,
		RemoteID:        "edu-blocked-001",
		GUID:            "edu-blocked-001",
		Date:            "20260615",
		VoucherTypeName: "Receipt",
		PartyLedgerName: "Apex Interior Works",
		LedgerEntries: []envelopes.VoucherLedgerLeg{
			{LedgerName: "Apex Interior Works", IsPartyLedger: true, IsDeemedPositive: false, AmountPaise: 10000},
			{LedgerName: "Primary Bank Current A/c", IsPartyLedger: false, IsDeemedPositive: true, AmountPaise: -10000},
		},
	})
	if err != nil {
		t.Fatalf("BuildVoucherCreateEnvelope: %v", err)
	}
	rawImp, err := client.SendXML(ctx, tally.PriorityWrite, tally.RetrySingleAttempt, 0, writeXML)
	if err != nil {
		t.Fatalf("SendXML educational write: %v", err)
	}
	impRes, err := parsers.ParseImportResult(rawImp)
	if err != nil {
		t.Fatalf("ParseImportResult: %v", err)
	}
	if impRes.Errors == 0 || !strings.Contains(strings.ToLower(strings.Join(impRes.LineErrors, " ")), "educational") {
		t.Fatalf("expected educational mode error, got %+v", impRes)
	}
}

func TestDataDirSeedingAndEndToEndEncryptedBackupRestore(t *testing.T) {
	ctx := context.Background()
	dataRoot := filepath.Join(t.TempDir(), "TallyData")

	srv, err := startServer(serverConfig{
		Addr:          "127.0.0.1:0",
		Mode:          "prime",
		Company:       "Demo Hardware Pvt Ltd",
		CompanyNumber: "100009",
		CompanyGUID:   defaultCompanyGUID,
		Encoding:      mocktally.EncodingUTF16LEBOM,
		DataDir:       dataRoot,
		Quiet:         true,
	}, io.Discard)
	if err != nil {
		t.Fatalf("startServer with --data-dir: %v", err)
	}
	defer func() { _ = srv.Shutdown(ctx) }()

	client := newTestClient(t, srv.Addr)

	// Tier 2 discovery via live Tally XML must automatically locate seeded <dataRoot>/100009
	disc, err := backup.DiscoverCompanyFolder(ctx, backup.DiscoveryInput{
		CompanyGUID:   defaultCompanyGUID,
		CompanyNumber: "100009",
		TallyClient:   client,
	})
	if err != nil {
		t.Fatalf("DiscoverCompanyFolder Tier 2 failed: %v", err)
	}
	if disc.Tier != 2 || disc.CompanyNumber != "100009" {
		t.Fatalf("unexpected discovery result: %+v", disc)
	}
	if disc.Sanity.CompanyFileBytes <= 1024 || disc.Sanity.TranMgrFileBytes <= 1024 {
		t.Fatalf("seeded files too small: %+v", disc.Sanity)
	}

	// Run real encrypted .otbak backup (Mode B quiescent, SkipUpload) and side-by-side restore!
	rk, err := backup.GenerateRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	otbakPath := filepath.Join(t.TempDir(), "demo.otbak")
	eng := backup.NewEngine(client, nil, nil)
	bkRes, err := eng.RunBackup(ctx, backup.RunRequest{
		CompanyGUID:     defaultCompanyGUID,
		CompanyNumber:   "100009",
		CompanyName:     "Demo Hardware Pvt Ltd",
		RecoveryKey:     rk,
		StagingRoot:     filepath.Join(t.TempDir(), "staging"),
		SkipUpload:      true,
		LocalOutputPath: otbakPath,
	})
	if err != nil {
		t.Fatalf("RunBackup against mocktally-server failed: %v", err)
	}
	if bkRes.FileCount < 4 || bkRes.EncryptedBytes == 0 || bkRes.CiphertextSHA256 == "" {
		t.Fatalf("unexpected backup result: %+v", bkRes)
	}

	rstRes, err := backup.RestoreFromFile(ctx, backup.RestoreOptions{
		OTBAKPath:                otbakPath,
		RecoveryKey:              rk,
		ExpectedCiphertextSHA256: bkRes.CiphertextSHA256,
		DestRoot:                 dataRoot,
	})
	if err != nil {
		t.Fatalf("RestoreFromFile failed: %v", err)
	}
	if rstRes.RestoredCompanyNumber != "900001" {
		t.Fatalf("expected non-colliding folder 900001, got %s", rstRes.RestoredCompanyNumber)
	}

	origBytes, err := os.ReadFile(filepath.Join(srv.CompanyDir, "Company.900"))
	if err != nil {
		t.Fatal(err)
	}
	restoredBytes, err := os.ReadFile(filepath.Join(rstRes.TargetDir, "Company.900"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(origBytes, restoredBytes) {
		t.Fatalf("restored Company.900 did not match seeded original")
	}
}

func TestRunGracefulShutdownOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	var stdout, stderr bytes.Buffer

	go func() {
		done <- run(ctx, []string{"--addr", "127.0.0.1:0", "--quiet"}, &stdout, &stderr)
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("expected clean exit 0 on cancel, got %d (stderr=%s)", code, stderr.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("mocktally-server did not shut down within 3s after context cancel")
	}
}
