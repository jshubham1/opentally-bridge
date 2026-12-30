package mocktally_test

import (
	"context"
	"strings"
	"testing"

	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
	"github.com/opentally/opentally-bridge/internal/tally/mocktally"
	"github.com/opentally/opentally-bridge/internal/tally/parsers"
)

func TestMockTallyAllWireEncodingsAndFixtures(t *testing.T) {
	ctx := context.Background()
	encodings := []mocktally.WireEncoding{
		mocktally.EncodingUTF16LEBOM,
		mocktally.EncodingUTF16BEBOM,
		mocktally.EncodingUTF8BOM,
		mocktally.EncodingBOMless16LE,
		mocktally.EncodingUTF8Plain,
	}

	for _, enc := range encodings {
		t.Run(string(enc), func(t *testing.T) {
			srv := mocktally.New()
			defer srv.Close()
			srv.Encoding = enc

			client := srv.NewClient(0)
			env, err := client.StartupProbe(ctx)
			if err != nil {
				t.Fatalf("StartupProbe (%s) failed: %v", enc, err)
			}
			if env.SchemaProfile != tally.SchemaPrime3Plus {
				t.Fatalf("unexpected profile %s", env.SchemaProfile)
			}

			rawCo, err := client.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyDiscovery())
			if err != nil {
				t.Fatalf("CompanyDiscovery (%s) failed: %v", enc, err)
			}
			cos, err := parsers.ParseCompanies(rawCo)
			if err != nil || len(cos) != 1 || cos[0].CompanyNumber != "100001" {
				t.Fatalf("ParseCompanies (%s) failed: cos=%+v err=%v", enc, cos, err)
			}
		})
	}
}

func TestMockTallyVouchersBoundedEscapedAlterIDFilter(t *testing.T) {
	ctx := context.Background()
	srv := mocktally.New()
	defer srv.Close()

	// Seed defaults have AlterID 300 (vch-inv-1) and 350 (vch-rcpt-2); add AlterID 400.
	srv.Vouchers = append(srv.Vouchers, mocktally.StoredVoucher{
		GUID:            "vch-delta-3",
		MasterID:        1003,
		AlterID:         400,
		RemoteID:        "seed-delta-003",
		Date:            "20260620",
		VoucherTypeName: "Receipt",
		VoucherParent:   "Receipt",
		VoucherNumber:   "RCPT/26-27/0002",
		PartyName:       "Apex Interior Works",
		Narration:       "Delta voucher at AlterID 400",
		AccountingMode:  true,
		LedgerEntries: []parsers.VoucherLedgerEntry{
			{EntryIndex: 0, LedgerName: "Apex Interior Works", IsPartyLedger: true, IsDebit: false, SignedPaise: 100000},
			{EntryIndex: 1, LedgerName: "Primary Bank Current A/c", IsDebit: true, SignedPaise: -100000},
		},
	})
	srv.Company.AltVchID = 400

	client := srv.NewClient(0)

	cases := []struct {
		name     string
		since    int64
		max      int64
		wantGUID []string
	}{
		{name: "bounded_lower_slice", since: 0, max: 300, wantGUID: []string{"vch-inv-1"}},
		{name: "bounded_middle_delta", since: 300, max: 350, wantGUID: []string{"vch-rcpt-2"}},
		{name: "unbounded_after_300", since: 300, max: 0, wantGUID: []string{"vch-rcpt-2", "vch-delta-3"}},
		{name: "unbounded_after_350", since: 350, max: 0, wantGUID: []string{"vch-delta-3"}},
		{name: "empty_above_high_water", since: 400, max: 0, wantGUID: nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			envXML, err := envelopes.VouchersBounded(srv.Company.Name, "20260401", "20270331", tc.since, tc.max)
			if err != nil {
				t.Fatalf("envelopes.VouchersBounded failed: %v", err)
			}
			if !strings.Contains(envXML, "$AlterId &gt; ") {
				t.Fatalf("expected XML-escaped $AlterId &gt; in VouchersBounded envelope, got:\n%s", envXML)
			}
			if tc.max > 0 && !strings.Contains(envXML, "$AlterId &lt;= ") {
				t.Fatalf("expected XML-escaped $AlterId &lt;= in VouchersBounded envelope, got:\n%s", envXML)
			}

			raw, err := client.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, envXML)
			if err != nil {
				t.Fatalf("SendXML(VouchersBounded) failed: %v", err)
			}
			got, err := parsers.ParseVouchers(raw)
			if err != nil {
				t.Fatalf("ParseVouchers failed: %v", err)
			}
			if len(got) != len(tc.wantGUID) {
				t.Fatalf("since=%d max=%d: got %d vouchers (%+v), want %d (%v)", tc.since, tc.max, len(got), got, len(tc.wantGUID), tc.wantGUID)
			}
			for i, v := range got {
				if v.GUID != tc.wantGUID[i] {
					t.Fatalf("voucher[%d]: got GUID %q (AlterID=%d), want %q", i, v.GUID, v.AlterID, tc.wantGUID[i])
				}
				if v.AlterID <= tc.since {
					t.Fatalf("returned voucher %q with AlterID=%d <= since=%d", v.GUID, v.AlterID, tc.since)
				}
				if tc.max > 0 && v.AlterID > tc.max {
					t.Fatalf("returned voucher %q with AlterID=%d > max=%d", v.GUID, v.AlterID, tc.max)
				}
			}
		})
	}
}
