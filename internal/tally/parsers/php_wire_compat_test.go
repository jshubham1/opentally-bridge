package parsers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
)

func TestReportChecksumNoHTMLEscapingAndPayloadJSONMatchesHash(t *testing.T) {
	// P&L response containing '&' ("Duties & Taxes") and '<' to verify SetEscapeHTML(false)
	// matches PHP ReportSnapshotService::formatSnapshot() verbatim!
	raw := []byte(`<ENVELOPE>
  <DSPACCNAME><DSPDISPNAME>Duties &amp; Taxes &lt;GST&gt;</DSPDISPNAME></DSPACCNAME>
  <PLAMT><PLSUBAMT></PLSUBAMT><BSMAINAMT>125000.00</BSMAINAMT></PLAMT>
</ENVELOPE>`)

	parsed, err := ParseReport(envelopes.ReportProfitAndLoss, raw)
	if err != nil {
		t.Fatalf("ParseReport failed: %v", err)
	}
	if parsed.PayloadJSON == "" {
		t.Fatal("expected PayloadJSON to be populated")
	}
	if strings.Contains(parsed.PayloadJSON, `\u0026`) || strings.Contains(parsed.PayloadJSON, `\u003c`) {
		t.Fatalf("PayloadJSON must not HTML-escape &, <, >: %s", parsed.PayloadJSON)
	}
	if !strings.Contains(parsed.PayloadJSON, "Duties & Taxes <GST>") {
		t.Fatalf("PayloadJSON missing raw unescaped text: %s", parsed.PayloadJSON)
	}
	sum := sha256.Sum256([]byte(parsed.PayloadJSON))
	if hex.EncodeToString(sum[:]) != parsed.ChecksumSHA256 {
		t.Fatalf("ChecksumSHA256 does not match sha256(PayloadJSON)")
	}
}

func TestVoucherNumberSeriesEmitsPHPBehaviorAndAutoRenumberFlags(t *testing.T) {
	raw := []byte(`<ENVELOPE><BODY><DATA><COLLECTION>
  <VOUCHERTYPE NAME="Sales">
    <GUID>vt-1</GUID>
    <NAME>Sales</NAME>
    <PARENT>Sales</PARENT>
    <NUMBERINGMETHOD>None</NUMBERINGMETHOD>
    <VOUCHERNUMBERSERIES.LIST>
      <NAME>Default</NAME>
      <STARTDATE>20260401</STARTDATE>
      <NUMBERINGMETHOD>Automatic</NUMBERINGMETHOD>
      <NUMBERINGSUBMETHOD>Auto Renumber</NUMBERINGSUBMETHOD>
    </VOUCHERNUMBERSERIES.LIST>
  </VOUCHERTYPE>
  <VOUCHERTYPE NAME="Receipt">
    <GUID>vt-2</GUID>
    <NAME>Receipt</NAME>
    <PARENT>Receipt</PARENT>
    <NUMBERINGMETHOD>None</NUMBERINGMETHOD>
    <VOUCHERNUMBERSERIES.LIST>
      <NAME>Default</NAME>
      <STARTDATE>20260401</STARTDATE>
      <NUMBERINGMETHOD>Automatic</NUMBERINGMETHOD>
      <NUMBERINGSUBMETHOD>Auto Retain</NUMBERINGSUBMETHOD>
    </VOUCHERNUMBERSERIES.LIST>
  </VOUCHERTYPE>
</COLLECTION></DATA></BODY></ENVELOPE>`)

	vts, err := ParseVoucherTypes(raw)
	if err != nil || len(vts) != 2 {
		t.Fatalf("ParseVoucherTypes: len=%d err=%v", len(vts), err)
	}
	if vts[0].Series[0].NumberingBehavior != "Auto Renumber" || !vts[0].Series[0].AutoRenumber {
		t.Fatalf("expected Sales Auto Renumber flags, got %+v", vts[0].Series[0])
	}
	if vts[1].Series[0].NumberingBehavior != "Auto Retain" || vts[1].Series[0].AutoRenumber {
		t.Fatalf("expected Receipt Auto Retain with AutoRenumber=false, got %+v", vts[1].Series[0])
	}
	encoded, _ := json.Marshal(vts)
	if !strings.Contains(string(encoded), `"numbering_behavior":"Auto Retain"`) || !strings.Contains(string(encoded), `"auto_renumber":true`) {
		t.Fatalf("unexpected JSON serialization: %s", string(encoded))
	}
}
