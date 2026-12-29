package envelopes

import (
	"fmt"

	"github.com/opentally/opentally-bridge/internal/tally"
)

// ReportType is the closed allowlist of all 13 authoritative Tally financial & inventory reports.
type ReportType string

const (
	ReportProfitAndLoss         ReportType = "profit_and_loss"
	ReportBalanceSheet          ReportType = "balance_sheet"
	ReportTrialBalance          ReportType = "trial_balance"
	ReportStockSummary          ReportType = "stock_summary"
	ReportGodownSummary         ReportType = "godown_summary"
	ReportBatchSummary          ReportType = "batch_summary"
	ReportReorderStatus         ReportType = "reorder_status"
	ReportPendingSalesOrders    ReportType = "pending_sales_orders"
	ReportPendingPurchaseOrders ReportType = "pending_purchase_orders"
	ReportCostCentreSummary     ReportType = "cost_centre_summary"
	ReportCashFlow              ReportType = "cash_flow"
	ReportBillsReceivable       ReportType = "bills_receivable"
	ReportBillsPayable          ReportType = "bills_payable"
)

// AllReportTypes lists all 13 supported authoritative reports in canonical sync order.
var AllReportTypes = []ReportType{
	ReportProfitAndLoss,
	ReportBalanceSheet,
	ReportTrialBalance,
	ReportStockSummary,
	ReportGodownSummary,
	ReportBatchSummary,
	ReportReorderStatus,
	ReportPendingSalesOrders,
	ReportPendingPurchaseOrders,
	ReportCostCentreSummary,
	ReportCashFlow,
	ReportBillsReceivable,
	ReportBillsPayable,
}

// IsValidReportType returns true if rt is one of the 13 allowlisted report types.
func IsValidReportType(rt ReportType) bool {
	for _, candidate := range AllReportTypes {
		if candidate == rt {
			return true
		}
	}
	return false
}

// ReportEnvelope builds the Tally XML export envelope for any of the 13 allowlisted reports.
func ReportEnvelope(reportType ReportType, companyName string, from, to tally.TallyDate) (string, error) {
	if _, err := tally.ParseTallyDate(string(from)); err != nil {
		return "", err
	}
	if _, err := tally.ParseTallyDate(string(to)); err != nil {
		return "", err
	}
	co := tally.EscapeXMLText(companyName)

	switch reportType {
	case ReportProfitAndLoss:
		return nativeReportEnvelope("Profit and Loss", co, from, to, true), nil
	case ReportBalanceSheet:
		return nativeReportEnvelope("Balance Sheet", co, from, to, true), nil
	case ReportStockSummary:
		return nativeReportEnvelope("Stock Summary", co, from, to, true), nil
	case ReportGodownSummary:
		return nativeReportEnvelope("Godown Summary", co, from, to, true), nil
	case ReportCashFlow:
		return nativeReportEnvelope("Cash Flow", co, from, to, true), nil
	case ReportBillsReceivable:
		return nativeReportEnvelope("Bills Receivable", co, from, to, false), nil
	case ReportBillsPayable:
		return nativeReportEnvelope("Bills Payable", co, from, to, false), nil
	case ReportTrialBalance:
		return trialBalanceEnvelope(co, from, to), nil
	case ReportBatchSummary:
		return batchSummaryEnvelope(co, from, to), nil
	case ReportReorderStatus:
		return reorderStatusEnvelope(co, from, to), nil
	case ReportPendingSalesOrders:
		return nativeReportEnvelope("Sales Order Outstandings", co, from, to, true), nil
	case ReportPendingPurchaseOrders:
		return nativeReportEnvelope("Purchase Order Outstandings", co, from, to, true), nil
	case ReportCostCentreSummary:
		return costCentreSummaryEnvelope(co, from, to), nil
	default:
		return "", fmt.Errorf("envelopes: unsupported report type %q", reportType)
	}
}

func nativeReportEnvelope(reportID, escapedCompany string, from, to tally.TallyDate, explode bool) string {
	explodeTag := ""
	if explode {
		explodeTag = "\n        <EXPLODEFLAG>Yes</EXPLODEFLAG>"
	}
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Data</TYPE>
    <ID>%s</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVCURRENTCOMPANY>%s</SVCURRENTCOMPANY>
        <SVFROMDATE TYPE="Date">%s</SVFROMDATE>
        <SVTODATE TYPE="Date">%s</SVTODATE>%s
      </STATICVARIABLES>
    </DESC>
  </BODY>
</ENVELOPE>`, reportID, escapedCompany, from, to, explodeTag)
}

func trialBalanceEnvelope(escapedCompany string, from, to tally.TallyDate) string {
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyTrialBalance</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVCURRENTCOMPANY>%s</SVCURRENTCOMPANY>
        <SVFROMDATE TYPE="Date">%s</SVFROMDATE>
        <SVTODATE TYPE="Date">%s</SVTODATE>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <COLLECTION NAME="OpenTallyTrialBalance" ISMODIFY="No" ISINITIALIZE="Yes">
            <TYPE>Ledger</TYPE>
            <FETCH>NAME, GUID, PARENT, TBALOPENING, DEBITTOTALS, CREDITTOTALS, TBALCLOSING, CURRENCYNAME</FETCH>
            <COMPUTE>CompanyGUID : $GUID:Company:##SVCurrentCompany</COMPUTE>
          </COLLECTION>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, escapedCompany, from, to)
}

func batchSummaryEnvelope(escapedCompany string, from, to tally.TallyDate) string {
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyBatchSummary</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVCURRENTCOMPANY>%s</SVCURRENTCOMPANY>
        <SVFROMDATE TYPE="Date">%s</SVFROMDATE>
        <SVTODATE TYPE="Date">%s</SVTODATE>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <COLLECTION NAME="OpenTallyBatchSummary" ISMODIFY="No" ISINITIALIZE="Yes">
            <TYPE>StockItem</TYPE>
            <FETCH>Name, GUID, Parent, BaseUnits, IsBatchWiseOn, BatchAllocations.*</FETCH>
          </COLLECTION>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, escapedCompany, from, to)
}

func reorderStatusEnvelope(escapedCompany string, from, to tally.TallyDate) string {
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyReorderStatus</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVCURRENTCOMPANY>%s</SVCURRENTCOMPANY>
        <SVFROMDATE TYPE="Date">%s</SVFROMDATE>
        <SVTODATE TYPE="Date">%s</SVTODATE>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <COLLECTION NAME="OpenTallyReorderStatus" ISMODIFY="No" ISINITIALIZE="Yes">
            <TYPE>StockItem</TYPE>
            <FETCH>Name, GUID, Parent, BaseUnits, ClosingBalance, ReorderValue, MinimumOrderBase</FETCH>
            <COMPUTE>ClosingQtyNum : $$Number:$ClosingBalance</COMPUTE>
          </COLLECTION>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, escapedCompany, from, to)
}

func costCentreSummaryEnvelope(escapedCompany string, from, to tally.TallyDate) string {
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyCostCentreSummary</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVCURRENTCOMPANY>%s</SVCURRENTCOMPANY>
        <SVFROMDATE TYPE="Date">%s</SVFROMDATE>
        <SVTODATE TYPE="Date">%s</SVTODATE>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <COLLECTION NAME="OpenTallyCostCentreSummary" ISMODIFY="No" ISINITIALIZE="Yes">
            <TYPE>CostCentre</TYPE>
            <FETCH>Name, GUID, Parent, OpeningBalance, ClosingBalance</FETCH>
          </COLLECTION>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, escapedCompany, from, to)
}
