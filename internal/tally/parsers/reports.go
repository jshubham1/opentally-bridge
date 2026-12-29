package parsers

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
)

// StatementRow represents one line in Tally's Profit & Loss or Balance Sheet report,
// preserving Present vs Empty on both sub-column and main-column amounts.
type StatementRow struct {
	Name       string        `json:"name"`
	SubAmount  OptionalPaise `json:"sub_amount"`
	MainAmount OptionalPaise `json:"main_amount"`
}

// StatementReport holds parsed Profit & Loss or Balance Sheet rows.
type StatementReport struct {
	ReportType envelopes.ReportType `json:"report_type"`
	Rows       []StatementRow       `json:"rows"`
}

// TrialBalanceRow represents one ledger row from OpenTallyTrialBalance.
type TrialBalanceRow struct {
	GUID                   string `json:"tally_guid"`
	Name                   string `json:"name"`
	Parent                 string `json:"parent"`
	CompanyGUID            string `json:"company_guid,omitempty"`
	CurrencyName           string `json:"currency_name,omitempty"`
	OpeningPaise           int64  `json:"opening_paise"`
	DebitTotalsPaise       int64  `json:"debit_totals_paise"`
	CreditTotalsPaise      int64  `json:"credit_totals_paise"`
	ClosingPaise           int64  `json:"closing_paise"`
	ClosingStockException  bool   `json:"closing_stock_exception,omitempty"`
	RowEquationConsistent  bool   `json:"row_equation_consistent"`
}

// TrialBalanceReport holds structured Trial Balance rows and accounting balance verification.
type TrialBalanceReport struct {
	CompanyGUID      string            `json:"company_guid,omitempty"`
	Rows             []TrialBalanceRow `json:"rows"`
	TotalOpening     int64             `json:"total_opening_paise"`
	TotalDebits      int64             `json:"total_debits_paise"`
	TotalCredits     int64             `json:"total_credits_paise"`
	TotalClosingDiff int64             `json:"total_closing_diff_paise"`
	IsBalanced       bool              `json:"is_balanced"`
}

// StockSummaryRow represents one row in Stock Summary / Godown Summary / Negative Stock.
type StockSummaryRow struct {
	Name              string        `json:"name"`
	ClosingQty        float64       `json:"closing_qty"`
	ClosingQtyDisplay string        `json:"closing_qty_display,omitempty"`
	ClosingRate       float64       `json:"closing_rate"`
	ClosingValue      OptionalPaise `json:"closing_value"`
}

// ReorderRow represents one row from OpenTallyReorderStatus.
type ReorderRow struct {
	GUID         string  `json:"tally_guid"`
	Name         string  `json:"name"`
	Parent       string  `json:"parent,omitempty"`
	BaseUnit     string  `json:"base_unit,omitempty"`
	ClosingQty   float64 `json:"closing_qty"`
	ReorderLevel float64 `json:"reorder_level"`
	MinOrderQty  float64 `json:"min_order_qty"`
	Shortfall    float64 `json:"shortfall"`
}

// CostCentreRow represents one row from OpenTallyCostCentreSummary.
type CostCentreRow struct {
	GUID                string `json:"tally_guid"`
	Name                string `json:"name"`
	Parent              string `json:"parent,omitempty"`
	OpeningBalancePaise int64  `json:"opening_balance_paise"`
	ClosingBalancePaise int64  `json:"closing_balance_paise"`
}

// BillOutstandingRow represents a row from Tally's native Bills Receivable / Bills Payable report.
type BillOutstandingRow struct {
	BillRef      string        `json:"bill_ref"`
	BillDate     string        `json:"bill_date,omitempty"`
	PartyName    string        `json:"party_name"`
	PendingAmt   OptionalPaise `json:"pending_amount"`
	DueDate      string        `json:"due_date,omitempty"`
	OverdueDays  int           `json:"overdue_days,omitempty"`
}

// ParsedReport is the unified payload sent to POST /api/tally-sync/v1/ingest/reports.
type ParsedReport struct {
	ReportType     envelopes.ReportType `json:"report_type"`
	Payload        any                  `json:"payload,omitempty"`
	PayloadJSON    string               `json:"payload_json,omitempty"`
	IsBalanced     *bool                `json:"is_balanced,omitempty"`
	ChecksumSHA256 string               `json:"checksum_sha256"`
}

// ParseProfitAndLoss parses Tally's Profit and Loss report shape:
// repeating <DSPACCNAME><DSPDISPNAME>...</DSPDISPNAME></DSPACCNAME> paired with
// <PLAMT><PLSUBAMT>...</PLSUBAMT><BSMAINAMT>...</BSMAINAMT></PLAMT>.
func ParseProfitAndLoss(raw []byte) (*StatementReport, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	return parseDualShapeStatement(envelopes.ReportProfitAndLoss, raw)
}

// ParseBalanceSheet parses Tally's Balance Sheet report shape:
// repeating <BSNAME><DSPACCNAME><DSPDISPNAME>...</DSPDISPNAME></DSPACCNAME></BSNAME> paired with
// <BSAMT><BSSUBAMT>...</BSSUBAMT><BSMAINAMT>...</BSMAINAMT></BSAMT>.
func ParseBalanceSheet(raw []byte) (*StatementReport, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	return parseDualShapeStatement(envelopes.ReportBalanceSheet, raw)
}

func parseDualShapeStatement(rt envelopes.ReportType, raw []byte) (*StatementReport, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var rows []StatementRow
	var currentName string
	hasPendingName := false

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parsers: parse %s: %w", rt, err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		tag := strings.ToUpper(start.Name.Local)
		switch tag {
		case "BSNAME":
			var block struct {
				Acc struct {
					DispName string `xml:"DSPDISPNAME"`
				} `xml:"DSPACCNAME"`
			}
			if err := dec.DecodeElement(&block, &start); err != nil {
				return nil, fmt.Errorf("parsers: decode BSNAME: %w", err)
			}
			currentName = cleanStr(block.Acc.DispName)
			hasPendingName = true

		case "DSPACCNAME":
			var block struct {
				DispName string `xml:"DSPDISPNAME"`
			}
			if err := dec.DecodeElement(&block, &start); err != nil {
				return nil, fmt.Errorf("parsers: decode DSPACCNAME: %w", err)
			}
			currentName = cleanStr(block.DispName)
			hasPendingName = true

		case "PLAMT":
			var amt struct {
				Sub  string `xml:"PLSUBAMT"`
				Main string `xml:"BSMAINAMT"`
			}
			if err := dec.DecodeElement(&amt, &start); err != nil {
				return nil, fmt.Errorf("parsers: decode PLAMT: %w", err)
			}
			sub, err := ParseOptionalPaise(amt.Sub)
			if err != nil {
				return nil, fmt.Errorf("parsers: PLSUBAMT for %q: %w", currentName, err)
			}
			mainAmt, err := ParseOptionalPaise(amt.Main)
			if err != nil {
				return nil, fmt.Errorf("parsers: BSMAINAMT for %q: %w", currentName, err)
			}
			if hasPendingName {
				rows = append(rows, StatementRow{
					Name:       currentName,
					SubAmount:  sub,
					MainAmount: mainAmt,
				})
				hasPendingName = false
			}

		case "BSAMT":
			var amt struct {
				Sub  string `xml:"BSSUBAMT"`
				Main string `xml:"BSMAINAMT"`
			}
			if err := dec.DecodeElement(&amt, &start); err != nil {
				return nil, fmt.Errorf("parsers: decode BSAMT: %w", err)
			}
			sub, err := ParseOptionalPaise(amt.Sub)
			if err != nil {
				return nil, fmt.Errorf("parsers: BSSUBAMT for %q: %w", currentName, err)
			}
			mainAmt, err := ParseOptionalPaise(amt.Main)
			if err != nil {
				return nil, fmt.Errorf("parsers: BSMAINAMT for %q: %w", currentName, err)
			}
			if hasPendingName {
				rows = append(rows, StatementRow{
					Name:       currentName,
					SubAmount:  sub,
					MainAmount: mainAmt,
				})
				hasPendingName = false
			}
		}
	}

	return &StatementReport{
		ReportType: rt,
		Rows:       rows,
	}, nil
}

// ParseTrialBalance parses OpenTallyTrialBalance rows, checks per-ledger TBALCLOSING == TBALOPENING + DEBITTOTALS + CREDITTOTALS
// (with non-fatal handling for manually keyed Closing Stock ledgers), and verifies overall Trial Balance equilibrium.
func ParseTrialBalance(raw []byte) (*TrialBalanceReport, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Ledgers []struct {
						NameAttr     string `xml:"NAME,attr"`
						Name         string `xml:"NAME"`
						GUID         string `xml:"GUID"`
						Parent       string `xml:"PARENT"`
						CompanyGUID  string `xml:"COMPANYGUID"`
						CurrencyName string `xml:"CURRENCYNAME"`
						TBalOpening  string `xml:"TBALOPENING"`
						DebitTotals  string `xml:"DEBITTOTALS"`
						CreditTotals string `xml:"CREDITTOTALS"`
						TBalClosing  string `xml:"TBALCLOSING"`
					} `xml:"LEDGER"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse trial balance: %w", err)
	}

	rep := &TrialBalanceReport{}
	for _, l := range doc.Body.Data.Collection.Ledgers {
		name := cleanStr(l.Name)
		if name == "" {
			name = cleanStr(l.NameAttr)
		}
		if rep.CompanyGUID == "" && cleanStr(l.CompanyGUID) != "" {
			rep.CompanyGUID = cleanStr(l.CompanyGUID)
		}
		op := ParsePaiseOrZero(l.TBalOpening)
		dr := ParsePaiseOrZero(l.DebitTotals)
		cr := ParsePaiseOrZero(l.CreditTotals)
		cl := ParsePaiseOrZero(l.TBalClosing)

		consistent := (op + dr + cr) == cl
		closingStockEx := false
		if !consistent && strings.Contains(strings.ToLower(cleanStr(l.Parent)), "stock-in-hand") {
			// Known TallyPrime exception: manually keyed Closing Stock ledgers hold opening in TBALCLOSING.
			closingStockEx = true
		}

		rep.Rows = append(rep.Rows, TrialBalanceRow{
			GUID:                  cleanStr(l.GUID),
			Name:                  name,
			Parent:                cleanStr(l.Parent),
			CompanyGUID:           cleanStr(l.CompanyGUID),
			CurrencyName:          cleanStr(l.CurrencyName),
			OpeningPaise:          op,
			DebitTotalsPaise:      dr,
			CreditTotalsPaise:     cr,
			ClosingPaise:          cl,
			ClosingStockException: closingStockEx,
			RowEquationConsistent: consistent,
		})
		rep.TotalOpening += op
		rep.TotalDebits += dr
		rep.TotalCredits += cr
		rep.TotalClosingDiff += cl
	}
	rep.IsBalanced = rep.TotalClosingDiff == 0
	return rep, nil
}

// ParseReport dispatches parsing for any of the 13 allowlisted authoritative Tally reports
// and computes a deterministic payload checksum.
func ParseReport(rt envelopes.ReportType, raw []byte) (*ParsedReport, error) {
	if !envelopes.IsValidReportType(rt) {
		return nil, fmt.Errorf("parsers: unsupported report type %q", rt)
	}
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}

	var payload any
	var isBalanced *bool

	switch rt {
	case envelopes.ReportProfitAndLoss:
		r, err := ParseProfitAndLoss(raw)
		if err != nil {
			return nil, err
		}
		payload = r
	case envelopes.ReportBalanceSheet:
		r, err := ParseBalanceSheet(raw)
		if err != nil {
			return nil, err
		}
		payload = r
	case envelopes.ReportTrialBalance:
		r, err := ParseTrialBalance(raw)
		if err != nil {
			return nil, err
		}
		b := r.IsBalanced
		isBalanced = &b
		payload = r
	case envelopes.ReportStockSummary, envelopes.ReportGodownSummary, envelopes.ReportPendingSalesOrders, envelopes.ReportPendingPurchaseOrders:
		rows, err := parseDSPStockSummary(raw)
		if err != nil {
			return nil, err
		}
		payload = map[string]any{"report_type": rt, "rows": rows}
	case envelopes.ReportCashFlow:
		r, err := parseDualShapeStatement(rt, raw)
		if err != nil {
			return nil, err
		}
		payload = r
	case envelopes.ReportBatchSummary:
		items, err := ParseStockBalances(raw)
		if err != nil {
			return nil, err
		}
		payload = map[string]any{"report_type": rt, "items": items}
	case envelopes.ReportReorderStatus:
		rows, err := parseReorderStatus(raw)
		if err != nil {
			return nil, err
		}
		payload = map[string]any{"report_type": rt, "rows": rows}
	case envelopes.ReportCostCentreSummary:
		rows, err := parseCostCentreSummary(raw)
		if err != nil {
			return nil, err
		}
		payload = map[string]any{"report_type": rt, "rows": rows}
	case envelopes.ReportBillsReceivable, envelopes.ReportBillsPayable:
		rows, err := parseNativeBillsReport(raw)
		if err != nil {
			return nil, err
		}
		payload = map[string]any{"report_type": rt, "rows": rows}
	default:
		return nil, fmt.Errorf("parsers: unhandled report type %q", rt)
	}

	var jsonBuf bytes.Buffer
	enc := json.NewEncoder(&jsonBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return nil, fmt.Errorf("parsers: encode report checksum: %w", err)
	}
	encoded := bytes.TrimSuffix(jsonBuf.Bytes(), []byte("\n"))
	sum := sha256.Sum256(encoded)
	return &ParsedReport{
		ReportType:     rt,
		Payload:        payload,
		PayloadJSON:    string(encoded),
		IsBalanced:     isBalanced,
		ChecksumSHA256: hex.EncodeToString(sum[:]),
	}, nil
}

func parseDSPStockSummary(raw []byte) ([]StockSummaryRow, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var rows []StockSummaryRow
	var currentName string
	hasName := false

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parsers: parse stock summary: %w", err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch strings.ToUpper(start.Name.Local) {
		case "DSPACCNAME":
			var block struct {
				DispName string `xml:"DSPDISPNAME"`
			}
			if err := dec.DecodeElement(&block, &start); err != nil {
				return nil, err
			}
			currentName = cleanStr(block.DispName)
			hasName = true
		case "DSPSTKINFO":
			var info struct {
				Cl struct {
					Qty  string `xml:"DSPCLQTY"`
					Rate string `xml:"DSPCLRATE"`
					Amt  string `xml:"DSPCLAMTA"`
				} `xml:"DSPSTKCL"`
			}
			if err := dec.DecodeElement(&info, &start); err != nil {
				return nil, err
			}
			if hasName {
				qty, _ := ParseQty(info.Cl.Qty)
				val, _ := ParseOptionalPaise(info.Cl.Amt)
				rows = append(rows, StockSummaryRow{
					Name:              currentName,
					ClosingQty:        qty,
					ClosingQtyDisplay: cleanStr(info.Cl.Qty),
					ClosingRate:       ParseRate(info.Cl.Rate),
					ClosingValue:      val,
				})
				hasName = false
			}
		}
	}
	return rows, nil
}

func parseReorderStatus(raw []byte) ([]ReorderRow, error) {
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Items []struct {
						NameAttr         string `xml:"NAME,attr"`
						Name             string `xml:"NAME"`
						GUID             string `xml:"GUID"`
						Parent           string `xml:"PARENT"`
						BaseUnits        string `xml:"BASEUNITS"`
						ClosingBalance   string `xml:"CLOSINGBALANCE"`
						ClosingQtyNum    string `xml:"CLOSINGQTYNUM"`
						ReorderValue     string `xml:"REORDERVALUE"`
						MinimumOrderBase string `xml:"MINIMUMORDERBASE"`
					} `xml:"STOCKITEM"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse reorder status: %w", err)
	}
	out := make([]ReorderRow, 0, len(doc.Body.Data.Collection.Items))
	for _, it := range doc.Body.Data.Collection.Items {
		name := cleanStr(it.Name)
		if name == "" {
			name = cleanStr(it.NameAttr)
		}
		var qty float64
		if cleanStr(it.ClosingQtyNum) != "" {
			qty = ParseFloat(it.ClosingQtyNum)
		} else {
			qty, _ = ParseQty(it.ClosingBalance)
		}
		reorder, _ := ParseQty(it.ReorderValue)
		minOrd, _ := ParseQty(it.MinimumOrderBase)
		shortfall := 0.0
		if reorder > qty {
			shortfall = reorder - qty
		}
		out = append(out, ReorderRow{
			GUID:         cleanStr(it.GUID),
			Name:         name,
			Parent:       cleanStr(it.Parent),
			BaseUnit:     cleanStr(it.BaseUnits),
			ClosingQty:   qty,
			ReorderLevel: reorder,
			MinOrderQty:  minOrd,
			Shortfall:    shortfall,
		})
	}
	return out, nil
}

func parseCostCentreSummary(raw []byte) ([]CostCentreRow, error) {
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Centres []struct {
						NameAttr       string `xml:"NAME,attr"`
						Name           string `xml:"NAME"`
						GUID           string `xml:"GUID"`
						Parent         string `xml:"PARENT"`
						OpeningBalance string `xml:"OPENINGBALANCE"`
						ClosingBalance string `xml:"CLOSINGBALANCE"`
					} `xml:"COSTCENTRE"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse cost centres: %w", err)
	}
	out := make([]CostCentreRow, 0, len(doc.Body.Data.Collection.Centres))
	for _, c := range doc.Body.Data.Collection.Centres {
		name := cleanStr(c.Name)
		if name == "" {
			name = cleanStr(c.NameAttr)
		}
		out = append(out, CostCentreRow{
			GUID:                cleanStr(c.GUID),
			Name:                name,
			Parent:              cleanStr(c.Parent),
			OpeningBalancePaise: ParsePaiseOrZero(c.OpeningBalance),
			ClosingBalancePaise: ParsePaiseOrZero(c.ClosingBalance),
		})
	}
	return out, nil
}

func parseNativeBillsReport(raw []byte) ([]BillOutstandingRow, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var rows []BillOutstandingRow
	var cur BillOutstandingRow
	inRow := false

	flush := func() {
		if inRow && (cur.BillRef != "" || cur.PartyName != "") {
			rows = append(rows, cur)
		}
		cur = BillOutstandingRow{}
		inRow = false
	}

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parsers: parse native bills report: %w", err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch strings.ToUpper(start.Name.Local) {
		case "BILLFIXED":
			flush()
			var fixed struct {
				Date  string `xml:"BILLDATE"`
				Ref   string `xml:"BILLREF"`
				Party string `xml:"BILLPARTY"`
			}
			if err := dec.DecodeElement(&fixed, &start); err != nil {
				return nil, err
			}
			cur.BillDate = NormalizeTallyDate(fixed.Date)
			cur.BillRef = cleanStr(fixed.Ref)
			cur.PartyName = cleanStr(fixed.Party)
			inRow = true
		case "BILLCL":
			var val string
			if err := dec.DecodeElement(&val, &start); err != nil {
				return nil, err
			}
			cur.PendingAmt, _ = ParseOptionalPaise(val)
		case "BILLDUE":
			var val string
			if err := dec.DecodeElement(&val, &start); err != nil {
				return nil, err
			}
			cur.DueDate = NormalizeTallyDate(val)
		case "BILLOVERDUE":
			var val string
			if err := dec.DecodeElement(&val, &start); err != nil {
				return nil, err
			}
			cur.OverdueDays = int(ParseInt64(val))
		}
	}
	flush()
	return rows, nil
}
