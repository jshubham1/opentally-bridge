package envelopes

import (
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/opentally/opentally-bridge/internal/tally"
)

// VoucherEntityType enumerates all 14 supported Livekeeping-parity voucher types.
type VoucherEntityType string

const (
	VoucherSales         VoucherEntityType = "sales"
	VoucherSalesInvoice  VoucherEntityType = "sales_invoice"
	VoucherQuotation     VoucherEntityType = "quotation"
	VoucherSalesOrder    VoucherEntityType = "sales_order"
	VoucherDeliveryNote  VoucherEntityType = "delivery_note"
	VoucherCreditNote    VoucherEntityType = "credit_note"
	VoucherReceipt       VoucherEntityType = "receipt"
	VoucherPurchase      VoucherEntityType = "purchase"
	VoucherPurchaseOrder VoucherEntityType = "purchase_order"
	VoucherReceiptNote   VoucherEntityType = "receipt_note"
	VoucherDebitNote     VoucherEntityType = "debit_note"
	VoucherPayment       VoucherEntityType = "payment"
	VoucherContra        VoucherEntityType = "contra"
	VoucherJournal       VoucherEntityType = "journal"
	VoucherStockJournal  VoucherEntityType = "stock_journal"
)

// AllVoucherEntityTypes lists all 14 supported voucher entity types.
var AllVoucherEntityTypes = []VoucherEntityType{
	VoucherSalesInvoice,
	VoucherQuotation,
	VoucherSalesOrder,
	VoucherDeliveryNote,
	VoucherCreditNote,
	VoucherReceipt,
	VoucherPurchase,
	VoucherPurchaseOrder,
	VoucherReceiptNote,
	VoucherDebitNote,
	VoucherPayment,
	VoucherContra,
	VoucherJournal,
	VoucherStockJournal,
}

// BillAllocationInput represents a Tally BILLALLOCATIONS.LIST entry.
type BillAllocationInput struct {
	Name             string `json:"name"`
	BillType         string `json:"bill_type"` // "New Ref", "Agst Ref", "Advance", "On Account"
	BillCreditPeriod string `json:"bill_credit_period,omitempty"`
	AmountPaise      int64  `json:"amount_paise"`
}

// BankAllocationInput represents a Tally BANKALLOCATIONS.LIST entry for UPI/NEFT/Cheque/Cash.
type BankAllocationInput struct {
	Date             string `json:"date"`
	InstrumentDate   string `json:"instrument_date,omitempty"`
	TransactionType  string `json:"transaction_type"` // "e-Fund Transfer", "Inter Bank Transfer", "Cheque", "Cash"
	TransferMode     string `json:"transfer_mode,omitempty"`
	InstrumentNumber string `json:"instrument_number,omitempty"`
	PaymentFavouring string `json:"payment_favouring,omitempty"`
	AmountPaise      int64  `json:"amount_paise"`
}

// VoucherLedgerLeg represents one top-level ledger line (party, tax, round-off, bank, expense).
// Universal Tally sign law: Debit = IsDeemedPositive(true) + AmountPaise < 0;
// Credit = IsDeemedPositive(false) + AmountPaise > 0.
type VoucherLedgerLeg struct {
	LedgerName       string                `json:"ledger_name"`
	IsDeemedPositive bool                  `json:"is_deemed_positive"`
	IsPartyLedger    bool                  `json:"is_party_ledger"`
	TaxComponent     string                `json:"tax_component,omitempty"` // "", "cgst", "sgst", "igst", "cess", "round_off"
	AmountPaise      int64                 `json:"amount_paise"`
	BillAllocations  []BillAllocationInput `json:"bill_allocations,omitempty"`
	BankAllocations  []BankAllocationInput `json:"bank_allocations,omitempty"`
}

// VoucherBatchInput represents a Tally BATCHALLOCATIONS.LIST entry on an inventory line.
type VoucherBatchInput struct {
	GodownName     string `json:"godown_name,omitempty"`
	BatchName      string `json:"batch_name,omitempty"`
	OrderNo        string `json:"order_no,omitempty"`
	OrderDueDate   string `json:"order_due_date,omitempty"` // YYYYMMDD or DD-Mon-YYYY
	TrackingNumber string `json:"tracking_number,omitempty"`
	ActualQty      string `json:"actual_qty"`
	BilledQty      string `json:"billed_qty"`
	AmountPaise    int64  `json:"amount_paise"`
}

// VoucherInventoryLine represents one inventory line in Invoice Mode or Stock Journal.
type VoucherInventoryLine struct {
	StockItemName        string              `json:"stock_item_name"`
	IsDeemedPositive     bool                `json:"is_deemed_positive"`
	Direction            string              `json:"direction,omitempty"` // "out" or "in" (used by stock_journal)
	IsInward             *bool               `json:"is_inward,omitempty"` // Optional boolean alias for stock_journal direction
	Rate                 string              `json:"rate"`
	DiscountPct          string              `json:"discount_pct,omitempty"`
	ActualQty            string              `json:"actual_qty"`
	BilledQty            string              `json:"billed_qty"`
	HSNOverride          string              `json:"hsn_override,omitempty"`
	AccountingLedgerName string              `json:"accounting_ledger_name,omitempty"`
	AmountPaise          int64               `json:"amount_paise"`
	Batches              []VoucherBatchInput `json:"batches,omitempty"`
}

// VoucherWriteRequest carries all validated fields needed to emit zero-TDL Import Data XML
// for any of the 14 voucher types.
type VoucherWriteRequest struct {
	CompanyName          string                 `json:"company_name"`
	CompanyStateCode     string                 `json:"company_state_code,omitempty"` // 2-digit GST state code, e.g. "08"
	Action               string                 `json:"action,omitempty"`             // Defaults to "Create"; "Delete" is forbidden
	EntityType           VoucherEntityType      `json:"entity_type"`
	VoucherTypeName      string                 `json:"voucher_type_name,omitempty"` // Override for custom sub-types (e.g., "Tax Invoice")
	RemoteID             string                 `json:"remote_id"`
	GUID                 string                 `json:"guid,omitempty"` // Defaults to RemoteID
	Date                 string                 `json:"date"`           // Strict YYYYMMDD
	EffectiveDate        string                 `json:"effective_date,omitempty"`
	VoucherNumber        string                 `json:"voucher_number,omitempty"` // Omit on Automatic + Auto Retain
	Reference            string                 `json:"reference,omitempty"`
	ReferenceDate        string                 `json:"reference_date,omitempty"`
	IsOptional           bool                   `json:"is_optional"`
	IsInvoice            *bool                  `json:"is_invoice,omitempty"`
	PartyLedgerName      string                 `json:"party_ledger_name,omitempty"`
	PartyName            string                 `json:"party_name,omitempty"`
	BuyerName            string                 `json:"buyer_name,omitempty"`
	PartyGSTIN           string                 `json:"party_gstin,omitempty"`
	PartyStateCode       string                 `json:"party_state_code,omitempty"`
	GSTRegistrationType  string                 `json:"gst_registration_type,omitempty"`
	StateName            string                 `json:"state_name,omitempty"`
	PlaceOfSupply        string                 `json:"place_of_supply,omitempty"`
	CountryOfResidence   string                 `json:"country_of_residence,omitempty"`
	OrigVoucherNo        string                 `json:"orig_vch_no,omitempty"`
	OrigVoucherDate      string                 `json:"orig_vch_date,omitempty"`
	GSTReasonForNote     string                 `json:"gst_reason_for_note,omitempty"`
	CostCentreName       string                 `json:"cost_centre_name,omitempty"`
	Narration            string                 `json:"narration,omitempty"`
	AllowLargeRoundOff   bool                   `json:"allow_large_round_off,omitempty"`
	LedgerEntries        []VoucherLedgerLeg     `json:"ledger_entries,omitempty"`
	InventoryEntries     []VoucherInventoryLine `json:"inventory_entries,omitempty"`
}

// ValidateVoucherRequest enforces Layer-5 integer-paise zero-sum, sign/polarity, Round Off cap,
// strict TallyDate, GSTIN Mod-36 checksum, intra/inter-state GST rules, and zero ACTION="Delete".
func ValidateVoucherRequest(req *VoucherWriteRequest) error {
	if req == nil {
		return errors.New("voucher: nil request")
	}
	if strings.EqualFold(strings.TrimSpace(req.Action), "delete") {
		return tally.ErrDeleteActionForbidden
	}
	if strings.TrimSpace(req.CompanyName) == "" {
		return errors.New("voucher: company_name is required")
	}
	if strings.TrimSpace(req.RemoteID) == "" {
		return errors.New("voucher: remote_id is required")
	}
	if _, err := tally.ParseTallyDate(req.Date); err != nil {
		return fmt.Errorf("voucher date: %w", err)
	}
	if req.EffectiveDate != "" {
		if _, err := tally.ParseTallyDate(req.EffectiveDate); err != nil {
			return fmt.Errorf("voucher effective_date: %w", err)
		}
	}
	if req.ReferenceDate != "" {
		if _, err := tally.ParseTallyDate(req.ReferenceDate); err != nil {
			return fmt.Errorf("voucher reference_date: %w", err)
		}
	}
	if req.OrigVoucherDate != "" {
		if _, err := tally.ParseTallyDate(req.OrigVoucherDate); err != nil {
			return fmt.Errorf("voucher orig_vch_date: %w", err)
		}
	}
	if _, ok := defaultTallyVoucherType(req.EntityType); !ok {
		return fmt.Errorf("voucher: unsupported entity_type %q", req.EntityType)
	}

	// GSTIN checksum + GST state-code verification when GSTIN is supplied.
	if strings.TrimSpace(req.PartyGSTIN) != "" {
		if err := ValidateGSTIN(req.PartyGSTIN); err != nil {
			return fmt.Errorf("voucher party_gstin: %w", err)
		}
	}

	// Stock Journal validates balanced inventory transfers (outflow positive + inflow negative).
	if req.EntityType == VoucherStockJournal {
		return validateStockJournal(req)
	}

	if len(req.LedgerEntries) == 0 {
		return errors.New("voucher: at least one ledger entry is required")
	}

	var totalPaise int64
	var cgstPaise, sgstPaise, igstPaise int64
	var hasCGST, hasSGST, hasIGST bool

	for idx, leg := range req.LedgerEntries {
		if strings.TrimSpace(leg.LedgerName) == "" {
			return fmt.Errorf("voucher: ledger entry %d missing ledger_name", idx)
		}
		if err := validateSignPolarity(leg.IsDeemedPositive, leg.AmountPaise, fmt.Sprintf("ledger[%d:%s]", idx, leg.LedgerName)); err != nil {
			return err
		}
		if len(leg.BillAllocations) > 0 {
			var billSum int64
			for bIdx, ba := range leg.BillAllocations {
				if strings.TrimSpace(ba.Name) == "" {
					return fmt.Errorf("voucher: ledger[%d] bill allocation %d missing name", idx, bIdx)
				}
				if err := validateSignPolarity(leg.IsDeemedPositive, ba.AmountPaise, fmt.Sprintf("ledger[%d].bill[%d]", idx, bIdx)); err != nil {
					return err
				}
				billSum += ba.AmountPaise
			}
			if billSum != leg.AmountPaise {
				return fmt.Errorf("voucher: ledger[%d] bill allocations sum (%d) != ledger amount (%d)", idx, billSum, leg.AmountPaise)
			}
		}

		comp := strings.ToLower(strings.TrimSpace(leg.TaxComponent))
		if comp == "" {
			comp = inferTaxComponent(leg.LedgerName)
		}
		switch comp {
		case "cgst":
			hasCGST = true
			cgstPaise += absInt64(leg.AmountPaise)
		case "sgst":
			hasSGST = true
			sgstPaise += absInt64(leg.AmountPaise)
		case "igst":
			hasIGST = true
			igstPaise += absInt64(leg.AmountPaise)
		case "round_off":
			if !req.AllowLargeRoundOff && absInt64(leg.AmountPaise) > 100 {
				return fmt.Errorf("voucher: round_off exceeds 100 paise cap (%d paise)", leg.AmountPaise)
			}
		}
		totalPaise += leg.AmountPaise
	}

	for idx, item := range req.InventoryEntries {
		if strings.TrimSpace(item.StockItemName) == "" {
			return fmt.Errorf("voucher: inventory line %d missing stock_item_name", idx)
		}
		if err := validateSignPolarity(item.IsDeemedPositive, item.AmountPaise, fmt.Sprintf("inventory[%d:%s]", idx, item.StockItemName)); err != nil {
			return err
		}
		if len(item.Batches) > 0 {
			var batchSum int64
			for _, b := range item.Batches {
				batchSum += b.AmountPaise
			}
			if batchSum != item.AmountPaise {
				return fmt.Errorf("voucher: inventory[%d] batch sum (%d) != item amount (%d)", idx, batchSum, item.AmountPaise)
			}
		}
		totalPaise += item.AmountPaise
	}

	if totalPaise != 0 {
		return fmt.Errorf("voucher: unbalanced Dr/Cr legs (sum = %d paise, must be 0)", totalPaise)
	}

	// GST State-Code Enforcement: Intra-state -> CGST+SGST only; Inter-state -> IGST only.
	if hasCGST || hasSGST || hasIGST {
		coState := normalizeStateCode(req.CompanyStateCode, "")
		partyState := normalizeStateCode(req.PartyStateCode, req.PartyGSTIN)
		if partyState == "" && req.PlaceOfSupply != "" {
			partyState = StateCodeFromName(req.PlaceOfSupply)
		}
		if hasIGST && (hasCGST || hasSGST) {
			return errors.New("voucher: cannot mix IGST with CGST/SGST on the same voucher")
		}
		if (hasCGST && !hasSGST) || (!hasCGST && hasSGST) {
			return errors.New("voucher: intra-state GST requires both CGST and SGST legs")
		}
		if hasCGST && hasSGST && absInt64(cgstPaise-sgstPaise) > 1 {
			return fmt.Errorf("voucher: CGST (%d) and SGST (%d) differ by more than 1 paise", cgstPaise, sgstPaise)
		}
		if coState != "" && partyState != "" {
			if coState == partyState && hasIGST {
				return fmt.Errorf("voucher: intra-state transaction (%s -> %s) rejects IGST; use CGST+SGST", coState, partyState)
			}
			if coState != partyState && (hasCGST || hasSGST) {
				return fmt.Errorf("voucher: inter-state transaction (%s -> %s) rejects CGST/SGST; use IGST", coState, partyState)
			}
		}
	}

	return nil
}

func resolveStockJournalDirection(item VoucherInventoryLine) string {
	dir := strings.ToLower(strings.TrimSpace(item.Direction))
	switch dir {
	case "inward":
		return "in"
	case "outward":
		return "out"
	case "":
		if item.IsInward != nil {
			if *item.IsInward {
				return "in"
			}
			return "out"
		}
		if item.IsDeemedPositive {
			return "in"
		}
		return "out"
	default:
		return dir
	}
}

func validateStockJournal(req *VoucherWriteRequest) error {
	if len(req.InventoryEntries) < 2 {
		return errors.New("stock_journal: requires at least one outflow and one inflow inventory entry")
	}
	var hasOut, hasIn bool
	var outSum, inSum int64
	for idx, item := range req.InventoryEntries {
		if strings.TrimSpace(item.StockItemName) == "" {
			return fmt.Errorf("stock_journal: line %d missing stock_item_name", idx)
		}
		dir := resolveStockJournalDirection(item)
		switch dir {
		case "out":
			hasOut = true
			if err := validateSignPolarity(false, item.AmountPaise, fmt.Sprintf("stock_journal.out[%d]", idx)); err != nil {
				return err
			}
			outSum += item.AmountPaise
		case "in":
			hasIn = true
			if err := validateSignPolarity(true, item.AmountPaise, fmt.Sprintf("stock_journal.in[%d]", idx)); err != nil {
				return err
			}
			inSum += item.AmountPaise
		default:
			return fmt.Errorf("stock_journal: invalid direction %q", item.Direction)
		}
	}
	if !hasOut || !hasIn {
		return errors.New("stock_journal: must contain both outflow ('out') and inflow ('in') lines")
	}
	if outSum+inSum != 0 {
		return fmt.Errorf("stock_journal: outflow (%d) and inflow (%d) values must balance to 0 paise", outSum, inSum)
	}
	return nil
}

func validateSignPolarity(isDeemedPositive bool, amountPaise int64, label string) error {
	if amountPaise == 0 {
		return fmt.Errorf("voucher: %s amount must be non-zero", label)
	}
	if isDeemedPositive && amountPaise >= 0 {
		return fmt.Errorf("voucher: %s has ISDEEMEDPOSITIVE=Yes (Debit) but non-negative amount %d", label, amountPaise)
	}
	if !isDeemedPositive && amountPaise <= 0 {
		return fmt.Errorf("voucher: %s has ISDEEMEDPOSITIVE=No (Credit) but non-positive amount %d", label, amountPaise)
	}
	return nil
}

// BuildVoucherCreateEnvelope validates req and builds a zero-TDL Tally Import Data XML envelope
// supporting all 14 voucher types with strict ACTION="Create" (never ACTION="Delete").
func BuildVoucherCreateEnvelope(req VoucherWriteRequest) (string, error) {
	if err := ValidateVoucherRequest(&req); err != nil {
		return "", err
	}

	action := strings.TrimSpace(req.Action)
	if action == "" {
		action = "Create"
	}
	if !strings.EqualFold(action, "Create") {
		if strings.EqualFold(action, "Delete") {
			return "", tally.ErrDeleteActionForbidden
		}
		return "", fmt.Errorf("voucher: BuildVoucherCreateEnvelope only permits ACTION=Create, got %q", action)
	}

	vchType, _ := defaultTallyVoucherType(req.EntityType)
	if strings.TrimSpace(req.VoucherTypeName) != "" {
		vchType = strings.TrimSpace(req.VoucherTypeName)
	}
	guid := strings.TrimSpace(req.GUID)
	if guid == "" {
		guid = strings.TrimSpace(req.RemoteID)
	}
	effDate := req.EffectiveDate
	if effDate == "" {
		effDate = req.Date
	}

	// Quotations are ALWAYS forced to ISOPTIONAL="Yes" regardless of caller flags.
	isOptional := req.IsOptional
	if req.EntityType == VoucherQuotation {
		isOptional = true
	}

	isInvoice := isDefaultInvoiceEntity(req.EntityType) && len(req.InventoryEntries) > 0
	if req.IsInvoice != nil {
		isInvoice = *req.IsInvoice
	}

	objView := "Accounting Voucher View"
	if req.EntityType == VoucherStockJournal {
		objView = "Consumption Voucher View"
	} else if isInvoice {
		objView = "Invoice Voucher View"
	}

	var b strings.Builder
	b.WriteString(`<ENVELOPE>` + "\n")
	b.WriteString(`  <HEADER><TALLYREQUEST>Import Data</TALLYREQUEST></HEADER>` + "\n")
	b.WriteString(`  <BODY>` + "\n")
	b.WriteString(`    <IMPORTDATA>` + "\n")
	b.WriteString(`      <REQUESTDESC>` + "\n")
	b.WriteString(`        <REPORTNAME>Vouchers</REPORTNAME>` + "\n")
	b.WriteString(`        <STATICVARIABLES><SVCURRENTCOMPANY>` + tally.EscapeXMLText(req.CompanyName) + `</SVCURRENTCOMPANY></STATICVARIABLES>` + "\n")
	b.WriteString(`      </REQUESTDESC>` + "\n")
	b.WriteString(`      <REQUESTDATA>` + "\n")
	b.WriteString(`        <TALLYMESSAGE xmlns:UDF="TallyUDF">` + "\n")
	fmt.Fprintf(&b, `          <VOUCHER REMOTEID="%s" VCHTYPE="%s" ACTION="Create" OBJVIEW="%s">`+"\n",
		tally.EscapeXMLAttr(req.RemoteID), tally.EscapeXMLAttr(vchType), tally.EscapeXMLAttr(objView))
	writeTag(&b, 12, "GUID", guid)
	writeTag(&b, 12, "DATE", req.Date)
	writeTag(&b, 12, "EFFECTIVEDATE", effDate)
	writeTag(&b, 12, "VOUCHERTYPENAME", vchType)
	if strings.TrimSpace(req.VoucherNumber) != "" {
		writeTag(&b, 12, "VOUCHERNUMBER", strings.TrimSpace(req.VoucherNumber))
	}
	if strings.TrimSpace(req.Reference) != "" {
		writeTag(&b, 12, "REFERENCE", strings.TrimSpace(req.Reference))
	}
	if strings.TrimSpace(req.ReferenceDate) != "" {
		writeTag(&b, 12, "REFERENCEDATE", strings.TrimSpace(req.ReferenceDate))
	}
	writeTag(&b, 12, "ISOPTIONAL", yesNo(isOptional))
	if isInvoice {
		writeTag(&b, 12, "ISINVOICE", "Yes")
	}
	writeTag(&b, 12, "PERSISTEDVIEW", objView)
	if strings.TrimSpace(req.PartyLedgerName) != "" {
		writeTag(&b, 12, "PARTYLEDGERNAME", strings.TrimSpace(req.PartyLedgerName))
	}
	if strings.TrimSpace(req.PartyName) != "" {
		writeTag(&b, 12, "PARTYNAME", strings.TrimSpace(req.PartyName))
	} else if strings.TrimSpace(req.PartyLedgerName) != "" {
		writeTag(&b, 12, "PARTYNAME", strings.TrimSpace(req.PartyLedgerName))
	}
	if strings.TrimSpace(req.BuyerName) != "" {
		writeTag(&b, 12, "BASICBUYERNAME", strings.TrimSpace(req.BuyerName))
	}
	if strings.TrimSpace(req.PartyGSTIN) != "" {
		writeTag(&b, 12, "PARTYGSTIN", strings.TrimSpace(req.PartyGSTIN))
	}
	if strings.TrimSpace(req.GSTRegistrationType) != "" {
		writeTag(&b, 12, "GSTREGISTRATIONTYPE", strings.TrimSpace(req.GSTRegistrationType))
	}
	if strings.TrimSpace(req.StateName) != "" {
		writeTag(&b, 12, "STATENAME", strings.TrimSpace(req.StateName))
	}
	if strings.TrimSpace(req.PlaceOfSupply) != "" {
		writeTag(&b, 12, "PLACEOFSUPPLY", strings.TrimSpace(req.PlaceOfSupply))
	}
	if strings.TrimSpace(req.CountryOfResidence) != "" {
		writeTag(&b, 12, "COUNTRYOFRESIDENCE", strings.TrimSpace(req.CountryOfResidence))
	}
	if strings.TrimSpace(req.OrigVoucherNo) != "" {
		writeTag(&b, 12, "ORIGVCHNO", strings.TrimSpace(req.OrigVoucherNo))
	}
	if strings.TrimSpace(req.OrigVoucherDate) != "" {
		writeTag(&b, 12, "ORIGVCHDATE", strings.TrimSpace(req.OrigVoucherDate))
	}
	if strings.TrimSpace(req.GSTReasonForNote) != "" {
		writeTag(&b, 12, "GSTREASONFORISSUINGNOTE", strings.TrimSpace(req.GSTReasonForNote))
	}
	if strings.TrimSpace(req.Narration) != "" {
		writeTag(&b, 12, "NARRATION", strings.TrimSpace(req.Narration))
	}

	if req.EntityType == VoucherStockJournal {
		writeStockJournalEntries(&b, req.InventoryEntries)
	} else {
		ledgerTag := "ALLLEDGERENTRIES.LIST"
		if isInvoice {
			ledgerTag = "LEDGERENTRIES.LIST"
		}
		for _, leg := range req.LedgerEntries {
			writeLedgerEntry(&b, ledgerTag, leg)
		}
		for _, item := range req.InventoryEntries {
			writeInventoryEntry(&b, "ALLINVENTORYENTRIES.LIST", item)
		}
	}

	b.WriteString(`          </VOUCHER>` + "\n")
	b.WriteString(`        </TALLYMESSAGE>` + "\n")
	b.WriteString(`      </REQUESTDATA>` + "\n")
	b.WriteString(`    </IMPORTDATA>` + "\n")
	b.WriteString(`  </BODY>` + "\n")
	b.WriteString(`</ENVELOPE>`)
	return b.String(), nil
}

func writeLedgerEntry(b *strings.Builder, tag string, leg VoucherLedgerLeg) {
	fmt.Fprintf(b, "            <%s>\n", tag)
	writeTag(b, 14, "LEDGERNAME", leg.LedgerName)
	writeTag(b, 14, "ISDEEMEDPOSITIVE", yesNo(leg.IsDeemedPositive))
	writeTag(b, 14, "ISPARTYLEDGER", yesNo(leg.IsPartyLedger))
	writeTag(b, 14, "AMOUNT", FormatPaise(leg.AmountPaise))
	for _, ba := range leg.BillAllocations {
		b.WriteString("              <BILLALLOCATIONS.LIST>\n")
		writeTag(b, 16, "NAME", ba.Name)
		if ba.BillType != "" {
			writeTag(b, 16, "BILLTYPE", ba.BillType)
		}
		if ba.BillCreditPeriod != "" {
			writeTag(b, 16, "BILLCREDITPERIOD", ba.BillCreditPeriod)
		}
		writeTag(b, 16, "AMOUNT", FormatPaise(ba.AmountPaise))
		b.WriteString("              </BILLALLOCATIONS.LIST>\n")
	}
	for _, bk := range leg.BankAllocations {
		b.WriteString("              <BANKALLOCATIONS.LIST>\n")
		if bk.Date != "" {
			writeTag(b, 16, "DATE", bk.Date)
		}
		if bk.InstrumentDate != "" {
			writeTag(b, 16, "INSTRUMENTDATE", bk.InstrumentDate)
		} else if bk.Date != "" {
			writeTag(b, 16, "INSTRUMENTDATE", bk.Date)
		}
		if bk.TransactionType != "" {
			writeTag(b, 16, "TRANSACTIONTYPE", bk.TransactionType)
		}
		if bk.TransferMode != "" {
			writeTag(b, 16, "TRANSFERMODE", bk.TransferMode)
		}
		if bk.InstrumentNumber != "" {
			writeTag(b, 16, "INSTRUMENTNUMBER", bk.InstrumentNumber)
		}
		if bk.PaymentFavouring != "" {
			writeTag(b, 16, "PAYMENTFAVOURING", bk.PaymentFavouring)
		}
		writeTag(b, 16, "AMOUNT", FormatPaise(bk.AmountPaise))
		b.WriteString("              </BANKALLOCATIONS.LIST>\n")
	}
	fmt.Fprintf(b, "            </%s>\n", tag)
}

func writeInventoryEntry(b *strings.Builder, tag string, item VoucherInventoryLine) {
	fmt.Fprintf(b, "            <%s>\n", tag)
	writeTag(b, 14, "STOCKITEMNAME", item.StockItemName)
	writeTag(b, 14, "ISDEEMEDPOSITIVE", yesNo(item.IsDeemedPositive))
	if item.Rate != "" {
		writeTag(b, 14, "RATE", item.Rate)
	}
	if item.DiscountPct != "" {
		writeTag(b, 14, "DISCOUNT", item.DiscountPct)
	}
	writeTag(b, 14, "AMOUNT", FormatPaise(item.AmountPaise))
	if item.ActualQty != "" {
		writeTag(b, 14, "ACTUALQTY", item.ActualQty)
	}
	if item.BilledQty != "" {
		writeTag(b, 14, "BILLEDQTY", item.BilledQty)
	}
	if item.HSNOverride != "" {
		writeTag(b, 14, "GSTOVRDNHSNCODE", item.HSNOverride)
	}
	for _, batch := range item.Batches {
		b.WriteString("              <BATCHALLOCATIONS.LIST>\n")
		if batch.GodownName != "" {
			writeTag(b, 16, "GODOWNNAME", batch.GodownName)
		}
		if batch.BatchName != "" {
			writeTag(b, 16, "BATCHNAME", batch.BatchName)
		}
		if batch.OrderNo != "" {
			writeTag(b, 16, "ORDERNO", batch.OrderNo)
		}
		if batch.OrderDueDate != "" {
			due := batch.OrderDueDate
			if d, err := tally.ParseTallyDate(due); err == nil {
				due = d.OrderDueDate()
			}
			writeTag(b, 16, "ORDERDUEDATE", due)
		}
		if batch.TrackingNumber != "" {
			writeTag(b, 16, "TRACKINGNUMBER", batch.TrackingNumber)
		}
		writeTag(b, 16, "AMOUNT", FormatPaise(batch.AmountPaise))
		if batch.ActualQty != "" {
			writeTag(b, 16, "ACTUALQTY", batch.ActualQty)
		}
		if batch.BilledQty != "" {
			writeTag(b, 16, "BILLEDQTY", batch.BilledQty)
		}
		b.WriteString("              </BATCHALLOCATIONS.LIST>\n")
	}
	if item.AccountingLedgerName != "" {
		b.WriteString("              <ACCOUNTINGALLOCATIONS.LIST>\n")
		writeTag(b, 16, "LEDGERNAME", item.AccountingLedgerName)
		writeTag(b, 16, "ISDEEMEDPOSITIVE", yesNo(item.IsDeemedPositive))
		writeTag(b, 16, "AMOUNT", FormatPaise(item.AmountPaise))
		b.WriteString("              </ACCOUNTINGALLOCATIONS.LIST>\n")
	}
	fmt.Fprintf(b, "            </%s>\n", tag)
}

func writeStockJournalEntries(b *strings.Builder, items []VoucherInventoryLine) {
	for _, item := range items {
		dir := resolveStockJournalDirection(item)
		if dir == "out" {
			item.IsDeemedPositive = false
			writeInventoryEntry(b, "INVENTORYENTRIESOUT.LIST", item)
		} else {
			item.IsDeemedPositive = true
			writeInventoryEntry(b, "INVENTORYENTRIESIN.LIST", item)
		}
	}
}

func normalizeMasterWriteAction(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "create") {
		return "Create", nil
	}
	if strings.EqualFold(trimmed, "alter") {
		return "Alter", nil
	}
	if strings.EqualFold(trimmed, "delete") {
		return "", tally.ErrDeleteActionForbidden
	}
	return "", fmt.Errorf("master: unsupported action %q (permitted: Create, Alter)", trimmed)
}

// LedgerWriteRequest carries fields to create or alter a Party or General Ledger via Import Data -> All Masters.
type LedgerWriteRequest struct {
	CompanyName         string              `json:"company_name"`
	Action              string              `json:"action,omitempty"`
	RemoteID            string              `json:"remote_id"`
	OriginalName        string              `json:"original_name,omitempty"`
	Name                string              `json:"name"`
	Parent              string              `json:"parent"` // e.g. "Sundry Debtors", "Sundry Creditors"
	IsBillWiseOn        bool                `json:"is_bill_wise_on"`
	BillCreditPeriod    string              `json:"bill_credit_period,omitempty"`
	Mobile              string              `json:"mobile,omitempty"`
	Phone               string              `json:"phone,omitempty"`
	Email               string              `json:"email,omitempty"`
	ApplicableFrom      string              `json:"applicable_from"` // YYYYMMDD
	AddressLines        []string            `json:"address_lines,omitempty"`
	State               string              `json:"state,omitempty"`
	Country             string              `json:"country,omitempty"`
	Pincode             string              `json:"pincode,omitempty"`
	GSTRegistrationType string              `json:"gst_registration_type,omitempty"`
	GSTIN               string              `json:"gstin,omitempty"`
	PlaceOfSupply       string              `json:"place_of_supply,omitempty"`
	Profile             tally.SchemaProfile `json:"profile,omitempty"`
}

// BuildLedgerCreateEnvelope builds version-aware Ledger Import XML (TallyPrime 3.0+ vs ERP 9)
// supporting ACTION="Create" and ACTION="Alter" while hard-blocking ACTION="Delete".
func BuildLedgerCreateEnvelope(req LedgerWriteRequest) (string, error) {
	action, err := normalizeMasterWriteAction(req.Action)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(req.CompanyName) == "" || strings.TrimSpace(req.Name) == "" {
		return "", errors.New("ledger: company_name and name are required")
	}
	if action == "Create" && strings.TrimSpace(req.Parent) == "" {
		return "", errors.New("ledger: company_name, name, and parent are required")
	}
	if strings.TrimSpace(req.RemoteID) == "" {
		return "", errors.New("ledger: remote_id is required")
	}
	if strings.TrimSpace(req.GSTIN) != "" {
		if err := ValidateGSTIN(req.GSTIN); err != nil {
			return "", fmt.Errorf("ledger gstin: %w", err)
		}
	}
	appFrom := req.ApplicableFrom
	if appFrom != "" {
		if _, err := tally.ParseTallyDate(appFrom); err != nil {
			return "", fmt.Errorf("ledger applicable_from: %w", err)
		}
	}
	profile := req.Profile
	if profile == "" {
		profile = tally.SchemaPrime3Plus
	}
	country := req.Country
	if country == "" {
		country = "India"
	}
	attrName := strings.TrimSpace(req.OriginalName)
	if attrName == "" {
		attrName = strings.TrimSpace(req.Name)
	}
	var cleanedAddress []string
	for _, line := range req.AddressLines {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			cleanedAddress = append(cleanedAddress, trimmed)
		}
	}

	var b strings.Builder
	b.WriteString(`<ENVELOPE>` + "\n")
	b.WriteString(`  <HEADER><TALLYREQUEST>Import Data</TALLYREQUEST></HEADER>` + "\n")
	b.WriteString(`  <BODY>` + "\n")
	b.WriteString(`    <IMPORTDATA>` + "\n")
	b.WriteString(`      <REQUESTDESC>` + "\n")
	b.WriteString(`        <REPORTNAME>All Masters</REPORTNAME>` + "\n")
	b.WriteString(`        <STATICVARIABLES><SVCURRENTCOMPANY>` + tally.EscapeXMLText(req.CompanyName) + `</SVCURRENTCOMPANY></STATICVARIABLES>` + "\n")
	b.WriteString(`      </REQUESTDESC>` + "\n")
	b.WriteString(`      <REQUESTDATA>` + "\n")
	b.WriteString(`        <TALLYMESSAGE xmlns:UDF="TallyUDF">` + "\n")
	fmt.Fprintf(&b, `          <LEDGER NAME="%s" REMOTEID="%s" ACTION="%s">`+"\n",
		tally.EscapeXMLAttr(attrName), tally.EscapeXMLAttr(req.RemoteID), action)
	writeTag(&b, 12, "NAME", req.Name)
	if strings.TrimSpace(req.Parent) != "" {
		writeTag(&b, 12, "PARENT", req.Parent)
	}
	writeTag(&b, 12, "ISBILLWISEON", yesNo(req.IsBillWiseOn))
	if req.BillCreditPeriod != "" {
		writeTag(&b, 12, "BILLCREDITPERIOD", req.BillCreditPeriod)
	}
	if req.Mobile != "" {
		writeTag(&b, 12, "LEDGERMOBILE", req.Mobile)
	}
	if req.Phone != "" {
		writeTag(&b, 12, "LEDGERPHONE", req.Phone)
	}
	if req.Email != "" {
		writeTag(&b, 12, "EMAIL", req.Email)
	}

	if profile == tally.SchemaPrime3Plus {
		b.WriteString("            <LEDMAILINGDETAILS.LIST>\n")
		if appFrom != "" {
			writeTag(&b, 14, "APPLICABLEFROM", appFrom)
		}
		writeTag(&b, 14, "MAILINGNAME", req.Name)
		if len(cleanedAddress) > 0 {
			b.WriteString("              <ADDRESS.LIST TYPE=\"String\">\n")
			for _, line := range cleanedAddress {
				writeTag(&b, 16, "ADDRESS", line)
			}
			b.WriteString("              </ADDRESS.LIST>\n")
		}
		if req.State != "" {
			writeTag(&b, 14, "STATE", req.State)
		}
		writeTag(&b, 14, "COUNTRY", country)
		if req.Pincode != "" {
			writeTag(&b, 14, "PINCODE", req.Pincode)
		}
		b.WriteString("            </LEDMAILINGDETAILS.LIST>\n")

		if req.GSTRegistrationType != "" || req.GSTIN != "" {
			b.WriteString("            <LEDGSTREGDETAILS.LIST>\n")
			if appFrom != "" {
				writeTag(&b, 14, "APPLICABLEFROM", appFrom)
			}
			if req.State != "" {
				writeTag(&b, 14, "STATE", req.State)
			}
			if req.GSTRegistrationType != "" {
				writeTag(&b, 14, "GSTREGISTRATIONTYPE", req.GSTRegistrationType)
			}
			if req.GSTIN != "" {
				writeTag(&b, 14, "GSTIN", req.GSTIN)
			}
			if req.PlaceOfSupply != "" {
				writeTag(&b, 14, "PLACEOFSUPPLY", req.PlaceOfSupply)
			}
			b.WriteString("            </LEDGSTREGDETAILS.LIST>\n")
		}
	} else {
		// Tally.ERP 9 / TallyPrime <= 2.1 flat layout.
		if len(cleanedAddress) > 0 {
			b.WriteString("            <ADDRESS.LIST TYPE=\"String\">\n")
			for _, line := range cleanedAddress {
				writeTag(&b, 14, "ADDRESS", line)
			}
			b.WriteString("            </ADDRESS.LIST>\n")
		}
		if req.State != "" {
			writeTag(&b, 12, "LEDSTATENAME", req.State)
		}
		writeTag(&b, 12, "COUNTRYOFRESIDENCE", country)
		if req.Pincode != "" {
			writeTag(&b, 12, "PINCODE", req.Pincode)
		}
		if req.GSTRegistrationType != "" {
			writeTag(&b, 12, "GSTREGISTRATIONTYPE", req.GSTRegistrationType)
		}
		if req.GSTIN != "" {
			writeTag(&b, 12, "PARTYGSTIN", req.GSTIN)
		}
	}

	b.WriteString(`          </LEDGER>` + "\n")
	b.WriteString(`        </TALLYMESSAGE>` + "\n")
	b.WriteString(`      </REQUESTDATA>` + "\n")
	b.WriteString(`    </IMPORTDATA>` + "\n")
	b.WriteString(`  </BODY>` + "\n")
	b.WriteString(`</ENVELOPE>`)
	return b.String(), nil
}

// StockItemWriteRequest carries fields to create or alter a Stock Item master via Import Data -> All Masters.
type StockItemWriteRequest struct {
	CompanyName     string              `json:"company_name"`
	Action          string              `json:"action,omitempty"`
	RemoteID        string              `json:"remote_id"`
	OriginalName    string              `json:"original_name,omitempty"`
	Name            string              `json:"name"`
	Parent          string              `json:"parent"`
	BaseUnits       string              `json:"base_units"`
	PartNo          string              `json:"part_no,omitempty"`
	ApplicableFrom  string              `json:"applicable_from"`
	GSTApplicable   bool                `json:"gst_applicable"`
	GSTTypeOfSupply string              `json:"gst_type_of_supply,omitempty"` // "Goods" or "Services"
	Taxability      string              `json:"taxability,omitempty"`         // "Taxable", "Exempt", "Nil Rated"
	IGSTRate        float64             `json:"igst_rate"`
	HSNCode         string              `json:"hsn_code,omitempty"`
	HSNDescription  string              `json:"hsn_description,omitempty"`
	Profile         tally.SchemaProfile `json:"profile,omitempty"`
}

// BuildStockItemCreateEnvelope emits StockItem Import XML supporting ACTION="Create" and
// ACTION="Alter" (hard-blocking ACTION="Delete"), preserving &#4; Applicable and &#4; Any
// SysName prefixes, placing HSNDETAILS.LIST strictly after GSTDETAILS.LIST on TallyPrime 3.0+
// and embedding HSNCODE inside GSTDETAILS.LIST on Tally.ERP 9.
func BuildStockItemCreateEnvelope(req StockItemWriteRequest) (string, error) {
	action, err := normalizeMasterWriteAction(req.Action)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(req.CompanyName) == "" || strings.TrimSpace(req.Name) == "" {
		return "", errors.New("stock_item: company_name and name are required")
	}
	if action == "Create" && strings.TrimSpace(req.BaseUnits) == "" {
		return "", errors.New("stock_item: company_name, name, and base_units are required")
	}
	if strings.TrimSpace(req.RemoteID) == "" {
		return "", errors.New("stock_item: remote_id is required")
	}
	if req.ApplicableFrom != "" {
		if _, err := tally.ParseTallyDate(req.ApplicableFrom); err != nil {
			return "", fmt.Errorf("stock_item applicable_from: %w", err)
		}
	}
	profile := req.Profile
	if profile == "" {
		profile = tally.SchemaPrime3Plus
	}
	supplyType := req.GSTTypeOfSupply
	if supplyType == "" {
		supplyType = "Goods"
	}
	taxability := req.Taxability
	if taxability == "" {
		taxability = "Taxable"
	}
	halfRate := req.IGSTRate / 2.0
	attrName := strings.TrimSpace(req.OriginalName)
	if attrName == "" {
		attrName = strings.TrimSpace(req.Name)
	}

	var b strings.Builder
	b.WriteString(`<ENVELOPE>` + "\n")
	b.WriteString(`  <HEADER><TALLYREQUEST>Import Data</TALLYREQUEST></HEADER>` + "\n")
	b.WriteString(`  <BODY>` + "\n")
	b.WriteString(`    <IMPORTDATA>` + "\n")
	b.WriteString(`      <REQUESTDESC>` + "\n")
	b.WriteString(`        <REPORTNAME>All Masters</REPORTNAME>` + "\n")
	b.WriteString(`        <STATICVARIABLES><SVCURRENTCOMPANY>` + tally.EscapeXMLText(req.CompanyName) + `</SVCURRENTCOMPANY></STATICVARIABLES>` + "\n")
	b.WriteString(`      </REQUESTDESC>` + "\n")
	b.WriteString(`      <REQUESTDATA>` + "\n")
	b.WriteString(`        <TALLYMESSAGE xmlns:UDF="TallyUDF">` + "\n")
	fmt.Fprintf(&b, `          <STOCKITEM NAME="%s" REMOTEID="%s" ACTION="%s">`+"\n",
		tally.EscapeXMLAttr(attrName), tally.EscapeXMLAttr(req.RemoteID), action)
	writeTag(&b, 12, "NAME", req.Name)
	if req.Parent != "" {
		writeTag(&b, 12, "PARENT", req.Parent)
	}
	if strings.TrimSpace(req.BaseUnits) != "" {
		writeTag(&b, 12, "BASEUNITS", req.BaseUnits)
	}
	if req.PartNo != "" {
		b.WriteString("            <MAILINGNAME.LIST TYPE=\"String\">\n")
		writeTag(&b, 14, "MAILINGNAME", req.PartNo)
		b.WriteString("            </MAILINGNAME.LIST>\n")
	}
	if req.GSTApplicable {
		writeRawTag(&b, 12, "GSTAPPLICABLE", tally.SysName("Applicable"))
	} else {
		writeRawTag(&b, 12, "GSTAPPLICABLE", tally.SysName("Not Applicable"))
	}
	writeTag(&b, 12, "GSTTYPEOFSUPPLY", supplyType)

	if req.GSTApplicable {
		b.WriteString("            <GSTDETAILS.LIST>\n")
		if req.ApplicableFrom != "" {
			writeTag(&b, 14, "APPLICABLEFROM", req.ApplicableFrom)
		}
		if profile == tally.SchemaLegacyERP9 && req.HSNCode != "" {
			writeTag(&b, 14, "HSNCODE", req.HSNCode)
			if req.HSNDescription != "" {
				writeTag(&b, 14, "HSN", req.HSNDescription)
			}
		}
		writeTag(&b, 14, "TAXABILITY", taxability)
		if profile == tally.SchemaPrime3Plus {
			writeTag(&b, 14, "SRCOFGSTDETAILS", "Specify Details Here")
		}
		writeTag(&b, 14, "ISREVERSECHARGEAPPLICABLE", "No")
		writeTag(&b, 14, "ISNONGSTGOODS", "No")
		b.WriteString("              <STATEWISEDETAILS.LIST>\n")
		writeRawTag(&b, 16, "STATENAME", tally.SysName("Any"))
		writeGSTRateDetail(&b, "Central Tax", formatRate(halfRate))
		writeGSTRateDetail(&b, "State Tax", formatRate(halfRate))
		writeGSTRateDetail(&b, "Integrated Tax", formatRate(req.IGSTRate))
		b.WriteString("              </STATEWISEDETAILS.LIST>\n")
		b.WriteString("            </GSTDETAILS.LIST>\n")

		// TallyPrime 3.0+ requires HSNDETAILS.LIST strictly AFTER GSTDETAILS.LIST.
		if profile == tally.SchemaPrime3Plus && req.HSNCode != "" {
			b.WriteString("            <HSNDETAILS.LIST>\n")
			if req.ApplicableFrom != "" {
				writeTag(&b, 14, "APPLICABLEFROM", req.ApplicableFrom)
			}
			writeTag(&b, 14, "HSNCODE", req.HSNCode)
			if req.HSNDescription != "" {
				writeTag(&b, 14, "HSN", req.HSNDescription)
			}
			writeTag(&b, 14, "SRCOFHSNDETAILS", "Specify Details Here")
			b.WriteString("            </HSNDETAILS.LIST>\n")
		}
	}

	b.WriteString(`          </STOCKITEM>` + "\n")
	b.WriteString(`        </TALLYMESSAGE>` + "\n")
	b.WriteString(`      </REQUESTDATA>` + "\n")
	b.WriteString(`    </IMPORTDATA>` + "\n")
	b.WriteString(`  </BODY>` + "\n")
	b.WriteString(`</ENVELOPE>`)
	return b.String(), nil
}

func writeGSTRateDetail(b *strings.Builder, dutyHead, rate string) {
	b.WriteString("                <RATEDETAILS.LIST>\n")
	writeTag(b, 18, "GSTRATEDUTYHEAD", dutyHead)
	writeTag(b, 18, "GSTRATEVALUATIONTYPE", "Based on Value")
	writeTag(b, 18, "GSTRATE", rate)
	b.WriteString("                </RATEDETAILS.LIST>\n")
}

func defaultTallyVoucherType(et VoucherEntityType) (string, bool) {
	switch et {
	case VoucherSales, VoucherSalesInvoice:
		return "Sales", true
	case VoucherQuotation, VoucherSalesOrder:
		return "Sales Order", true
	case VoucherDeliveryNote:
		return "Delivery Note", true
	case VoucherCreditNote:
		return "Credit Note", true
	case VoucherReceipt:
		return "Receipt", true
	case VoucherPurchase:
		return "Purchase", true
	case VoucherPurchaseOrder:
		return "Purchase Order", true
	case VoucherReceiptNote:
		return "Receipt Note", true
	case VoucherDebitNote:
		return "Debit Note", true
	case VoucherPayment:
		return "Payment", true
	case VoucherContra:
		return "Contra", true
	case VoucherJournal:
		return "Journal", true
	case VoucherStockJournal:
		return "Stock Journal", true
	default:
		return "", false
	}
}

func isDefaultInvoiceEntity(et VoucherEntityType) bool {
	switch et {
	case VoucherSales, VoucherSalesInvoice, VoucherQuotation, VoucherSalesOrder, VoucherDeliveryNote,
		VoucherCreditNote, VoucherPurchase, VoucherPurchaseOrder, VoucherReceiptNote, VoucherDebitNote:
		return true
	default:
		return false
	}
}

// FormatPaise converts signed int64 paise into an exact 2-decimal string without float64 drift.
func FormatPaise(paise int64) string {
	if paise == math.MinInt64 {
		return "-92233720368547758.08"
	}
	neg := paise < 0
	abs := paise
	if neg {
		abs = -abs
	}
	rupees := abs / 100
	frac := abs % 100
	if neg {
		return fmt.Sprintf("-%d.%02d", rupees, frac)
	}
	return fmt.Sprintf("%d.%02d", rupees, frac)
}

func absInt64(v int64) int64 {
	if v < 0 {
		if v == math.MinInt64 {
			return math.MaxInt64
		}
		return -v
	}
	return v
}

func formatRate(r float64) string {
	if r == float64(int64(r)) {
		return fmt.Sprintf("%d", int64(r))
	}
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", r), "0"), ".")
}

func yesNo(v bool) string {
	if v {
		return "Yes"
	}
	return "No"
}

func writeTag(b *strings.Builder, indent int, tag, val string) {
	b.WriteString(strings.Repeat(" ", indent))
	b.WriteByte('<')
	b.WriteString(tag)
	b.WriteByte('>')
	b.WriteString(tally.EscapeXMLText(val))
	b.WriteString("</")
	b.WriteString(tag)
	b.WriteString(">\n")
}

func writeRawTag(b *strings.Builder, indent int, tag, rawVal string) {
	b.WriteString(strings.Repeat(" ", indent))
	b.WriteByte('<')
	b.WriteString(tag)
	b.WriteByte('>')
	b.WriteString(rawVal)
	b.WriteString("</")
	b.WriteString(tag)
	b.WriteString(">\n")
}

func inferTaxComponent(ledgerName string) string {
	l := strings.ToLower(ledgerName)
	switch {
	case strings.Contains(l, "cgst"):
		return "cgst"
	case strings.Contains(l, "sgst") || strings.Contains(l, "utgst"):
		return "sgst"
	case strings.Contains(l, "igst"):
		return "igst"
	case strings.Contains(l, "round off") || strings.Contains(l, "round-off") || strings.Contains(l, "roundoff"):
		return "round_off"
	default:
		return ""
	}
}

func normalizeStateCode(code, gstin string) string {
	code = strings.TrimSpace(code)
	if len(code) == 2 && code[0] >= '0' && code[0] <= '9' && code[1] >= '0' && code[1] <= '9' {
		return code
	}
	gstin = strings.TrimSpace(gstin)
	if len(gstin) >= 2 && gstin[0] >= '0' && gstin[0] <= '9' && gstin[1] >= '0' && gstin[1] <= '9' {
		return gstin[:2]
	}
	return ""
}

// ValidateGSTIN validates a 15-character Indian GSTIN format and Mod-36 checksum.
func ValidateGSTIN(gstin string) error {
	g := strings.ToUpper(strings.TrimSpace(gstin))
	if len(g) != 15 {
		return fmt.Errorf("invalid GSTIN length (%d, expected 15)", len(g))
	}
	// Pattern: [0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]
	if !isDigit(g[0]) || !isDigit(g[1]) {
		return errors.New("invalid GSTIN state code")
	}
	stateNum := int(g[0]-'0')*10 + int(g[1]-'0')
	if stateNum < 1 || stateNum > 38 {
		return fmt.Errorf("invalid GSTIN state code %02d", stateNum)
	}
	for i := 2; i <= 6; i++ {
		if !isUpperAlpha(g[i]) {
			return errors.New("invalid GSTIN PAN prefix")
		}
	}
	for i := 7; i <= 10; i++ {
		if !isDigit(g[i]) {
			return errors.New("invalid GSTIN PAN digits")
		}
	}
	if !isUpperAlpha(g[11]) {
		return errors.New("invalid GSTIN PAN suffix")
	}
	if !(g[12] >= '1' && g[12] <= '9' || isUpperAlpha(g[12])) {
		return errors.New("invalid GSTIN entity number")
	}
	if g[13] != 'Z' {
		return errors.New("invalid GSTIN default character (expected Z)")
	}
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	sum := 0
	for i := 0; i < 14; i++ {
		val := strings.IndexByte(alphabet, g[i])
		if val < 0 {
			return errors.New("invalid GSTIN character")
		}
		factor := 1
		if i%2 == 1 {
			factor = 2
		}
		prod := val * factor
		sum += (prod / 36) + (prod % 36)
	}
	checkIdx := (36 - (sum % 36)) % 36
	if alphabet[checkIdx] != g[14] {
		return fmt.Errorf("invalid GSTIN checksum (expected %c, got %c)", alphabet[checkIdx], g[14])
	}
	return nil
}

func isDigit(b byte) bool      { return b >= '0' && b <= '9' }
func isUpperAlpha(b byte) bool { return b >= 'A' && b <= 'Z' }

// StateCodeFromName maps Indian state/UT names to 2-digit GST state codes.
func StateCodeFromName(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "jammu and kashmir", "jammu & kashmir":
		return "01"
	case "himachal pradesh":
		return "02"
	case "punjab":
		return "03"
	case "chandigarh":
		return "04"
	case "uttarakhand":
		return "05"
	case "haryana":
		return "06"
	case "delhi":
		return "07"
	case "rajasthan":
		return "08"
	case "uttar pradesh":
		return "09"
	case "bihar":
		return "10"
	case "sikkim":
		return "11"
	case "arunachal pradesh":
		return "12"
	case "nagaland":
		return "13"
	case "manipur":
		return "14"
	case "mizoram":
		return "15"
	case "tripura":
		return "16"
	case "meghalaya":
		return "17"
	case "assam":
		return "18"
	case "west bengal":
		return "19"
	case "jharkhand":
		return "20"
	case "odisha", "orissa":
		return "21"
	case "chhattisgarh":
		return "22"
	case "madhya pradesh":
		return "23"
	case "gujarat":
		return "24"
	case "dadra and nagar haveli and daman and diu":
		return "26"
	case "maharashtra":
		return "27"
	case "karnataka":
		return "29"
	case "goa":
		return "30"
	case "lakshadweep":
		return "31"
	case "kerala":
		return "32"
	case "tamil nadu":
		return "33"
	case "puducherry":
		return "34"
	case "andaman and nicobar islands":
		return "35"
	case "telangana":
		return "36"
	case "andhra pradesh":
		return "37"
	case "ladakh":
		return "38"
	default:
		return ""
	}
}
