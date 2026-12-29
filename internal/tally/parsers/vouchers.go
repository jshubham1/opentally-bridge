package parsers

import (
	"encoding/xml"
	"fmt"
	"strings"
)

// DateVoucherCount holds a single date bucket returned by VoucherDateCounts.
type DateVoucherCount struct {
	Date  string `json:"date"`
	Count int    `json:"count"`
}

// BillAllocation represents a bill-wise adjustment inside a voucher ledger entry.
type BillAllocation struct {
	Name             string `json:"name"`
	BillType         string `json:"bill_type,omitempty"`
	BillCreditPeriod string `json:"bill_credit_period,omitempty"`
	AmountPaise      int64  `json:"amount_paise"`
}

// BankAllocation represents bank/instrument metadata inside a receipt/payment/contra ledger entry.
type BankAllocation struct {
	Date             string `json:"date,omitempty"`
	InstrumentDate   string `json:"instrument_date,omitempty"`
	TransactionType  string `json:"transaction_type,omitempty"`
	TransferMode     string `json:"transfer_mode,omitempty"`
	InstrumentNumber string `json:"instrument_number,omitempty"`
	PaymentFavouring string `json:"payment_favouring,omitempty"`
	AmountPaise      int64  `json:"amount_paise"`
}

// VoucherLedgerEntry is a unified top-level ledger leg from either LEDGERENTRIES.LIST (Invoice Mode)
// or ALLLEDGERENTRIES.LIST (Accounting Mode).
type VoucherLedgerEntry struct {
	EntryIndex      int              `json:"entry_index"`
	LedgerName      string           `json:"ledger_name"`
	IsPartyLedger   bool             `json:"is_party_ledger"`
	IsDebit         bool             `json:"is_debit"`
	SignedPaise     int64            `json:"signed_amount_paise"`
	BillAllocations []BillAllocation `json:"bill_allocations,omitempty"`
	BankAllocations []BankAllocation `json:"bank_allocations,omitempty"`
}

// VoucherLine is a unified inventory item row parsed from ALLINVENTORYENTRIES.LIST (Invoice Mode),
// INVENTORYALLOCATIONS.LIST (Accounting Mode nested under ledger entry), or
// INVENTORYENTRIESOUT.LIST / INVENTORYENTRIESIN.LIST (Stock Journal).
type VoucherLine struct {
	LineIndex            int     `json:"line_index"`
	StockItemName        string  `json:"stock_item_name"`
	GodownName           string  `json:"godown_name,omitempty"`
	BatchName            string  `json:"batch_name,omitempty"`
	Unit                 string  `json:"unit,omitempty"`
	HSNCode              string  `json:"hsn_code,omitempty"`
	AccountingLedgerName string  `json:"accounting_ledger_name,omitempty"`
	ActualQty            float64 `json:"actual_qty"`
	BilledQty            float64 `json:"billed_qty"`
	Rate                 float64 `json:"rate"`
	DiscountPct          float64 `json:"discount_pct"`
	AmountPaise          int64   `json:"amount_paise"`
	IsDebit              bool    `json:"is_debit"`
}

// Voucher is the canonical normalized representation of any Tally voucher across both
// Invoice Mode and Accounting Mode.
type Voucher struct {
	GUID               string               `json:"tally_guid"`
	MasterID           int64                `json:"master_id"`
	AlterID            int64                `json:"alter_id"`
	RemoteID           string               `json:"remote_id,omitempty"`
	VoucherKey         string               `json:"voucher_key,omitempty"`
	VoucherType        string               `json:"voucher_type"`
	VoucherTypeParent  string               `json:"voucher_type_parent"`
	VoucherNumber      string               `json:"voucher_number,omitempty"`
	VoucherDate        string               `json:"voucher_date"`
	EffectiveDate      string               `json:"effective_date,omitempty"`
	ReferenceNo        string               `json:"reference_no,omitempty"`
	ReferenceDate      string               `json:"reference_date,omitempty"`
	PartyName          string               `json:"party_name,omitempty"`
	PartyGSTIN         string               `json:"party_gstin,omitempty"`
	PlaceOfSupply      string               `json:"place_of_supply,omitempty"`
	Narration          string               `json:"narration,omitempty"`
	IsInvoice          bool                 `json:"is_invoice"`
	IsCancelled        bool                 `json:"is_cancelled"`
	IsOptional         bool                 `json:"is_optional"`
	IsPostDated        bool                 `json:"is_post_dated"`
	TotalAmountPaise   int64                `json:"total_amount_paise"`
	TaxableAmountPaise int64                `json:"taxable_amount_paise"`
	TaxAmountPaise     int64                `json:"tax_amount_paise"`
	LedgerEntries      []VoucherLedgerEntry `json:"ledger_entries,omitempty"`
	Lines              []VoucherLine        `json:"lines,omitempty"`
}

// VoucherIndexEntry is a compact tuple returned by VoucherGUIDIndex for Tier-2 Alt+D and _vchnumber sweeps.
type VoucherIndexEntry struct {
	GUID          string `json:"guid"`
	MasterID      int64  `json:"master_id"`
	AlterID       int64  `json:"alter_id"`
	Date          string `json:"date"`
	VoucherNumber string `json:"voucher_number"`
}

// MasterIndexEntry is a compact tuple returned by MasterGUIDIndex for daily Master Alt+D sweeps.
type MasterIndexEntry struct {
	GUID     string `json:"guid"`
	MasterID int64  `json:"master_id"`
	AlterID  int64  `json:"alter_id"`
	Name     string `json:"name"`
}

// ParseVoucherDateCounts parses date-aggregated voucher counts returned by VoucherDateCounts.
func ParseVoucherDateCounts(raw []byte) ([]DateVoucherCount, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Rows []struct {
						Date  string `xml:"VCHDATE"`
						Count string `xml:"VCHCOUNT"`
					} `xml:"OBJECT"`
					Vouchers []struct {
						Date  string `xml:"VCHDATE"`
						Count string `xml:"VCHCOUNT"`
					} `xml:"VOUCHER"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse voucher date counts: %w", err)
	}
	var out []DateVoucherCount
	for _, r := range doc.Body.Data.Collection.Rows {
		if d := NormalizeTallyDate(r.Date); d != "" {
			out = append(out, DateVoucherCount{Date: d, Count: int(ParseInt64(r.Count))})
		}
	}
	for _, r := range doc.Body.Data.Collection.Vouchers {
		if d := NormalizeTallyDate(r.Date); d != "" {
			out = append(out, DateVoucherCount{Date: d, Count: int(ParseInt64(r.Count))})
		}
	}
	return out, nil
}

type xmlInventoryEntry struct {
	StockItemName    string `xml:"STOCKITEMNAME"`
	IsDeemedPositive string `xml:"ISDEEMEDPOSITIVE"`
	ActualQty        string `xml:"ACTUALQTY"`
	BilledQty        string `xml:"BILLEDQTY"`
	Rate             string `xml:"RATE"`
	Discount         string `xml:"DISCOUNT"`
	Amount           string `xml:"AMOUNT"`
	GSTHSNName       string `xml:"GSTHSNNAME"`
	GSTOvrdnHSN      string `xml:"GSTOVRDNHSNCODE"`
	Batches          []struct {
		GodownName string `xml:"GODOWNNAME"`
		BatchName  string `xml:"BATCHNAME"`
		ActualQty  string `xml:"ACTUALQTY"`
		BilledQty  string `xml:"BILLEDQTY"`
		Amount     string `xml:"AMOUNT"`
	} `xml:"BATCHALLOCATIONS.LIST"`
	Accounting []struct {
		LedgerName       string `xml:"LEDGERNAME"`
		IsDeemedPositive string `xml:"ISDEEMEDPOSITIVE"`
		Amount           string `xml:"AMOUNT"`
	} `xml:"ACCOUNTINGALLOCATIONS.LIST"`
}

type xmlLedgerEntry struct {
	LedgerName           string              `xml:"LEDGERNAME"`
	IsDeemedPositive     string              `xml:"ISDEEMEDPOSITIVE"`
	IsPartyLedger        string              `xml:"ISPARTYLEDGER"`
	Amount               string              `xml:"AMOUNT"`
	BillAllocations      []struct {
		Name             string `xml:"NAME"`
		BillType         string `xml:"BILLTYPE"`
		BillCreditPeriod string `xml:"BILLCREDITPERIOD"`
		Amount           string `xml:"AMOUNT"`
	} `xml:"BILLALLOCATIONS.LIST"`
	BankAllocations []struct {
		Date             string `xml:"DATE"`
		InstrumentDate   string `xml:"INSTRUMENTDATE"`
		TransactionType  string `xml:"TRANSACTIONTYPE"`
		TransferMode     string `xml:"TRANSFERMODE"`
		InstrumentNumber string `xml:"INSTRUMENTNUMBER"`
		PaymentFavouring string `xml:"PAYMENTFAVOURING"`
		Amount           string `xml:"AMOUNT"`
	} `xml:"BANKALLOCATIONS.LIST"`
	InventoryAllocations []xmlInventoryEntry `xml:"INVENTORYALLOCATIONS.LIST"`
}

// ParseVouchers unifies Invoice Mode (LEDGERENTRIES.LIST + ALLINVENTORYENTRIES.LIST),
// Accounting Mode (ALLLEDGERENTRIES.LIST + nested INVENTORYALLOCATIONS.LIST),
// and Stock Journal (INVENTORYENTRIESOUT.LIST + INVENTORYENTRIESIN.LIST) into canonical Vouchers.
func ParseVouchers(raw []byte) ([]Voucher, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Vouchers []struct {
						RemoteIDAttr      string              `xml:"REMOTEID,attr"`
						VchTypeAttr       string              `xml:"VCHTYPE,attr"`
						GUID              string              `xml:"GUID"`
						MasterID          string              `xml:"MASTERID"`
						AlterID           string              `xml:"ALTERID"`
						RemoteID          string              `xml:"REMOTEID"`
						VoucherKey        string              `xml:"VOUCHERKEY"`
						Date              string              `xml:"DATE"`
						EffectiveDate     string              `xml:"EFFECTIVEDATE"`
						VoucherTypeName   string              `xml:"VOUCHERTYPENAME"`
						VoucherTypeParent string              `xml:"VOUCHERTYPEPARENT"`
						VoucherNumber     string              `xml:"VOUCHERNUMBER"`
						Reference         string              `xml:"REFERENCE"`
						ReferenceDate     string              `xml:"REFERENCEDATE"`
						PartyLedgerName   string              `xml:"PARTYLEDGERNAME"`
						PartyName         string              `xml:"PARTYNAME"`
						PartyGSTIN        string              `xml:"PARTYGSTIN"`
						PlaceOfSupply     string              `xml:"PLACEOFSUPPLY"`
						Narration         string              `xml:"NARRATION"`
						IsInvoice         string              `xml:"ISINVOICE"`
						IsCancelled       string              `xml:"ISCANCELLED"`
						IsOptional        string              `xml:"ISOPTIONAL"`
						IsPostDated       string              `xml:"ISPOSTDATED"`
						LedgerEntries     []xmlLedgerEntry    `xml:"LEDGERENTRIES.LIST"`
						AllLedgerEntries  []xmlLedgerEntry    `xml:"ALLLEDGERENTRIES.LIST"`
						AllInventory      []xmlInventoryEntry `xml:"ALLINVENTORYENTRIES.LIST"`
						InventoryOut      []xmlInventoryEntry `xml:"INVENTORYENTRIESOUT.LIST"`
						InventoryIn       []xmlInventoryEntry `xml:"INVENTORYENTRIESIN.LIST"`
					} `xml:"VOUCHER"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse vouchers: %w", err)
	}

	out := make([]Voucher, 0, len(doc.Body.Data.Collection.Vouchers))
	for _, xv := range doc.Body.Data.Collection.Vouchers {
		vchType := cleanStr(xv.VoucherTypeName)
		if vchType == "" {
			vchType = cleanStr(xv.VchTypeAttr)
		}
		remoteID := cleanStr(xv.RemoteID)
		if remoteID == "" {
			remoteID = cleanStr(xv.RemoteIDAttr)
		}
		party := cleanStr(xv.PartyLedgerName)
		if party == "" {
			party = cleanStr(xv.PartyName)
		}
		v := Voucher{
			GUID:              cleanStr(xv.GUID),
			MasterID:          ParseInt64(xv.MasterID),
			AlterID:           ParseInt64(xv.AlterID),
			RemoteID:          remoteID,
			VoucherKey:        cleanStr(xv.VoucherKey),
			VoucherType:       vchType,
			VoucherTypeParent: NormalizeVoucherTypeParent(cleanStr(xv.VoucherTypeParent), vchType),
			VoucherNumber:     cleanStr(xv.VoucherNumber),
			VoucherDate:       NormalizeTallyDate(xv.Date),
			EffectiveDate:     NormalizeTallyDate(xv.EffectiveDate),
			ReferenceNo:       cleanStr(xv.Reference),
			ReferenceDate:     NormalizeTallyDate(xv.ReferenceDate),
			PartyName:         party,
			PartyGSTIN:        cleanStr(xv.PartyGSTIN),
			PlaceOfSupply:     cleanStr(xv.PlaceOfSupply),
			Narration:         cleanStr(xv.Narration),
			IsInvoice:         ParseBool(xv.IsInvoice),
			IsCancelled:       ParseBool(xv.IsCancelled),
			IsOptional:        ParseBool(xv.IsOptional),
			IsPostDated:       ParseBool(xv.IsPostDated),
		}

		rawLedgers := make([]xmlLedgerEntry, 0, len(xv.LedgerEntries)+len(xv.AllLedgerEntries))
		rawLedgers = append(rawLedgers, xv.LedgerEntries...)
		rawLedgers = append(rawLedgers, xv.AllLedgerEntries...)

		lineIdx := 0
		entryIdx := 0
		for _, xl := range rawLedgers {
			signed := normalizeSignedAmount(xl.Amount, xl.IsDeemedPositive)
			entry := VoucherLedgerEntry{
				EntryIndex:    entryIdx,
				LedgerName:    cleanStr(xl.LedgerName),
				IsPartyLedger: ParseBool(xl.IsPartyLedger) || (party != "" && strings.EqualFold(cleanStr(xl.LedgerName), party)),
				IsDebit:       signed < 0 || (signed == 0 && ParseBool(xl.IsDeemedPositive)),
				SignedPaise:   signed,
			}
			for _, ba := range xl.BillAllocations {
				entry.BillAllocations = append(entry.BillAllocations, BillAllocation{
					Name:             cleanStr(ba.Name),
					BillType:         cleanStr(ba.BillType),
					BillCreditPeriod: cleanStr(ba.BillCreditPeriod),
					AmountPaise:      normalizeSignedAmount(ba.Amount, xl.IsDeemedPositive),
				})
			}
			for _, bk := range xl.BankAllocations {
				entry.BankAllocations = append(entry.BankAllocations, BankAllocation{
					Date:             NormalizeTallyDate(bk.Date),
					InstrumentDate:   NormalizeTallyDate(bk.InstrumentDate),
					TransactionType:  cleanStr(bk.TransactionType),
					TransferMode:     cleanStr(bk.TransferMode),
					InstrumentNumber: cleanStr(bk.InstrumentNumber),
					PaymentFavouring: cleanStr(bk.PaymentFavouring),
					AmountPaise:      normalizeSignedAmount(bk.Amount, xl.IsDeemedPositive),
				})
			}
			v.LedgerEntries = append(v.LedgerEntries, entry)
			entryIdx++

			// Accounting Mode: inventory allocations nested under the Sales/Purchase ledger entry.
			for _, inv := range xl.InventoryAllocations {
				v.Lines = append(v.Lines, convertInventoryLine(lineIdx, inv, cleanStr(xl.LedgerName)))
				lineIdx++
			}
		}

		// Invoice Mode: top-level ALLINVENTORYENTRIES.LIST (synthesize accounting ledger entries too).
		for _, inv := range xv.AllInventory {
			acctLedger := ""
			for _, acc := range inv.Accounting {
				if acctLedger == "" {
					acctLedger = cleanStr(acc.LedgerName)
				}
				accSigned := normalizeSignedAmount(acc.Amount, acc.IsDeemedPositive)
				v.LedgerEntries = append(v.LedgerEntries, VoucherLedgerEntry{
					EntryIndex:  entryIdx,
					LedgerName:  cleanStr(acc.LedgerName),
					IsDebit:     accSigned < 0 || (accSigned == 0 && ParseBool(acc.IsDeemedPositive)),
					SignedPaise: accSigned,
				})
				entryIdx++
			}
			v.Lines = append(v.Lines, convertInventoryLine(lineIdx, inv, acctLedger))
			lineIdx++
		}

		// Stock Journal Mode: INVENTORYENTRIESOUT.LIST & INVENTORYENTRIESIN.LIST.
		for _, inv := range xv.InventoryOut {
			v.Lines = append(v.Lines, convertInventoryLine(lineIdx, inv, ""))
			lineIdx++
		}
		for _, inv := range xv.InventoryIn {
			v.Lines = append(v.Lines, convertInventoryLine(lineIdx, inv, ""))
			lineIdx++
		}

		computeVoucherTotals(&v)
		out = append(out, v)
	}
	return out, nil
}

func convertInventoryLine(idx int, inv xmlInventoryEntry, fallbackLedger string) VoucherLine {
	actualQty, unit := ParseQty(inv.ActualQty)
	billedQty, billedUnit := ParseQty(inv.BilledQty)
	if unit == "" {
		unit = billedUnit
	}
	signed := normalizeSignedAmount(inv.Amount, inv.IsDeemedPositive)
	hsn := cleanStr(inv.GSTOvrdnHSN)
	if hsn == "" {
		hsn = cleanStr(inv.GSTHSNName)
	}
	godown := ""
	batch := ""
	if len(inv.Batches) > 0 {
		godown = cleanStr(inv.Batches[0].GodownName)
		batch = cleanStr(inv.Batches[0].BatchName)
	}
	return VoucherLine{
		LineIndex:            idx,
		StockItemName:        cleanStr(inv.StockItemName),
		GodownName:           godown,
		BatchName:            batch,
		Unit:                 unit,
		HSNCode:              hsn,
		AccountingLedgerName: fallbackLedger,
		ActualQty:            actualQty,
		BilledQty:            billedQty,
		Rate:                 ParseRate(inv.Rate),
		DiscountPct:          ParseFloat(inv.Discount),
		AmountPaise:          signed,
		IsDebit:              signed < 0 || (signed == 0 && ParseBool(inv.IsDeemedPositive)),
	}
}

func normalizeSignedAmount(rawAmount, rawIsDeemedPositive string) int64 {
	val := ParsePaiseOrZero(rawAmount)
	if val == 0 {
		return 0
	}
	if strings.TrimSpace(rawIsDeemedPositive) != "" {
		// Enforce canonical Tally Dr/Cr sign law if raw export omitted sign.
		if ParseBool(rawIsDeemedPositive) && val > 0 {
			return -val
		}
		if !ParseBool(rawIsDeemedPositive) && val < 0 {
			return -val
		}
	}
	return val
}

func computeVoucherTotals(v *Voucher) {
	if v.IsCancelled {
		v.TotalAmountPaise = 0
		v.TaxableAmountPaise = 0
		v.TaxAmountPaise = 0
		return
	}
	var partyAbs, debitAbs, taxAbs, lineAbs int64
	for _, le := range v.LedgerEntries {
		abs := le.SignedPaise
		if abs < 0 {
			abs = -abs
			debitAbs += abs
		}
		if le.IsPartyLedger && partyAbs == 0 {
			partyAbs = abs
		}
		lower := strings.ToLower(le.LedgerName)
		if strings.Contains(lower, "cgst") || strings.Contains(lower, "sgst") || strings.Contains(lower, "igst") || strings.Contains(lower, "utgst") || strings.Contains(lower, "cess") {
			taxAbs += abs
		}
	}
	for _, ln := range v.Lines {
		abs := ln.AmountPaise
		if abs < 0 {
			abs = -abs
		}
		lineAbs += abs
	}
	if partyAbs > 0 {
		v.TotalAmountPaise = partyAbs
	} else {
		v.TotalAmountPaise = debitAbs
	}
	v.TaxAmountPaise = taxAbs
	if lineAbs > 0 {
		v.TaxableAmountPaise = lineAbs
	} else if v.TotalAmountPaise >= taxAbs {
		v.TaxableAmountPaise = v.TotalAmountPaise - taxAbs
	}
}

// NormalizeVoucherTypeParent normalizes Tally's parent voucher type name into OpenTally's 14 canonical parents.
func NormalizeVoucherTypeParent(parent, vchType string) string {
	src := strings.ToLower(strings.TrimSpace(parent))
	if src == "" {
		src = strings.ToLower(strings.TrimSpace(vchType))
	}
	switch {
	case strings.Contains(src, "sales order"):
		return "sales_order"
	case strings.Contains(src, "purchase order"):
		return "purchase_order"
	case strings.Contains(src, "delivery note"):
		return "delivery_note"
	case strings.Contains(src, "receipt note"):
		return "receipt_note"
	case strings.Contains(src, "credit note"):
		return "credit_note"
	case strings.Contains(src, "debit note"):
		return "debit_note"
	case strings.Contains(src, "stock journal"):
		return "stock_journal"
	case strings.Contains(src, "sales"):
		return "sales"
	case strings.Contains(src, "purchase"):
		return "purchase"
	case strings.Contains(src, "receipt"):
		return "receipt"
	case strings.Contains(src, "payment"):
		return "payment"
	case strings.Contains(src, "contra"):
		return "contra"
	case strings.Contains(src, "journal"):
		return "journal"
	default:
		return "other"
	}
}

// ParseVoucherGUIDIndex parses compact (GUID, MasterId, AlterId, Date, VoucherNumber) tuples.
func ParseVoucherGUIDIndex(raw []byte) ([]VoucherIndexEntry, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Vouchers []struct {
						GUID          string `xml:"GUID"`
						MasterID      string `xml:"MASTERID"`
						AlterID       string `xml:"ALTERID"`
						Date          string `xml:"DATE"`
						VoucherNumber string `xml:"VOUCHERNUMBER"`
					} `xml:"VOUCHER"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse voucher guid index: %w", err)
	}
	out := make([]VoucherIndexEntry, 0, len(doc.Body.Data.Collection.Vouchers))
	for _, x := range doc.Body.Data.Collection.Vouchers {
		out = append(out, VoucherIndexEntry{
			GUID:          cleanStr(x.GUID),
			MasterID:      ParseInt64(x.MasterID),
			AlterID:       ParseInt64(x.AlterID),
			Date:          NormalizeTallyDate(x.Date),
			VoucherNumber: cleanStr(x.VoucherNumber),
		})
	}
	return out, nil
}

// ParseMasterGUIDIndex parses compact (GUID, MasterId, AlterId, Name) tuples for any master type.
func ParseMasterGUIDIndex(raw []byte) ([]MasterIndexEntry, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	type rawMaster struct {
		NameAttr string `xml:"NAME,attr"`
		Name     string `xml:"NAME"`
		GUID     string `xml:"GUID"`
		MasterID string `xml:"MASTERID"`
		AlterID  string `xml:"ALTERID"`
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Ledgers     []rawMaster `xml:"LEDGER"`
					StockItems  []rawMaster `xml:"STOCKITEM"`
					StockGroups []rawMaster `xml:"STOCKGROUP"`
					Godowns     []rawMaster `xml:"GODOWN"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse master guid index: %w", err)
	}
	all := make([]rawMaster, 0, len(doc.Body.Data.Collection.Ledgers)+len(doc.Body.Data.Collection.StockItems)+len(doc.Body.Data.Collection.StockGroups)+len(doc.Body.Data.Collection.Godowns))
	all = append(all, doc.Body.Data.Collection.Ledgers...)
	all = append(all, doc.Body.Data.Collection.StockItems...)
	all = append(all, doc.Body.Data.Collection.StockGroups...)
	all = append(all, doc.Body.Data.Collection.Godowns...)

	out := make([]MasterIndexEntry, 0, len(all))
	for _, m := range all {
		name := cleanStr(m.Name)
		if name == "" {
			name = cleanStr(m.NameAttr)
		}
		out = append(out, MasterIndexEntry{
			GUID:     cleanStr(m.GUID),
			MasterID: ParseInt64(m.MasterID),
			AlterID:  ParseInt64(m.AlterID),
			Name:     name,
		})
	}
	return out, nil
}
