package parsers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
)

// StockBalance holds lightweight stock quantity/value snapshot updated whenever AltVchId advances.
type StockBalance struct {
	GUID              string          `json:"tally_guid"`
	MasterID          int64           `json:"master_id"`
	Name              string          `json:"name"`
	ClosingQty        float64         `json:"closing_qty"`
	ClosingQtyDisplay string          `json:"closing_qty_display,omitempty"`
	ClosingRate       float64         `json:"closing_rate"`
	ClosingValuePaise int64           `json:"closing_value_paise"`
	GodownBalances    []GodownBalance `json:"godown_balances,omitempty"`
}

// LedgerBalance holds lightweight ledger opening/closing balance snapshot.
type LedgerBalance struct {
	GUID                string `json:"tally_guid"`
	MasterID            int64  `json:"master_id"`
	Name                string `json:"name"`
	Parent              string `json:"parent,omitempty"`
	OpeningBalancePaise int64  `json:"opening_balance_paise"`
	ClosingBalancePaise int64  `json:"closing_balance_paise"`
}

// PendingBill holds a normalized pending receivable/payable bill from Tally's Bills collection.
type PendingBill struct {
	BillKeyHash        string `json:"bill_key_hash"`
	LedgerGUID         string `json:"ledger_guid"`
	PartyName          string `json:"party_name"`
	PartyGroup         string `json:"party_group,omitempty"`
	BillName           string `json:"bill_name"`
	BillDate           string `json:"bill_date,omitempty"`
	DueDate            string `json:"due_date,omitempty"`
	CreditDays         int    `json:"credit_days,omitempty"`
	BillType           string `json:"bill_type"` // "receivable" (<0 Dr) or "payable" (>0 Cr)
	OpeningAmountPaise int64  `json:"opening_amount_paise"`
	PendingAmountPaise int64  `json:"pending_amount_paise"`
	IsDebit            bool   `json:"is_debit"`
	IsAdvance          bool   `json:"is_advance"`
}

// ComputeBillKeyHash returns SHA256(ledger_guid|bill_type|bill_name|bill_date_or_empty|is_advance).
func ComputeBillKeyHash(ledgerGUID, billType, billName, billDate string, isAdvance bool) string {
	adv := "0"
	if isAdvance {
		adv = "1"
	}
	h := sha256.Sum256([]byte(ledgerGUID + "|" + billType + "|" + billName + "|" + billDate + "|" + adv))
	return hex.EncodeToString(h[:])
}

// ParseStockBalances parses lightweight StockItem balance snapshots.
func ParseStockBalances(raw []byte) ([]StockBalance, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Items []struct {
						NameAttr       string `xml:"NAME,attr"`
						Name           string `xml:"NAME"`
						GUID           string `xml:"GUID"`
						MasterID       string `xml:"MASTERID"`
						ClosingBalance string `xml:"CLOSINGBALANCE"`
						ClosingQtyNum  string `xml:"CLOSINGQTYNUM"`
						ClosingRate    string `xml:"CLOSINGRATE"`
						ClosingValue   string `xml:"CLOSINGVALUE"`
						Batches        []struct {
							GodownName     string `xml:"GODOWNNAME"`
							BatchName      string `xml:"BATCHNAME"`
							ClosingBalance string `xml:"CLOSINGBALANCE"`
							ClosingValue   string `xml:"CLOSINGVALUE"`
						} `xml:"BATCHALLOCATIONS.LIST"`
					} `xml:"STOCKITEM"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse stock balances: %w", err)
	}
	out := make([]StockBalance, 0, len(doc.Body.Data.Collection.Items))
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
		var godowns []GodownBalance
		for _, b := range it.Batches {
			bQty, _ := ParseQty(b.ClosingBalance)
			godowns = append(godowns, GodownBalance{
				GodownName:        cleanStr(b.GodownName),
				BatchName:         cleanStr(b.BatchName),
				ClosingQty:        bQty,
				ClosingQtyDisplay: cleanStr(b.ClosingBalance),
				ClosingValuePaise: ParsePaiseOrZero(b.ClosingValue),
			})
		}
		out = append(out, StockBalance{
			GUID:              cleanStr(it.GUID),
			MasterID:          ParseInt64(it.MasterID),
			Name:              name,
			ClosingQty:        qty,
			ClosingQtyDisplay: cleanStr(it.ClosingBalance),
			ClosingRate:       ParseRate(it.ClosingRate),
			ClosingValuePaise: ParsePaiseOrZero(it.ClosingValue),
			GodownBalances:    godowns,
		})
	}
	return out, nil
}

// ParseLedgerBalances parses lightweight Ledger opening/closing balances.
func ParseLedgerBalances(raw []byte) ([]LedgerBalance, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Ledgers []struct {
						NameAttr       string `xml:"NAME,attr"`
						Name           string `xml:"NAME"`
						GUID           string `xml:"GUID"`
						MasterID       string `xml:"MASTERID"`
						Parent         string `xml:"PARENT"`
						OpeningBalance string `xml:"OPENINGBALANCE"`
						ClosingBalance string `xml:"CLOSINGBALANCE"`
					} `xml:"LEDGER"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse ledger balances: %w", err)
	}
	out := make([]LedgerBalance, 0, len(doc.Body.Data.Collection.Ledgers))
	for _, l := range doc.Body.Data.Collection.Ledgers {
		name := cleanStr(l.Name)
		if name == "" {
			name = cleanStr(l.NameAttr)
		}
		out = append(out, LedgerBalance{
			GUID:                cleanStr(l.GUID),
			MasterID:            ParseInt64(l.MasterID),
			Name:                name,
			Parent:              cleanStr(l.Parent),
			OpeningBalancePaise: ParsePaiseOrZero(l.OpeningBalance),
			ClosingBalancePaise: ParsePaiseOrZero(l.ClosingBalance),
		})
	}
	return out, nil
}

// ParsePendingBills parses Tally's Bills collection into PendingBill rows with deterministic BillKeyHash.
func ParsePendingBills(raw []byte) ([]PendingBill, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Bills []struct {
						Name             string `xml:"NAME"`
						Parent           string `xml:"PARENT"`
						PartyName        string `xml:"PARTYNAME"`
						PartyGroup       string `xml:"PARTYGROUP"`
						PartyGUID        string `xml:"PARTYGUID"`
						BillDate         string `xml:"BILLDATE"`
						BillCreditPeriod string `xml:"BILLCREDITPERIOD"`
						DueDate          string `xml:"DUEDATE"`
						OpeningBalance   string `xml:"OPENINGBALANCE"`
						ClosingBalance   string `xml:"CLOSINGBALANCE"`
						FinalBalance     string `xml:"FINALBALANCE"`
						IsAdvance        string `xml:"ISADVANCE"`
					} `xml:"BILL"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse pending bills: %w", err)
	}
	out := make([]PendingBill, 0, len(doc.Body.Data.Collection.Bills))
	for _, b := range doc.Body.Data.Collection.Bills {
		partyName := cleanStr(b.PartyName)
		if partyName == "" {
			partyName = cleanStr(b.Parent)
		}
		pending := ParsePaiseOrZero(b.ClosingBalance)
		if pending == 0 && cleanStr(b.FinalBalance) != "" {
			pending = ParsePaiseOrZero(b.FinalBalance)
		}
		isDebit := pending < 0
		billType := "payable"
		if isDebit {
			billType = "receivable"
		}
		billName := cleanStr(b.Name)
		billDate := NormalizeTallyDate(b.BillDate)
		ledgerGUID := cleanStr(b.PartyGUID)
		isAdv := ParseBool(b.IsAdvance)
		out = append(out, PendingBill{
			BillKeyHash:        ComputeBillKeyHash(ledgerGUID, billType, billName, billDate, isAdv),
			LedgerGUID:         ledgerGUID,
			PartyName:          partyName,
			PartyGroup:         cleanStr(b.PartyGroup),
			BillName:           billName,
			BillDate:           billDate,
			DueDate:            NormalizeTallyDate(b.DueDate),
			CreditDays:         ParseCreditDays(b.BillCreditPeriod),
			BillType:           billType,
			OpeningAmountPaise: ParsePaiseOrZero(b.OpeningBalance),
			PendingAmountPaise: pending,
			IsDebit:            isDebit,
			IsAdvance:          isAdv,
		})
	}
	return out, nil
}
