package parsers

import (
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/opentally/opentally-bridge/internal/tally"
)

// SysPaths holds Tally application and active data directory paths from $$SysInfo.
type SysPaths struct {
	AppPath  string `json:"app_path"`
	DataPath string `json:"data_path"`
}

// CompanyInfo represents a loaded Tally company discovered via explicit FETCH.
type CompanyInfo struct {
	IdentityHash     string `json:"identity_hash"`
	GUID             string `json:"company_guid"`
	CompanyNumber    string `json:"company_number"`
	Name             string `json:"name"`
	FormalName       string `json:"formal_name,omitempty"`
	GSTIN            string `json:"gstin,omitempty"`
	StateName        string `json:"state_name,omitempty"`
	BooksFrom        string `json:"books_from"`
	StartingFrom     string `json:"starting_from"`
	EndingAt         string `json:"ending_at"`
	LastVoucherDate  string `json:"last_voucher_date,omitempty"`
	AltMstID         int64  `json:"alt_mst_id"`
	AltVchID         int64  `json:"alt_vch_id"`
	IsEditLogEnabled bool   `json:"is_edit_log_enabled"`
	Directory        string `json:"directory,omitempty"`
}

// BookExtent converts CompanyInfo into a paired-extent BookExtent checkpoint.
func (c CompanyInfo) BookExtent() tally.BookExtent {
	return tally.BookExtent{
		CompanyGUID:     c.GUID,
		CompanyName:     c.Name,
		CompanyNumber:   c.CompanyNumber,
		BooksFrom:       c.BooksFrom,
		StartingFrom:    c.StartingFrom,
		EndingAt:        c.EndingAt,
		LastVoucherDate: c.LastVoucherDate,
		AltMstID:        c.AltMstID,
		AltVchID:        c.AltVchID,
	}
}

// Unit represents a Tally Unit of Measure master.
type Unit struct {
	GUID            string  `json:"tally_guid"`
	MasterID        int64   `json:"master_id"`
	AlterID         int64   `json:"alter_id"`
	Name            string  `json:"name"`
	OriginalName    string  `json:"original_name,omitempty"`
	BaseUnits       string  `json:"base_units,omitempty"`
	AdditionalUnits string  `json:"additional_units,omitempty"`
	Conversion      float64 `json:"conversion,omitempty"`
	DecimalPlaces   int     `json:"decimal_places"`
	IsSimpleUnit    bool    `json:"is_simple_unit"`
	GSTRepUOM       string  `json:"gst_rep_uom,omitempty"`
}

// VoucherNumberSeries captures TallyPrime 3.0+ series-level numbering rules from VOUCHERNUMBERSERIES.LIST.
type VoucherNumberSeries struct {
	Name               string `json:"name"`
	StartDate          string `json:"start_date,omitempty"`
	NumberingMethod    string `json:"numbering_method"`
	NumberingSubMethod string `json:"numbering_sub_method,omitempty"`
	NumberingBehavior  string `json:"numbering_behavior,omitempty"`
	AutoRenumber       bool   `json:"auto_renumber,omitempty"`
	PreventDuplicates  bool   `json:"prevent_duplicates"`
}

// VoucherType represents a Tally VoucherType master with series-level numbering config.
type VoucherType struct {
	GUID              string                `json:"tally_guid"`
	MasterID          int64                 `json:"master_id"`
	AlterID           int64                 `json:"alter_id"`
	Name              string                `json:"name"`
	Parent            string                `json:"parent"`
	NumberingMethod   string                `json:"numbering_method"`
	PreventDuplicates bool                  `json:"prevent_duplicates"`
	Series            []VoucherNumberSeries `json:"series,omitempty"`
}

// EffectiveSeries returns the active numbering series for a voucher date (or falls back to type-level).
func (vt VoucherType) EffectiveSeries(voucherDate string) VoucherNumberSeries {
	if len(vt.Series) == 0 {
		return VoucherNumberSeries{
			Name:              "Default",
			NumberingMethod:   vt.NumberingMethod,
			PreventDuplicates: vt.PreventDuplicates,
		}
	}
	best := vt.Series[0]
	for _, s := range vt.Series {
		if s.StartDate == "" || (voucherDate != "" && s.StartDate <= voucherDate && s.StartDate >= best.StartDate) {
			best = s
		}
	}
	return best
}

// LedgerGroup represents a Tally Group master.
type LedgerGroup struct {
	GUID               string `json:"tally_guid"`
	MasterID           int64  `json:"master_id"`
	AlterID            int64  `json:"alter_id"`
	Name               string `json:"name"`
	Parent             string `json:"parent"`
	IsRevenue          bool   `json:"is_revenue"`
	IsDeemedPositive   bool   `json:"is_deemed_positive"`
	AffectsGrossProfit bool   `json:"affects_gross_profit"`
}

// HSNGSTFallback stores group-level HSN & GST rate fallback for ERP 9 / inherited StockItems.
type HSNGSTFallback struct {
	HSNCode       string
	GSTRate       float64
	GSTTaxability string
}

// StockGroup represents a Tally StockGroup master.
type StockGroup struct {
	GUID       string  `json:"tally_guid"`
	MasterID   int64   `json:"master_id"`
	AlterID    int64   `json:"alter_id"`
	Name       string  `json:"name"`
	ParentName string  `json:"parent_name,omitempty"`
	HSNCode    string  `json:"hsn_code,omitempty"`
	GSTRate    float64 `json:"gst_rate,omitempty"`
	Taxability string  `json:"gst_taxability,omitempty"`
}

// Godown represents a Tally Godown / Location master.
type Godown struct {
	GUID       string `json:"tally_guid"`
	MasterID   int64  `json:"master_id"`
	AlterID    int64  `json:"alter_id"`
	Name       string `json:"name"`
	ParentName string `json:"parent_name,omitempty"`
}

// GodownBalance represents a StockItem's balance inside a specific Godown/Batch.
type GodownBalance struct {
	GodownName        string  `json:"godown_name"`
	BatchName         string  `json:"batch_name,omitempty"`
	ClosingQty        float64 `json:"closing_qty"`
	ClosingQtyDisplay string  `json:"closing_qty_display,omitempty"`
	ClosingValuePaise int64   `json:"closing_value_paise"`
}

// StockItem represents a normalized Tally StockItem master.
type StockItem struct {
	GUID              string          `json:"tally_guid"`
	MasterID          int64           `json:"master_id"`
	AlterID           int64           `json:"alter_id"`
	Name              string          `json:"name"`
	PartNo            string          `json:"part_no,omitempty"`
	StockGroupName    string          `json:"stock_group_name,omitempty"`
	CategoryName      string          `json:"category_name,omitempty"`
	BaseUnit          string          `json:"base_unit,omitempty"`
	AdditionalUnit    string          `json:"additional_unit,omitempty"`
	UnitConversion    float64         `json:"unit_conversion,omitempty"`
	ReorderLevel      float64         `json:"reorder_level,omitempty"`
	MinOrderQty       float64         `json:"min_order_qty,omitempty"`
	HasBatches        bool            `json:"has_batches"`
	HSNCode           string          `json:"hsn_code,omitempty"`
	GSTRate           float64         `json:"gst_rate"`
	GSTTaxability     string          `json:"gst_taxability,omitempty"`
	OpeningQty        float64         `json:"opening_qty"`
	ClosingQty        float64         `json:"closing_qty"`
	ClosingQtyDisplay string          `json:"closing_qty_display,omitempty"`
	ClosingRate       float64         `json:"closing_rate"`
	ClosingValuePaise int64           `json:"closing_value_paise"`
	StandardCost      float64         `json:"standard_cost,omitempty"`
	StandardPrice     float64         `json:"standard_price,omitempty"`
	Aliases           []string        `json:"aliases,omitempty"`
	GodownBalances    []GodownBalance `json:"godown_balances,omitempty"`
}

// Ledger represents a normalized Tally Ledger / Party master with signed int64 paise balances.
type Ledger struct {
	GUID                string `json:"tally_guid"`
	MasterID            int64  `json:"master_id"`
	AlterID             int64  `json:"alter_id"`
	Name                string `json:"name"`
	ParentGroup         string `json:"parent_group,omitempty"`
	PrimaryGroup        string `json:"primary_group"`
	GSTIN               string `json:"gstin,omitempty"`
	GSTRegType          string `json:"gst_reg_type,omitempty"`
	PAN                 string `json:"pan,omitempty"`
	Mobile              string `json:"mobile,omitempty"`
	Phone               string `json:"phone,omitempty"`
	Email               string `json:"email,omitempty"`
	StateName           string `json:"state_name,omitempty"`
	Pincode             string `json:"pincode,omitempty"`
	AddressText         string `json:"address_text,omitempty"`
	IsBillWiseOn        bool   `json:"is_billwise_on"`
	CreditDays          int    `json:"credit_days,omitempty"`
	CreditLimitPaise    int64  `json:"credit_limit_paise,omitempty"`
	OpeningBalancePaise int64  `json:"opening_balance_paise"`
	ClosingBalancePaise int64  `json:"closing_balance_paise"`
}

// ParseSysPaths parses the OpenTallySysPaths report XML.
func ParseSysPaths(raw []byte) (SysPaths, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return SysPaths{}, err
	}
	var doc struct {
		AppPath  string `xml:"OTAPPPATH"`
		DataPath string `xml:"OTDATAPATH"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return SysPaths{}, fmt.Errorf("parsers: parse syspaths: %w", err)
	}
	return SysPaths{
		AppPath:  cleanStr(doc.AppPath),
		DataPath: cleanStr(doc.DataPath),
	}, nil
}

// ParseCompanies parses loaded Tally Company objects and computes deterministic IdentityHash.
func ParseCompanies(raw []byte) ([]CompanyInfo, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Companies []struct {
						NameAttr         string `xml:"NAME,attr"`
						Name             string `xml:"NAME"`
						GUID             string `xml:"GUID"`
						CompanyNumber    string `xml:"COMPANYNUMBER"`
						FormalName       string `xml:"FORMALNAME"`
						GSTIN            string `xml:"COMPANYGSTIN"`
						AltGSTIN         string `xml:"GSTIN"`
						StateName        string `xml:"STATENAME"`
						BooksFrom        string `xml:"BOOKSFROM"`
						StartingFrom     string `xml:"STARTINGFROM"`
						EndingAt         string `xml:"ENDINGAT"`
						LastVoucherDate  string `xml:"LASTVOUCHERDATE"`
						AltMstID         string `xml:"ALTMSTID"`
						AltVchID         string `xml:"ALTVCHID"`
						IsEditLogEnabled string `xml:"ISEDITLOGENABLED"`
						Directory        string `xml:"DIRECTORY"`
					} `xml:"COMPANY"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse companies: %w", err)
	}

	out := make([]CompanyInfo, 0, len(doc.Body.Data.Collection.Companies))
	for _, c := range doc.Body.Data.Collection.Companies {
		name := cleanStr(c.Name)
		if name == "" {
			name = cleanStr(c.NameAttr)
		}
		guid := cleanStr(c.GUID)
		num := cleanStr(c.CompanyNumber)
		booksFrom := NormalizeTallyDate(c.BooksFrom)
		startFrom := NormalizeTallyDate(c.StartingFrom)
		if booksFrom == "" {
			booksFrom = startFrom
		}
		gstin := cleanStr(c.GSTIN)
		if gstin == "" {
			gstin = cleanStr(c.AltGSTIN)
		}
		out = append(out, CompanyInfo{
			IdentityHash:     tally.CompanyIdentityHash(guid, num, booksFrom),
			GUID:             guid,
			CompanyNumber:    num,
			Name:             name,
			FormalName:       cleanStr(c.FormalName),
			GSTIN:            gstin,
			StateName:        cleanStr(c.StateName),
			BooksFrom:        booksFrom,
			StartingFrom:     startFrom,
			EndingAt:         NormalizeTallyDate(c.EndingAt),
			LastVoucherDate:  NormalizeTallyDate(c.LastVoucherDate),
			AltMstID:         ParseInt64(c.AltMstID),
			AltVchID:         ParseInt64(c.AltVchID),
			IsEditLogEnabled: ParseBool(c.IsEditLogEnabled),
			Directory:        cleanStr(c.Directory),
		})
	}
	return out, nil
}

// ParseUnits parses Tally Unit masters.
func ParseUnits(raw []byte) ([]Unit, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Units []struct {
						NameAttr        string `xml:"NAME,attr"`
						Name            string `xml:"NAME"`
						GUID            string `xml:"GUID"`
						MasterID        string `xml:"MASTERID"`
						AlterID         string `xml:"ALTERID"`
						OriginalName    string `xml:"ORIGINALNAME"`
						BaseUnits       string `xml:"BASEUNITS"`
						AdditionalUnits string `xml:"ADDITIONALUNITS"`
						Conversion      string `xml:"CONVERSION"`
						DecimalPlaces   string `xml:"DECIMALPLACES"`
						IsSimpleUnit    string `xml:"ISSIMPLEUNIT"`
						GSTRepUOM       string `xml:"GSTREPUOM"`
					} `xml:"UNIT"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse units: %w", err)
	}
	out := make([]Unit, 0, len(doc.Body.Data.Collection.Units))
	for _, u := range doc.Body.Data.Collection.Units {
		name := cleanStr(u.Name)
		if name == "" {
			name = cleanStr(u.NameAttr)
		}
		out = append(out, Unit{
			GUID:            cleanStr(u.GUID),
			MasterID:        ParseInt64(u.MasterID),
			AlterID:         ParseInt64(u.AlterID),
			Name:            name,
			OriginalName:    cleanStr(u.OriginalName),
			BaseUnits:       cleanStr(u.BaseUnits),
			AdditionalUnits: cleanStr(u.AdditionalUnits),
			Conversion:      ParseFloat(u.Conversion),
			DecimalPlaces:   int(ParseInt64(u.DecimalPlaces)),
			IsSimpleUnit:    ParseBool(u.IsSimpleUnit),
			GSTRepUOM:       cleanStr(u.GSTRepUOM),
		})
	}
	return out, nil
}

// ParseVoucherTypes parses VoucherType masters including TallyPrime 3.0+ VOUCHERNUMBERSERIES.LIST.
func ParseVoucherTypes(raw []byte) ([]VoucherType, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Types []struct {
						NameAttr          string `xml:"NAME,attr"`
						Name              string `xml:"NAME"`
						Parent            string `xml:"PARENT"`
						GUID              string `xml:"GUID"`
						MasterID          string `xml:"MASTERID"`
						AlterID           string `xml:"ALTERID"`
						NumberingMethod   string `xml:"NUMBERINGMETHOD"`
						PreventDuplicates string `xml:"PREVENTDUPLICATES"`
						SeriesList        []struct {
							Name               string `xml:"NAME"`
							StartDate          string `xml:"STARTDATE"`
							NumberingMethod    string `xml:"NUMBERINGMETHOD"`
							NumberingSubMethod string `xml:"NUMBERINGSUBMETHOD"`
							PreventDuplicates  string `xml:"PREVENTDUPLICATES"`
						} `xml:"VOUCHERNUMBERSERIES.LIST"`
					} `xml:"VOUCHERTYPE"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse voucher types: %w", err)
	}
	out := make([]VoucherType, 0, len(doc.Body.Data.Collection.Types))
	for _, t := range doc.Body.Data.Collection.Types {
		name := cleanStr(t.Name)
		if name == "" {
			name = cleanStr(t.NameAttr)
		}
		vt := VoucherType{
			GUID:              cleanStr(t.GUID),
			MasterID:          ParseInt64(t.MasterID),
			AlterID:           ParseInt64(t.AlterID),
			Name:              name,
			Parent:            cleanStr(t.Parent),
			NumberingMethod:   cleanStr(t.NumberingMethod),
			PreventDuplicates: ParseBool(t.PreventDuplicates),
		}
		for _, s := range t.SeriesList {
			method := cleanStr(s.NumberingMethod)
			subMethod := cleanStr(s.NumberingSubMethod)
			lowerMethod := strings.ToLower(method)
			lowerSub := strings.ToLower(subMethod)
			autoRenumber := strings.HasPrefix(lowerMethod, "automatic") &&
				!strings.Contains(lowerMethod, "manual override") &&
				strings.Contains(lowerSub, "renumber")
			vt.Series = append(vt.Series, VoucherNumberSeries{
				Name:               cleanStr(s.Name),
				StartDate:          NormalizeTallyDate(s.StartDate),
				NumberingMethod:    method,
				NumberingSubMethod: subMethod,
				NumberingBehavior:  subMethod,
				AutoRenumber:       autoRenumber,
				PreventDuplicates:  ParseBool(s.PreventDuplicates),
			})
		}
		out = append(out, vt)
	}
	return out, nil
}

// ParseLedgerGroups parses Tally Group masters.
func ParseLedgerGroups(raw []byte) ([]LedgerGroup, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Groups []struct {
						NameAttr           string `xml:"NAME,attr"`
						Name               string `xml:"NAME"`
						GUID               string `xml:"GUID"`
						MasterID           string `xml:"MASTERID"`
						AlterID            string `xml:"ALTERID"`
						Parent             string `xml:"PARENT"`
						IsRevenue          string `xml:"ISREVENUE"`
						IsDeemedPositive   string `xml:"ISDEEMEDPOSITIVE"`
						AffectsGrossProfit string `xml:"AFFECTSGROSSPROFIT"`
					} `xml:"GROUP"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse ledger groups: %w", err)
	}
	out := make([]LedgerGroup, 0, len(doc.Body.Data.Collection.Groups))
	for _, g := range doc.Body.Data.Collection.Groups {
		name := cleanStr(g.Name)
		if name == "" {
			name = cleanStr(g.NameAttr)
		}
		out = append(out, LedgerGroup{
			GUID:               cleanStr(g.GUID),
			MasterID:           ParseInt64(g.MasterID),
			AlterID:            ParseInt64(g.AlterID),
			Name:               name,
			Parent:             cleanStr(g.Parent),
			IsRevenue:          ParseBool(g.IsRevenue),
			IsDeemedPositive:   ParseBool(g.IsDeemedPositive),
			AffectsGrossProfit: ParseBool(g.AffectsGrossProfit),
		})
	}
	return out, nil
}

type xmlGSTDetail struct {
	ApplicableFrom   string `xml:"APPLICABLEFROM"`
	HSNCode          string `xml:"HSNCODE"`
	Taxability       string `xml:"TAXABILITY"`
	StateWiseDetails []struct {
		StateName   string `xml:"STATENAME"`
		RateDetails []struct {
			DutyHead string `xml:"GSTRATEDUTYHEAD"`
			Rate     string `xml:"GSTRATE"`
		} `xml:"RATEDETAILS.LIST"`
	} `xml:"STATEWISEDETAILS.LIST"`
}

type xmlHSNDetail struct {
	ApplicableFrom string `xml:"APPLICABLEFROM"`
	HSNCode        string `xml:"HSNCODE"`
}

func extractLatestHSNAndGST(effectiveHSN string, hsnList []xmlHSNDetail, gstList []xmlGSTDetail) (hsn string, rate float64, taxability string) {
	if s := cleanStr(effectiveHSN); s != "" {
		hsn = s
	}
	if hsn == "" && len(hsnList) > 0 {
		bestDate := ""
		for _, h := range hsnList {
			code := cleanStr(h.HSNCode)
			if code == "" {
				continue
			}
			d := NormalizeTallyDate(h.ApplicableFrom)
			if hsn == "" || d >= bestDate {
				hsn = code
				bestDate = d
			}
		}
	}
	if len(gstList) > 0 {
		var latest xmlGSTDetail
		bestDate := ""
		for i, g := range gstList {
			d := NormalizeTallyDate(g.ApplicableFrom)
			if i == 0 || d >= bestDate {
				latest = g
				bestDate = d
			}
		}
		if hsn == "" {
			hsn = cleanStr(latest.HSNCode)
		}
		taxability = cleanStr(latest.Taxability)
		var igst, cgst, sgst float64
		for _, sw := range latest.StateWiseDetails {
			for _, rd := range sw.RateDetails {
				head := strings.ToLower(cleanStr(rd.DutyHead))
				val := ParseFloat(rd.Rate)
				switch {
				case strings.Contains(head, "integrated") || strings.Contains(head, "igst"):
					if val > 0 {
						igst = val
					}
				case strings.Contains(head, "central") || strings.Contains(head, "cgst"):
					if val > 0 {
						cgst = val
					}
				case strings.Contains(head, "state") || strings.Contains(head, "sgst"):
					if val > 0 {
						sgst = val
					}
				}
			}
		}
		if igst > 0 {
			rate = igst
		} else if cgst+sgst > 0 {
			rate = cgst + sgst
		}
	}
	return hsn, rate, taxability
}

// ParseStockGroups parses StockGroup masters including inherited HSN/GST details.
func ParseStockGroups(raw []byte) ([]StockGroup, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Groups []struct {
						NameAttr   string         `xml:"NAME,attr"`
						Name       string         `xml:"NAME"`
						GUID       string         `xml:"GUID"`
						MasterID   string         `xml:"MASTERID"`
						AlterID    string         `xml:"ALTERID"`
						Parent     string         `xml:"PARENT"`
						GSTDetails []xmlGSTDetail `xml:"GSTDETAILS.LIST"`
						HSNDetails []xmlHSNDetail `xml:"HSNDETAILS.LIST"`
					} `xml:"STOCKGROUP"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse stock groups: %w", err)
	}
	out := make([]StockGroup, 0, len(doc.Body.Data.Collection.Groups))
	for _, g := range doc.Body.Data.Collection.Groups {
		name := cleanStr(g.Name)
		if name == "" {
			name = cleanStr(g.NameAttr)
		}
		hsn, rate, tax := extractLatestHSNAndGST("", g.HSNDetails, g.GSTDetails)
		out = append(out, StockGroup{
			GUID:       cleanStr(g.GUID),
			MasterID:   ParseInt64(g.MasterID),
			AlterID:    ParseInt64(g.AlterID),
			Name:       name,
			ParentName: cleanStr(g.Parent),
			HSNCode:    hsn,
			GSTRate:    rate,
			Taxability: tax,
		})
	}
	return out, nil
}

// ParseGodowns parses Tally Godown masters.
func ParseGodowns(raw []byte) ([]Godown, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Godowns []struct {
						NameAttr string `xml:"NAME,attr"`
						Name     string `xml:"NAME"`
						GUID     string `xml:"GUID"`
						MasterID string `xml:"MASTERID"`
						AlterID  string `xml:"ALTERID"`
						Parent   string `xml:"PARENT"`
					} `xml:"GODOWN"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse godowns: %w", err)
	}
	out := make([]Godown, 0, len(doc.Body.Data.Collection.Godowns))
	for _, g := range doc.Body.Data.Collection.Godowns {
		name := cleanStr(g.Name)
		if name == "" {
			name = cleanStr(g.NameAttr)
		}
		out = append(out, Godown{
			GUID:       cleanStr(g.GUID),
			MasterID:   ParseInt64(g.MasterID),
			AlterID:    ParseInt64(g.AlterID),
			Name:       name,
			ParentName: cleanStr(g.Parent),
		})
	}
	return out, nil
}

// ParseStockItems parses StockItem masters across TallyPrime 3.0+ and Tally.ERP 9,
// falling back to parent StockGroup HSN/GST when not set directly on the item.
func ParseStockItems(raw []byte, groupFallback map[string]HSNGSTFallback) ([]StockItem, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Items []struct {
						NameAttr         string `xml:"NAME,attr"`
						Name             string `xml:"NAME"`
						GUID             string `xml:"GUID"`
						MasterID         string `xml:"MASTERID"`
						AlterID          string `xml:"ALTERID"`
						Parent           string `xml:"PARENT"`
						Category         string `xml:"CATEGORY"`
						BaseUnits        string `xml:"BASEUNITS"`
						AdditionalUnits  string `xml:"ADDITIONALUNITS"`
						Conversion       string `xml:"CONVERSION"`
						Denominator      string `xml:"DENOMINATOR"`
						PartNo           string `xml:"PARTNO"`
						ReorderValue     string `xml:"REORDERVALUE"`
						MinimumOrderBase string `xml:"MINIMUMORDERBASE"`
						IsBatchWiseOn    string `xml:"ISBATCHWISEON"`
						OpeningBalance   string `xml:"OPENINGBALANCE"`
						OpeningQtyNum    string `xml:"OPENINGQTYNUM"`
						ClosingBalance   string `xml:"CLOSINGBALANCE"`
						ClosingQtyNum    string `xml:"CLOSINGQTYNUM"`
						ClosingRate      string `xml:"CLOSINGRATE"`
						ClosingValue     string `xml:"CLOSINGVALUE"`
						EffectiveHSN     string `xml:"EFFECTIVEHSN"`
						MailingNameList  []struct {
							MailingNames []string `xml:"MAILINGNAME"`
						} `xml:"MAILINGNAME.LIST"`
						LanguageNameList []struct {
							NameList []struct {
								Names []string `xml:"NAME"`
							} `xml:"NAME.LIST"`
						} `xml:"LANGUAGENAME.LIST"`
						StdCostList []struct {
							Rate string `xml:"RATE"`
						} `xml:"STANDARDCOSTLIST.LIST"`
						StdPriceList []struct {
							Rate string `xml:"RATE"`
						} `xml:"STANDARDPRICELIST.LIST"`
						GSTDetails []xmlGSTDetail `xml:"GSTDETAILS.LIST"`
						HSNDetails []xmlHSNDetail `xml:"HSNDETAILS.LIST"`
						Batches    []struct {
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
		return nil, fmt.Errorf("parsers: parse stock items: %w", err)
	}

	out := make([]StockItem, 0, len(doc.Body.Data.Collection.Items))
	for _, it := range doc.Body.Data.Collection.Items {
		name := cleanStr(it.Name)
		if name == "" {
			name = cleanStr(it.NameAttr)
		}
		partNo := cleanStr(it.PartNo)
		if partNo == "" {
			for _, ml := range it.MailingNameList {
				for _, mn := range ml.MailingNames {
					if s := cleanStr(mn); s != "" && s != name {
						partNo = s
						break
					}
				}
				if partNo != "" {
					break
				}
			}
		}

		var aliases []string
		for _, ln := range it.LanguageNameList {
			for _, nl := range ln.NameList {
				for _, nm := range nl.Names {
					s := cleanStr(nm)
					if s != "" && s != name {
						aliases = append(aliases, s)
					}
				}
			}
		}

		hsn, gstRate, taxability := extractLatestHSNAndGST(it.EffectiveHSN, it.HSNDetails, it.GSTDetails)
		parent := cleanStr(it.Parent)
		if groupFallback != nil && parent != "" {
			if fb, ok := groupFallback[strings.ToLower(parent)]; ok {
				if hsn == "" {
					hsn = fb.HSNCode
				}
				if gstRate == 0 && fb.GSTRate > 0 {
					gstRate = fb.GSTRate
				}
				if taxability == "" {
					taxability = fb.GSTTaxability
				}
			}
		}

		var closingQty float64
		if cleanStr(it.ClosingQtyNum) != "" {
			closingQty = ParseFloat(it.ClosingQtyNum)
		} else {
			closingQty, _ = ParseQty(it.ClosingBalance)
		}
		var openingQty float64
		if cleanStr(it.OpeningQtyNum) != "" {
			openingQty = ParseFloat(it.OpeningQtyNum)
		} else {
			openingQty, _ = ParseQty(it.OpeningBalance)
		}

		var stdCost, stdPrice float64
		if len(it.StdCostList) > 0 {
			stdCost = ParseRate(it.StdCostList[len(it.StdCostList)-1].Rate)
		}
		if len(it.StdPriceList) > 0 {
			stdPrice = ParseRate(it.StdPriceList[len(it.StdPriceList)-1].Rate)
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

		reorderQty, _ := ParseQty(it.ReorderValue)
		minOrderQty, _ := ParseQty(it.MinimumOrderBase)

		out = append(out, StockItem{
			GUID:              cleanStr(it.GUID),
			MasterID:          ParseInt64(it.MasterID),
			AlterID:           ParseInt64(it.AlterID),
			Name:              name,
			PartNo:            partNo,
			StockGroupName:    parent,
			CategoryName:      cleanStr(it.Category),
			BaseUnit:          cleanStr(it.BaseUnits),
			AdditionalUnit:    cleanStr(it.AdditionalUnits),
			UnitConversion:    ParseFloat(it.Conversion),
			ReorderLevel:      reorderQty,
			MinOrderQty:       minOrderQty,
			HasBatches:        ParseBool(it.IsBatchWiseOn),
			HSNCode:           hsn,
			GSTRate:           gstRate,
			GSTTaxability:     taxability,
			OpeningQty:        openingQty,
			ClosingQty:        closingQty,
			ClosingQtyDisplay: cleanStr(it.ClosingBalance),
			ClosingRate:       ParseRate(it.ClosingRate),
			ClosingValuePaise: ParsePaiseOrZero(it.ClosingValue),
			StandardCost:      stdCost,
			StandardPrice:     stdPrice,
			Aliases:           aliases,
			GodownBalances:    godowns,
		})
	}
	return out, nil
}

// ParseLedgers parses Ledger masters across TallyPrime 3.0+ (LEDMAILINGDETAILS/LEDGSTREGDETAILS)
// and Tally.ERP 9 (flat PARTYGSTIN/ADDRESS.LIST/LEDSTATENAME).
func ParseLedgers(raw []byte) ([]Ledger, error) {
	if err := CheckXMLErrors(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Body struct {
			Data struct {
				Collection struct {
					Ledgers []struct {
						NameAttr            string `xml:"NAME,attr"`
						Name                string `xml:"NAME"`
						GUID                string `xml:"GUID"`
						MasterID            string `xml:"MASTERID"`
						AlterID             string `xml:"ALTERID"`
						Parent              string `xml:"PARENT"`
						OpeningBalance      string `xml:"OPENINGBALANCE"`
						ClosingBalance      string `xml:"CLOSINGBALANCE"`
						IsBillWiseOn        string `xml:"ISBILLWISEON"`
						BillCreditPeriod    string `xml:"BILLCREDITPERIOD"`
						CreditLimit         string `xml:"CREDITLIMIT"`
						PartyGSTIN          string `xml:"PARTYGSTIN"`
						GSTRegistrationType string `xml:"GSTREGISTRATIONTYPE"`
						LedStateName        string `xml:"LEDSTATENAME"`
						PinCode             string `xml:"PINCODE"`
						LedgerMobile        string `xml:"LEDGERMOBILE"`
						LedgerPhone         string `xml:"LEDGERPHONE"`
						Email               string `xml:"EMAIL"`
						IncomeTaxNumber     string `xml:"INCOMETAXNUMBER"`
						FlatAddressList     []struct {
							Lines []string `xml:"ADDRESS"`
						} `xml:"ADDRESS.LIST"`
						MailingDetails []struct {
							ApplicableFrom string `xml:"APPLICABLEFROM"`
							State          string `xml:"STATE"`
							Pincode        string `xml:"PINCODE"`
							AddressList    []struct {
								Lines []string `xml:"ADDRESS"`
							} `xml:"ADDRESS.LIST"`
						} `xml:"LEDMAILINGDETAILS.LIST"`
						GSTRegDetails []struct {
							ApplicableFrom      string `xml:"APPLICABLEFROM"`
							State               string `xml:"STATE"`
							GSTRegistrationType string `xml:"GSTREGISTRATIONTYPE"`
							GSTIN               string `xml:"GSTIN"`
						} `xml:"LEDGSTREGDETAILS.LIST"`
					} `xml:"LEDGER"`
				} `xml:"COLLECTION"`
			} `xml:"DATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsers: parse ledgers: %w", err)
	}

	out := make([]Ledger, 0, len(doc.Body.Data.Collection.Ledgers))
	for _, l := range doc.Body.Data.Collection.Ledgers {
		name := cleanStr(l.Name)
		if name == "" {
			name = cleanStr(l.NameAttr)
		}
		gstin := cleanStr(l.PartyGSTIN)
		gstReg := cleanStr(l.GSTRegistrationType)
		state := cleanStr(l.LedStateName)
		pincode := cleanStr(l.PinCode)

		if len(l.GSTRegDetails) > 0 {
			last := l.GSTRegDetails[len(l.GSTRegDetails)-1]
			if s := cleanStr(last.GSTIN); s != "" {
				gstin = s
			}
			if s := cleanStr(last.GSTRegistrationType); s != "" {
				gstReg = s
			}
			if s := cleanStr(last.State); s != "" {
				state = s
			}
		}

		var addrLines []string
		if len(l.MailingDetails) > 0 {
			last := l.MailingDetails[len(l.MailingDetails)-1]
			if s := cleanStr(last.State); s != "" && state == "" {
				state = s
			}
			if s := cleanStr(last.Pincode); s != "" {
				pincode = s
			}
			for _, al := range last.AddressList {
				for _, line := range al.Lines {
					if s := cleanStr(line); s != "" {
						addrLines = append(addrLines, s)
					}
				}
			}
		}
		if len(addrLines) == 0 {
			for _, al := range l.FlatAddressList {
				for _, line := range al.Lines {
					if s := cleanStr(line); s != "" {
						addrLines = append(addrLines, s)
					}
				}
			}
		}

		parent := cleanStr(l.Parent)
		out = append(out, Ledger{
			GUID:                cleanStr(l.GUID),
			MasterID:            ParseInt64(l.MasterID),
			AlterID:             ParseInt64(l.AlterID),
			Name:                name,
			ParentGroup:         parent,
			PrimaryGroup:        ClassifyPrimaryGroup(parent),
			GSTIN:               gstin,
			GSTRegType:          gstReg,
			PAN:                 cleanStr(l.IncomeTaxNumber),
			Mobile:              cleanStr(l.LedgerMobile),
			Phone:               cleanStr(l.LedgerPhone),
			Email:               cleanStr(l.Email),
			StateName:           state,
			Pincode:             pincode,
			AddressText:         strings.Join(addrLines, "\n"),
			IsBillWiseOn:        ParseBool(l.IsBillWiseOn),
			CreditDays:          ParseCreditDays(l.BillCreditPeriod),
			CreditLimitPaise:    ParsePaiseOrZero(l.CreditLimit),
			OpeningBalancePaise: ParsePaiseOrZero(l.OpeningBalance),
			ClosingBalancePaise: ParsePaiseOrZero(l.ClosingBalance),
		})
	}
	return out, nil
}

// ClassifyPrimaryGroup maps common Tally parent groups into normalized OpenTally primary_group buckets.
func ClassifyPrimaryGroup(parent string) string {
	p := strings.ToLower(strings.TrimSpace(parent))
	switch {
	case strings.Contains(p, "sundry debtor"):
		return "sundry_debtors"
	case strings.Contains(p, "sundry creditor"):
		return "sundry_creditors"
	case strings.Contains(p, "cash-in-hand") || strings.Contains(p, "bank account") || strings.Contains(p, "bank od") || strings.Contains(p, "bank occ"):
		return "cash_bank"
	case strings.Contains(p, "sales account"):
		return "sales"
	case strings.Contains(p, "purchase account"):
		return "purchase"
	case strings.Contains(p, "duties & taxes") || strings.Contains(p, "duties and taxes"):
		return "duties_taxes"
	case strings.Contains(p, "expense"):
		return "expenses"
	default:
		return "other"
	}
}
