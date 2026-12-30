package mocktally

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
	"github.com/opentally/opentally-bridge/internal/tally/parsers"
)

// WireEncoding controls how the Mock Tally Server encodes HTTP responses.
type WireEncoding string

const (
	EncodingUTF16LEBOM  WireEncoding = "utf16le_bom"
	EncodingUTF16BEBOM  WireEncoding = "utf16be_bom"
	EncodingUTF8BOM     WireEncoding = "utf8_bom"
	EncodingBOMless16LE WireEncoding = "bomless_utf16le"
	EncodingUTF8Plain   WireEncoding = "utf8_plain"
)

// RecordedRequest records every inbound HTTP call for test assertions on pacing, BOM, and retries.
type RecordedRequest struct {
	Timestamp time.Time
	Method    string
	RawBody   []byte
	Decoded   string
}

// StoredVoucher represents an in-memory voucher inside Mock Tally.
type StoredVoucher struct {
	GUID            string
	MasterID        int64
	AlterID         int64
	RemoteID        string
	Date            string
	VoucherTypeName string
	VoucherParent   string
	VoucherNumber   string
	PartyName       string
	PartyGSTIN      string
	PlaceOfSupply   string
	Narration       string
	IsInvoice       bool
	IsOptional      bool
	IsCancelled     bool
	AccountingMode  bool
	LedgerEntries   []parsers.VoucherLedgerEntry
	Lines           []parsers.VoucherLine
}

// Server is a deterministic, stateful httptest Mock Tally Server supporting TallyPrime 3.0+
// and Tally.ERP 9 fixtures, all 14 voucher creates, full-body Cancel, P&L/BS/TB reports,
// Educational Mode, Group Company, and fault injection.
type Server struct {
	mu sync.Mutex

	HTTPServer *httptest.Server
	Host       string
	Port       int

	// Behavior knobs
	Encoding                WireEncoding
	Profile                 tally.SchemaProfile
	AppName                 string
	AppVersion              string
	AppPath                 string
	DataPath                string
	EducationalMode         bool
	GroupCompany            bool
	PortCollisionBody       string
	InjectSilentException   bool
	InjectMissingMasterErr  string
	InjectBusyFailures      int
	InjectTruncateNextBody  bool
	InjectRequestDelay      time.Duration
	MutateAltVchOnNextRead  bool
	NextImportLastMIDZero   bool // Reproduces TallyPrime 7.1 LASTMID=0 on master create

	// Stateful dataset
	Company      parsers.CompanyInfo
	Units        []parsers.Unit
	VoucherTypes []parsers.VoucherType
	LedgerGroups []parsers.LedgerGroup
	StockGroups  []parsers.StockGroup
	Godowns      []parsers.Godown
	StockItems   []parsers.StockItem
	Ledgers      []parsers.Ledger
	Vouchers     []StoredVoucher
	Bills        []parsers.PendingBill

	nextMasterID int64
	requests     []RecordedRequest
}

// NewUnstarted initializes a Mock Tally Server populated with realistic hardware/GST golden
// fixtures without starting an httptest listener. Use ServeHTTP to mount it on any http.Server.
func NewUnstarted() *Server {
	s := &Server{
		Encoding:              EncodingUTF16LEBOM,
		Profile:               tally.SchemaPrime3Plus,
		AppName:               "TallyPrime",
		AppVersion:            "Release 7.1",
		NextImportLastMIDZero: true,
		nextMasterID:          5000,
	}
	s.seedDefaults()
	return s
}

// New creates and starts an httptest Mock Tally Server populated with realistic hardware/GST golden fixtures.
func New() *Server {
	s := NewUnstarted()
	s.HTTPServer = httptest.NewServer(s)
	// Extract host and port from httptest URL (127.0.0.1:<ephemeral>).
	addr := strings.TrimPrefix(s.HTTPServer.URL, "http://")
	parts := strings.Split(addr, ":")
	s.Host = parts[0]
	s.Port, _ = strconv.Atoi(parts[1])
	return s
}

// ServeHTTP implements http.Handler so Server can be served via a standalone http.Server or httptest.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handleHTTP(w, r)
}

// SetMode switches the simulated Tally runtime between "prime" (TallyPrime 3.0+ / Release 7.1)
// and "erp9" (Tally.ERP 9 Release 6.6.3).
func (s *Server) SetMode(mode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "prime", "tallyprime":
		s.Profile = tally.SchemaPrime3Plus
		s.AppName = "TallyPrime"
		s.AppVersion = "Release 7.1"
		return nil
	case "erp9", "tallyerp9", "tally.erp9":
		s.Profile = tally.SchemaLegacyERP9
		s.AppName = "Tally.ERP 9"
		s.AppVersion = "Release 6.6.3"
		return nil
	default:
		return fmt.Errorf("mocktally: unsupported mode %q (expected prime or erp9)", mode)
	}
}

// SetCompany updates active company metadata and recomputes its deterministic Wire Protocol identity_hash.
func (s *Server) SetCompany(name, companyNumber, guid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := strings.TrimSpace(name); n != "" {
		s.Company.Name = n
		s.Company.FormalName = n
	}
	if num := strings.TrimSpace(companyNumber); num != "" {
		s.Company.CompanyNumber = num
	}
	if g := strings.TrimSpace(guid); g != "" {
		s.Company.GUID = g
	}
	s.Company.IdentityHash = tally.CompanyIdentityHash(s.Company.GUID, s.Company.CompanyNumber, s.Company.BooksFrom)
}

// Close shuts down the mock HTTP server.
func (s *Server) Close() {
	if s.HTTPServer != nil {
		s.HTTPServer.Close()
	}
}

// NewClient returns a tally.Client configured against this mock server with fast test pacing.
func (s *Server) NewClient(spacing time.Duration) *tally.Client {
	gateCfg := tally.DefaultGateConfig()
	gateCfg.MinSpacing = spacing
	cfg := tally.DefaultClientConfig()
	cfg.Host = s.Host
	cfg.Port = s.Port
	cfg.Gate = tally.NewTallyGate(gateCfg)
	cfg.ProbeBaseBackoff = 5 * time.Millisecond
	cfg.ProbeMaxBackoff = 20 * time.Millisecond
	return tally.NewClient(cfg)
}

// Requests returns a copy of all recorded HTTP requests.
func (s *Server) Requests() []RecordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]RecordedRequest, len(s.requests))
	copy(cp, s.requests)
	return cp
}

// ClearRequests resets the request recorder.
func (s *Server) ClearRequests() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = nil
}

// SimulateAltD hard-deletes a voucher by GUID without bumping AltVchId (authentic Tally Alt+D behavior!).
func (s *Server) SimulateAltD(guid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, v := range s.Vouchers {
		if v.GUID == guid {
			s.Vouchers = append(s.Vouchers[:i], s.Vouchers[i+1:]...)
			return true
		}
	}
	return false
}

// SimulateAutoRenumberShift changes a voucher's number without bumping AlterID (simulating Automatic shift).
func (s *Server) SimulateAutoRenumberShift(guid, newNumber string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.Vouchers {
		if s.Vouchers[i].GUID == guid {
			s.Vouchers[i].VoucherNumber = newNumber
			return true
		}
	}
	return false
}

// SimulateBackupRollback rolls back AltVchID/AltMstID on the same company GUID.
func (s *Server) SimulateBackupRollback(newAltMstID, newAltVchID int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Company.AltMstID = newAltMstID
	s.Company.AltVchID = newAltVchID
}

// SimulateFYSplit switches to a new split company GUID & BooksFrom (new identity_hash).
func (s *Server) SimulateFYSplit(newGUID, newBooksFrom, newEndingAt string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Company.GUID = newGUID
	s.Company.BooksFrom = newBooksFrom
	s.Company.StartingFrom = newBooksFrom
	s.Company.EndingAt = newEndingAt
	s.Company.IdentityHash = tally.CompanyIdentityHash(newGUID, s.Company.CompanyNumber, newBooksFrom)
	s.Company.AltMstID = 10
	s.Company.AltVchID = 10
}

// SimulateLedgerDrift alters a ledger's closing balance to trigger Tier-3 drift detection.
func (s *Server) SimulateLedgerDrift(ledgerGUID string, deltaPaise int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.Ledgers {
		if s.Ledgers[i].GUID == ledgerGUID {
			s.Ledgers[i].ClosingBalancePaise += deltaPaise
			return
		}
	}
}

func (s *Server) seedDefaults() {
	guid := "b710994d-3517-4bd2-b235-df5b84310556"
	s.Company = parsers.CompanyInfo{
		IdentityHash:     tally.CompanyIdentityHash(guid, "100001", "20260401"),
		GUID:             guid,
		CompanyNumber:    "100001",
		Name:             "Demo Architectural Supply",
		FormalName:       "Demo Architectural Supply Pvt Ltd",
		GSTIN:            "08AABCS1429B1ZU",
		StateName:        "Rajasthan",
		BooksFrom:        "20260401",
		StartingFrom:     "20260401",
		EndingAt:         "20270331",
		LastVoucherDate:  "20260615",
		AltMstID:         120,
		AltVchID:         350,
		IsEditLogEnabled: true,
		Directory:        `C:\Users\Public\TallyPrime\Data\100001`,
	}

	s.Units = []parsers.Unit{
		{GUID: "u-set", MasterID: 1, AlterID: 10, Name: "Set", OriginalName: "SET-SETS", DecimalPlaces: 0, IsSimpleUnit: true, GSTRepUOM: "SET-SETS"},
		{GUID: "u-pcs", MasterID: 2, AlterID: 11, Name: "Pcs", OriginalName: "PCS-PIECES", DecimalPlaces: 0, IsSimpleUnit: true, GSTRepUOM: "PCS-PIECES"},
		{GUID: "u-box", MasterID: 3, AlterID: 12, Name: "Box", BaseUnits: "Box", AdditionalUnits: "Pcs", Conversion: 10, DecimalPlaces: 0, IsSimpleUnit: false},
	}

	s.VoucherTypes = []parsers.VoucherType{
		{
			GUID:            "vt-sales",
			MasterID:        10,
			AlterID:         20,
			Name:            "Sales",
			Parent:          "Sales",
			NumberingMethod: "None", // Authentic TallyPrime 3.0+ quirk: type-level says None while series holds real rule!
			Series: []parsers.VoucherNumberSeries{
				{
					Name:               "Default",
					StartDate:          "20260401",
					NumberingMethod:    "Automatic",
					NumberingSubMethod: "Auto Renumber",
					PreventDuplicates:  true,
				},
			},
		},
		{
			GUID:            "vt-sales-retain",
			MasterID:        11,
			AlterID:         21,
			Name:            "Tax Invoice",
			Parent:          "Sales",
			NumberingMethod: "None",
			Series: []parsers.VoucherNumberSeries{
				{
					Name:               "Default",
					StartDate:          "20260401",
					NumberingMethod:    "Automatic",
					NumberingSubMethod: "Auto Retain",
					PreventDuplicates:  true,
				},
			},
		},
		{
			GUID:            "vt-receipt",
			MasterID:        12,
			AlterID:         22,
			Name:            "Receipt",
			Parent:          "Receipt",
			NumberingMethod: "None",
			Series: []parsers.VoucherNumberSeries{
				{
					Name:               "Default",
					StartDate:          "20260401",
					NumberingMethod:    "Automatic",
					NumberingSubMethod: "Auto Retain",
				},
			},
		},
		{
			GUID:            "vt-manual",
			MasterID:        13,
			AlterID:         23,
			Name:            "Manual Sales",
			Parent:          "Sales",
			NumberingMethod: "Manual",
			Series: []parsers.VoucherNumberSeries{
				{
					Name:              "Default",
					StartDate:         "20260401",
					NumberingMethod:   "Manual",
					PreventDuplicates: true,
				},
			},
		},
	}

	s.LedgerGroups = []parsers.LedgerGroup{
		{GUID: "lg-debtors", MasterID: 20, AlterID: 30, Name: "Sundry Debtors", Parent: "Current Assets", IsDeemedPositive: true},
		{GUID: "lg-creditors", MasterID: 21, AlterID: 31, Name: "Sundry Creditors", Parent: "Current Liabilities", IsDeemedPositive: false},
		{GUID: "lg-sales", MasterID: 22, AlterID: 32, Name: "Sales Accounts", Parent: "Primary", IsRevenue: true},
	}

	s.StockGroups = []parsers.StockGroup{
		{GUID: "sg-handles", MasterID: 30, AlterID: 40, Name: "Door Hardware", ParentName: "Primary", HSNCode: "83024110", GSTRate: 18, Taxability: "Taxable"},
	}

	s.Godowns = []parsers.Godown{
		{GUID: "gd-main", MasterID: 40, AlterID: 50, Name: "Main Location", ParentName: "Primary"},
		{GUID: "gd-wh", MasterID: 41, AlterID: 51, Name: "North Warehouse", ParentName: "Primary"},
	}

	s.StockItems = []parsers.StockItem{
		{
			GUID:              "si-handle-1",
			MasterID:          101,
			AlterID:           100,
			Name:              "Mortise Handle Set Matte Black",
			PartNo:            "SKU-MORT-MB-01",
			StockGroupName:    "Door Hardware",
			BaseUnit:          "Set",
			HSNCode:           "83024110",
			GSTRate:           18,
			GSTTaxability:     "Taxable",
			OpeningQty:        50,
			ClosingQty:        40,
			ClosingQtyDisplay: "40 Set",
			ClosingRate:       950,
			ClosingValuePaise: 3800000,
			StandardCost:      800,
			StandardPrice:     998,
			Aliases:           []string{"Matte Black Mortise"},
			GodownBalances: []parsers.GodownBalance{
				{GodownName: "Main Location", BatchName: "Primary Batch", ClosingQty: 40, ClosingQtyDisplay: "40 Set", ClosingValuePaise: 3800000},
			},
		},
		{
			GUID:              "si-hinge-2",
			MasterID:          102,
			AlterID:           105,
			Name:              "Soft Close Hinge 110deg",
			PartNo:            "SKU-HNG-110",
			StockGroupName:    "Door Hardware", // Tests ERP 9 StockGroup HSN inheritance when item HSN omitted!
			BaseUnit:          "Pcs",
			AdditionalUnit:    "Box",
			UnitConversion:    10,
			HSNCode:           "", // Intentionally blank on item to verify StockGroup fallback
			GSTRate:           18,
			GSTTaxability:     "Taxable",
			OpeningQty:        200,
			ClosingQty:        150,
			ClosingQtyDisplay: "15 Box (150 Pcs)",
			ClosingRate:       250,
			ClosingValuePaise: 3750000,
		},
	}

	s.Ledgers = []parsers.Ledger{
		{
			GUID:                "led-buyer-1",
			MasterID:            201,
			AlterID:             110,
			Name:                "Apex Interior Works",
			ParentGroup:         "Sundry Debtors",
			PrimaryGroup:        "sundry_debtors",
			GSTIN:               "08AABCS1429B1ZU",
			GSTRegType:          "Regular",
			Mobile:              "9829012345",
			Email:               "accounts@apexinteriors.example",
			StateName:           "Rajasthan",
			Pincode:             "302020",
			AddressText:         "Plot 14, Industrial Area\nJaipur",
			IsBillWiseOn:        true,
			CreditDays:          15,
			OpeningBalancePaise: 0,
			ClosingBalancePaise: -1118800, // Dr ₹11,188.00
		},
		{
			GUID:                "led-supplier-1",
			MasterID:            202,
			AlterID:             112,
			Name:                "Precision Fittings Co",
			ParentGroup:         "Sundry Creditors",
			PrimaryGroup:        "sundry_creditors",
			GSTIN:               "27AAACH1234E1Z5",
			GSTRegType:          "Regular",
			StateName:           "Maharashtra",
			IsBillWiseOn:        true,
			CreditDays:          30,
			OpeningBalancePaise: 0,
			ClosingBalancePaise: 5900000, // Cr ₹59,000.00
		},
		{
			GUID:                "led-sales-18",
			MasterID:            203,
			AlterID:             114,
			Name:                "Sales GST 18%",
			ParentGroup:         "Sales Accounts",
			PrimaryGroup:        "sales",
			ClosingBalancePaise: 948100,
		},
		{
			GUID:                "led-bank-1",
			MasterID:            204,
			AlterID:             115,
			Name:                "Primary Bank Current A/c",
			ParentGroup:         "Bank Accounts",
			PrimaryGroup:        "cash_bank",
			ClosingBalancePaise: -1500000,
		},
	}

	s.Vouchers = []StoredVoucher{
		{
			GUID:            "vch-inv-1",
			MasterID:        1001,
			AlterID:         300,
			RemoteID:        "seed-sinv-001",
			Date:            "20260610",
			VoucherTypeName: "Sales",
			VoucherParent:   "Sales",
			VoucherNumber:   "INV/26-27/0001",
			PartyName:       "Apex Interior Works",
			PartyGSTIN:      "08AABCS1429B1ZU",
			PlaceOfSupply:   "Rajasthan",
			Narration:       "Invoice mode hardware supply",
			IsInvoice:       true,
			LedgerEntries: []parsers.VoucherLedgerEntry{
				{EntryIndex: 0, LedgerName: "Apex Interior Works", IsPartyLedger: true, IsDebit: true, SignedPaise: -1118800},
				{EntryIndex: 1, LedgerName: "Output CGST 9%", IsDebit: false, SignedPaise: 85329},
				{EntryIndex: 2, LedgerName: "Output SGST 9%", IsDebit: false, SignedPaise: 85329},
				{EntryIndex: 3, LedgerName: "Round Off", IsDebit: false, SignedPaise: 42},
			},
			Lines: []parsers.VoucherLine{
				{LineIndex: 0, StockItemName: "Mortise Handle Set Matte Black", GodownName: "Main Location", BatchName: "Primary Batch", Unit: "Set", HSNCode: "83024110", AccountingLedgerName: "Sales GST 18%", ActualQty: 10, BilledQty: 10, Rate: 998, DiscountPct: 5, AmountPaise: 948100, IsDebit: false},
			},
		},
		{
			GUID:            "vch-rcpt-2",
			MasterID:        1002,
			AlterID:         350,
			RemoteID:        "seed-rcpt-002",
			Date:            "20260615",
			VoucherTypeName: "Receipt",
			VoucherParent:   "Receipt",
			VoucherNumber:   "RCPT/26-27/0001",
			PartyName:       "Apex Interior Works",
			Narration:       "Accounting mode UPI receipt",
			IsInvoice:       false,
			AccountingMode:  true,
			LedgerEntries: []parsers.VoucherLedgerEntry{
				{EntryIndex: 0, LedgerName: "Apex Interior Works", IsPartyLedger: true, IsDebit: false, SignedPaise: 500000},
				{EntryIndex: 1, LedgerName: "Primary Bank Current A/c", IsDebit: true, SignedPaise: -500000},
			},
		},
	}

	s.Bills = []parsers.PendingBill{
		{
			BillKeyHash:        parsers.ComputeBillKeyHash("led-buyer-1", "receivable", "INV/26-27/0001", "20260610", false),
			LedgerGUID:         "led-buyer-1",
			PartyName:          "Apex Interior Works",
			PartyGroup:         "Sundry Debtors",
			BillName:           "INV/26-27/0001",
			BillDate:           "20260610",
			DueDate:            "20260625",
			CreditDays:         15,
			BillType:           "receivable",
			OpeningAmountPaise: -1118800,
			PendingAmountPaise: -618800,
			IsDebit:            true,
		},
	}
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	delay := s.InjectRequestDelay
	s.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}

	rawBody, _ := io.ReadAll(r.Body)
	decodedBytes, _ := tally.DecodeInboundXML(bytes.NewReader(rawBody), tally.DefaultMaxInboundBytes)
	decoded := string(decodedBytes)

	s.mu.Lock()
	s.requests = append(s.requests, RecordedRequest{
		Timestamp: time.Now(),
		Method:    r.Method,
		RawBody:   rawBody,
		Decoded:   decoded,
	})

	if s.InjectBusyFailures > 0 {
		s.InjectBusyFailures--
		s.mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("Tally busy"))
		return
	}

	if s.InjectTruncateNextBody {
		s.InjectTruncateNextBody = false
		s.mu.Unlock()
		w.Header().Set("Content-Length", "10000")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<ENVELOPE><PARTIAL"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		// Force abrupt close by hijacking connection so client observes ResponseBodyFailed.
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
		return
	}

	if r.Method == http.MethodGet {
		body := "<RESPONSE>TallyPrime Server is Running</RESPONSE>"
		if s.Profile == tally.SchemaLegacyERP9 {
			body = "<RESPONSE>Tally.ERP 9 Server is Running</RESPONSE>"
		}
		if s.PortCollisionBody != "" {
			body = s.PortCollisionBody
		}
		enc := s.Encoding
		s.mu.Unlock()
		s.writeEncoded(w, enc, body)
		return
	}

	respXML := s.dispatchPostLocked(decoded)
	enc := s.Encoding
	s.mu.Unlock()
	s.writeEncoded(w, enc, respXML)
}

func (s *Server) dispatchPostLocked(reqXML string) string {
	// Reject $$GetHSNCode on ERP 9 profile to ensure envelope version adaptation is verified!
	if s.Profile == tally.SchemaLegacyERP9 && strings.Contains(reqXML, "$$GetHSNCode") {
		return `<ENVELOPE><HEADER><STATUS>0</STATUS></HEADER><BODY><DATA><LINEERROR>Function 'GetHSNCode' is not available in Tally.ERP 9</LINEERROR></DATA></BODY></ENVELOPE>`
	}

	if strings.Contains(reqXML, "<TALLYREQUEST>Import Data</TALLYREQUEST>") || strings.Contains(reqXML, "<TALLYREQUEST>Import</TALLYREQUEST>") {
		return s.handleImportLocked(reqXML)
	}

	switch {
	case strings.Contains(reqXML, "<ID>OpenTallyEnvironmentProbe</ID>"):
		return s.renderEnvProbeLocked()
	case strings.Contains(reqXML, "<ID>OpenTallySimpleCompanyProbe</ID>"):
		return s.renderSimpleCompanyProbeLocked()
	case strings.Contains(reqXML, "<ID>OpenTallySysPaths</ID>"):
		appPath := s.AppPath
		if appPath == "" {
			appPath = `C:\Program Files\TallyPrime`
			if s.Profile == tally.SchemaLegacyERP9 {
				appPath = `C:\Program Files\Tally.ERP9`
			}
		}
		dataPath := s.DataPath
		if dataPath == "" {
			dataPath = `C:\Users\Public\TallyPrime\Data`
			if s.Profile == tally.SchemaLegacyERP9 {
				dataPath = `C:\Tally.ERP9\Data`
			}
		}
		return fmt.Sprintf(`<ENVELOPE><OTAPPPATH>%s</OTAPPPATH><OTDATAPATH>%s</OTDATAPATH></ENVELOPE>`,
			tally.EscapeXMLText(appPath), tally.EscapeXMLText(dataPath))
	case strings.Contains(reqXML, "<ID>OpenTallyCompanyDiscovery</ID>") || strings.Contains(reqXML, "<ID>OpenTallyCompanyExtent</ID>"):
		return s.renderCompanyLocked()
	case strings.Contains(reqXML, "<ID>OpenTallyUnits</ID>"):
		return s.renderUnitsLocked(reqXML)
	case strings.Contains(reqXML, "<ID>OpenTallyVoucherTypes</ID>"):
		return s.renderVoucherTypesLocked(reqXML)
	case strings.Contains(reqXML, "<ID>OpenTallyLedgerGroups</ID>"):
		return s.renderLedgerGroupsLocked(reqXML)
	case strings.Contains(reqXML, "<ID>OpenTallyStockGroups</ID>"):
		return s.renderStockGroupsLocked(reqXML)
	case strings.Contains(reqXML, "<ID>OpenTallyGodowns</ID>"):
		return s.renderGodownsLocked(reqXML)
	case strings.Contains(reqXML, "<ID>OpenTallyStockItems</ID>"):
		return s.renderStockItemsLocked(reqXML)
	case strings.Contains(reqXML, "<ID>OpenTallyLedgers</ID>"):
		return s.renderLedgersLocked(reqXML)
	case strings.Contains(reqXML, "<ID>OpenTallyVoucherDateCounts</ID>"):
		return s.renderVoucherDateCountsLocked(reqXML)
	case strings.Contains(reqXML, "<ID>OpenTallyVouchersBounded</ID>"):
		if s.MutateAltVchOnNextRead {
			s.MutateAltVchOnNextRead = false
			s.Company.AltVchID++
		}
		return s.renderVouchersLocked(reqXML)
	case strings.Contains(reqXML, "<ID>OpenTallyVoucherLookup</ID>"):
		return s.renderVoucherLookupLocked(reqXML)
	case strings.Contains(reqXML, "<ID>OpenTallyMasterLookup</ID>"):
		return s.renderMasterLookupLocked(reqXML)
	case strings.Contains(reqXML, "<ID>OpenTallyStockBalances</ID>"):
		if s.MutateAltVchOnNextRead {
			s.MutateAltVchOnNextRead = false
			s.Company.AltVchID++
		}
		return s.renderStockBalancesLocked()
	case strings.Contains(reqXML, "<ID>OpenTallyLedgerBalances</ID>"):
		return s.renderLedgerBalancesLocked()
	case strings.Contains(reqXML, "<ID>OpenTallyPendingBills</ID>"):
		return s.renderPendingBillsLocked()
	case strings.Contains(reqXML, "<ID>OpenTallyVoucherGUIDIndex</ID>"):
		return s.renderVoucherGUIDIndexLocked()
	case strings.Contains(reqXML, "<ID>OpenTallyMasterGUIDIndex</ID>"):
		return s.renderMasterGUIDIndexLocked(reqXML)
	case strings.Contains(reqXML, "<ID>Profit and Loss</ID>"):
		if s.MutateAltVchOnNextRead {
			s.MutateAltVchOnNextRead = false
			s.Company.AltVchID++
		}
		return s.renderProfitAndLossLocked()
	case strings.Contains(reqXML, "<ID>Balance Sheet</ID>"):
		return s.renderBalanceSheetLocked()
	case strings.Contains(reqXML, "<ID>OpenTallyTrialBalance</ID>"):
		return s.renderTrialBalanceLocked()
	case strings.Contains(reqXML, "<ID>Stock Summary</ID>") || strings.Contains(reqXML, "<ID>Godown Summary</ID>") ||
		strings.Contains(reqXML, "<ID>Sales Order Outstandings</ID>") || strings.Contains(reqXML, "<ID>Purchase Order Outstandings</ID>"):
		return s.renderStockSummaryLocked()
	case strings.Contains(reqXML, "<ID>OpenTallyBatchSummary</ID>"):
		return s.renderStockBalancesLocked()
	case strings.Contains(reqXML, "<ID>OpenTallyReorderStatus</ID>"):
		return s.renderReorderStatusLocked()
	case strings.Contains(reqXML, "<ID>OpenTallyCostCentreSummary</ID>"):
		return s.renderCostCentresLocked()
	case strings.Contains(reqXML, "<ID>Cash Flow</ID>"):
		return s.renderProfitAndLossLocked()
	case strings.Contains(reqXML, "<ID>Bills Receivable</ID>") || strings.Contains(reqXML, "<ID>Bills Payable</ID>"):
		return s.renderNativeBillsReportLocked()
	default:
		return `<RESPONSE>Unknown Request</RESPONSE>`
	}
}

func (s *Server) handleImportLocked(reqXML string) string {
	if s.InjectSilentException {
		s.InjectSilentException = false
		return `<ENVELOPE><HEADER><VERSION>1</VERSION><STATUS>1</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>0</CREATED><ALTERED>0</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>0</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>1</EXCEPTIONS></IMPORTRESULT></DATA></BODY></ENVELOPE>`
	}
	if s.InjectMissingMasterErr != "" {
		msg := s.InjectMissingMasterErr
		s.InjectMissingMasterErr = ""
		return fmt.Sprintf(`<ENVELOPE><HEADER><VERSION>1</VERSION><STATUS>0</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>0</CREATED><ALTERED>0</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>1</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>0</EXCEPTIONS></IMPORTRESULT><LINEERROR>%s</LINEERROR></DATA></BODY></ENVELOPE>`, tally.EscapeXMLText(msg))
	}

	if strings.Contains(reqXML, "<VOUCHER ") {
		return s.handleVoucherImportLocked(reqXML)
	}
	if strings.Contains(reqXML, "<LEDGER ") {
		return s.handleLedgerImportLocked(reqXML)
	}
	if strings.Contains(reqXML, "<STOCKITEM ") {
		return s.handleStockItemImportLocked(reqXML)
	}
	return `<RESPONSE>Unknown Import</RESPONSE>`
}

func (s *Server) handleVoucherImportLocked(reqXML string) string {
	var env struct {
		Body struct {
			ImportData struct {
				RequestData struct {
					Messages []struct {
						Voucher struct {
							RemoteIDAttr    string `xml:"REMOTEID,attr"`
							VchTypeAttr     string `xml:"VCHTYPE,attr"`
							ActionAttr      string `xml:"ACTION,attr"`
							GUID            string `xml:"GUID"`
							Date            string `xml:"DATE"`
							VoucherTypeName string `xml:"VOUCHERTYPENAME"`
							VoucherNumber   string `xml:"VOUCHERNUMBER"`
							PartyLedgerName string `xml:"PARTYLEDGERNAME"`
							Narration       string `xml:"NARRATION"`
							IsOptional      string `xml:"ISOPTIONAL"`
							IsInvoice       string `xml:"ISINVOICE"`
							Ledgers         []struct {
								LedgerName       string `xml:"LEDGERNAME"`
								IsDeemedPositive string `xml:"ISDEEMEDPOSITIVE"`
								IsPartyLedger    string `xml:"ISPARTYLEDGER"`
								Amount           string `xml:"AMOUNT"`
							} `xml:"LEDGERENTRIES.LIST"`
							AllLedgers []struct {
								LedgerName       string `xml:"LEDGERNAME"`
								IsDeemedPositive string `xml:"ISDEEMEDPOSITIVE"`
								IsPartyLedger    string `xml:"ISPARTYLEDGER"`
								Amount           string `xml:"AMOUNT"`
							} `xml:"ALLLEDGERENTRIES.LIST"`
							AllInv []struct {
								StockItemName string `xml:"STOCKITEMNAME"`
								Amount        string `xml:"AMOUNT"`
							} `xml:"ALLINVENTORYENTRIES.LIST"`
							InvOut []struct {
								StockItemName string `xml:"STOCKITEMNAME"`
								Amount        string `xml:"AMOUNT"`
							} `xml:"INVENTORYENTRIESOUT.LIST"`
						} `xml:"VOUCHER"`
					} `xml:"TALLYMESSAGE"`
				} `xml:"REQUESTDATA"`
			} `xml:"IMPORTDATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal([]byte(reqXML), &env); err != nil || len(env.Body.ImportData.RequestData.Messages) == 0 {
		return `<ENVELOPE><HEADER><STATUS>0</STATUS></HEADER><BODY><DATA><LINEERROR>Malformed voucher XML</LINEERROR></DATA></BODY></ENVELOPE>`
	}
	xv := env.Body.ImportData.RequestData.Messages[0].Voucher
	action := strings.ToLower(strings.TrimSpace(xv.ActionAttr))

	if action == "delete" {
		return `<ENVELOPE><HEADER><STATUS>0</STATUS></HEADER><BODY><DATA><LINEERROR>Delete action rejected</LINEERROR></DATA></BODY></ENVELOPE>`
	}

	if action == "cancel" {
		// Reproduce TallyPrime's minimal-stub duplicate-create trap if entries are missing!
		if len(xv.Ledgers) == 0 && len(xv.AllLedgers) == 0 && len(xv.InvOut) == 0 {
			return `<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>1</CREATED><ALTERED>0</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>0</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>0</EXCEPTIONS></IMPORTRESULT></DATA></BODY></ENVELOPE>`
		}
		for i := range s.Vouchers {
			if (xv.GUID != "" && s.Vouchers[i].GUID == xv.GUID) || (xv.RemoteIDAttr != "" && s.Vouchers[i].RemoteID == xv.RemoteIDAttr) {
				s.Company.AltVchID++
				s.Vouchers[i].IsCancelled = true
				s.Vouchers[i].AlterID = s.Company.AltVchID
				s.Vouchers[i].LedgerEntries = nil
				s.Vouchers[i].Lines = nil
				if strings.TrimSpace(xv.Narration) != "" {
					s.Vouchers[i].Narration = strings.TrimSpace(xv.Narration)
				}
				// Empirically verified TallyPrime behavior: ALTERED=1, CANCELLED=0!
				return fmt.Sprintf(`<ENVELOPE><HEADER><VERSION>1</VERSION><STATUS>1</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>0</CREATED><ALTERED>1</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>0</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>0</EXCEPTIONS><LASTVCHID>%d</LASTVCHID></IMPORTRESULT></DATA></BODY></ENVELOPE>`, s.Vouchers[i].MasterID)
			}
		}
		return `<ENVELOPE><HEADER><STATUS>0</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>0</CREATED><ALTERED>0</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>1</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>0</EXCEPTIONS></IMPORTRESULT><LINEERROR>Voucher to cancel not found</LINEERROR></DATA></BODY></ENVELOPE>`
	}

	// Educational mode date guard (only 1st, 2nd, 31st allowed inside Tally Educational Mode).
	if s.EducationalMode && len(xv.Date) == 8 {
		day := xv.Date[6:8]
		if day != "01" && day != "02" && day != "31" {
			return `<ENVELOPE><HEADER><STATUS>0</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>0</CREATED><ALTERED>0</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>1</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>0</EXCEPTIONS></IMPORTRESULT><LINEERROR>Date is out of Educational Mode range</LINEERROR></DATA></BODY></ENVELOPE>`
		}
	}

	s.nextMasterID++
	s.Company.AltVchID++
	guid := strings.TrimSpace(xv.GUID)
	if guid == "" {
		guid = strings.TrimSpace(xv.RemoteIDAttr)
	}
	vchNum := strings.TrimSpace(xv.VoucherNumber)
	if vchNum == "" {
		vchNum = fmt.Sprintf("AUTO/%d", s.nextMasterID)
	}
	sv := StoredVoucher{
		GUID:            guid,
		MasterID:        s.nextMasterID,
		AlterID:         s.Company.AltVchID,
		RemoteID:        strings.TrimSpace(xv.RemoteIDAttr),
		Date:            strings.TrimSpace(xv.Date),
		VoucherTypeName: strings.TrimSpace(xv.VoucherTypeName),
		VoucherParent:   strings.TrimSpace(xv.VchTypeAttr),
		VoucherNumber:   vchNum,
		PartyName:       strings.TrimSpace(xv.PartyLedgerName),
		Narration:       strings.TrimSpace(xv.Narration),
		IsInvoice:       parsers.ParseBool(xv.IsInvoice),
		IsOptional:      parsers.ParseBool(xv.IsOptional),
		AccountingMode:  len(xv.AllLedgers) > 0,
	}
	idx := 0
	for _, l := range xv.Ledgers {
		sv.LedgerEntries = append(sv.LedgerEntries, parsers.VoucherLedgerEntry{
			EntryIndex:    idx,
			LedgerName:    strings.TrimSpace(l.LedgerName),
			IsPartyLedger: parsers.ParseBool(l.IsPartyLedger),
			IsDebit:       parsers.ParseBool(l.IsDeemedPositive),
			SignedPaise:   parsers.ParsePaiseOrZero(l.Amount),
		})
		idx++
	}
	for _, l := range xv.AllLedgers {
		sv.LedgerEntries = append(sv.LedgerEntries, parsers.VoucherLedgerEntry{
			EntryIndex:    idx,
			LedgerName:    strings.TrimSpace(l.LedgerName),
			IsPartyLedger: parsers.ParseBool(l.IsPartyLedger),
			IsDebit:       parsers.ParseBool(l.IsDeemedPositive),
			SignedPaise:   parsers.ParsePaiseOrZero(l.Amount),
		})
		idx++
	}
	s.Vouchers = append(s.Vouchers, sv)
	if sv.Date > s.Company.LastVoucherDate && !sv.IsOptional {
		s.Company.LastVoucherDate = sv.Date
	}

	return fmt.Sprintf(`<ENVELOPE><HEADER><VERSION>1</VERSION><STATUS>1</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>1</CREATED><ALTERED>0</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>0</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>0</EXCEPTIONS><LASTVCHID>%d</LASTVCHID><LASTMID>0</LASTMID></IMPORTRESULT></DATA></BODY></ENVELOPE>`, sv.MasterID)
}

func (s *Server) handleLedgerImportLocked(reqXML string) string {
	var env struct {
		Body struct {
			ImportData struct {
				RequestData struct {
					Messages []struct {
						Ledger struct {
							NameAttr   string `xml:"NAME,attr"`
							RemoteID   string `xml:"REMOTEID,attr"`
							ActionAttr string `xml:"ACTION,attr"`
							Name       string `xml:"NAME"`
							Parent     string `xml:"PARENT"`
							Mobile     string `xml:"LEDGERMOBILE"`
							Email      string `xml:"EMAIL"`
							PartyGSTIN string `xml:"PARTYGSTIN"`
							LedState   string `xml:"LEDSTATENAME"`
							Pincode    string `xml:"PINCODE"`
							FlatAddr   struct {
								Lines []string `xml:"ADDRESS"`
							} `xml:"ADDRESS.LIST"`
							Mailing []struct {
								State   string `xml:"STATE"`
								Pincode string `xml:"PINCODE"`
								Addr    struct {
									Lines []string `xml:"ADDRESS"`
								} `xml:"ADDRESS.LIST"`
							} `xml:"LEDMAILINGDETAILS.LIST"`
							GSTReg []struct {
								GSTIN   string `xml:"GSTIN"`
								RegType string `xml:"GSTREGISTRATIONTYPE"`
								State   string `xml:"STATE"`
							} `xml:"LEDGSTREGDETAILS.LIST"`
						} `xml:"LEDGER"`
					} `xml:"TALLYMESSAGE"`
				} `xml:"REQUESTDATA"`
			} `xml:"IMPORTDATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal([]byte(reqXML), &env); err != nil || len(env.Body.ImportData.RequestData.Messages) == 0 {
		return `<ENVELOPE><HEADER><STATUS>0</STATUS></HEADER><BODY><DATA><LINEERROR>Malformed ledger XML</LINEERROR></DATA></BODY></ENVELOPE>`
	}
	xl := env.Body.ImportData.RequestData.Messages[0].Ledger
	action := strings.ToLower(strings.TrimSpace(xl.ActionAttr))
	if action == "delete" {
		return `<ENVELOPE><HEADER><STATUS>0</STATUS></HEADER><BODY><DATA><LINEERROR>Delete action rejected</LINEERROR></DATA></BODY></ENVELOPE>`
	}

	name := strings.TrimSpace(xl.Name)
	if name == "" {
		name = strings.TrimSpace(xl.NameAttr)
	}
	targetName := strings.TrimSpace(xl.NameAttr)
	if targetName == "" {
		targetName = name
	}

	gstin := strings.TrimSpace(xl.PartyGSTIN)
	stateName := strings.TrimSpace(xl.LedState)
	pincode := strings.TrimSpace(xl.Pincode)
	var addrLines []string
	addrLines = append(addrLines, xl.FlatAddr.Lines...)
	if len(xl.Mailing) > 0 {
		m := xl.Mailing[len(xl.Mailing)-1]
		if len(m.Addr.Lines) > 0 {
			addrLines = m.Addr.Lines
		}
		if strings.TrimSpace(m.State) != "" {
			stateName = strings.TrimSpace(m.State)
		}
		if strings.TrimSpace(m.Pincode) != "" {
			pincode = strings.TrimSpace(m.Pincode)
		}
	}
	if len(xl.GSTReg) > 0 {
		g := xl.GSTReg[len(xl.GSTReg)-1]
		if strings.TrimSpace(g.GSTIN) != "" {
			gstin = strings.TrimSpace(g.GSTIN)
		}
		if stateName == "" && strings.TrimSpace(g.State) != "" {
			stateName = strings.TrimSpace(g.State)
		}
	}
	cleanedAddr := make([]string, 0, len(addrLines))
	for _, ln := range addrLines {
		if t := strings.TrimSpace(ln); t != "" {
			cleanedAddr = append(cleanedAddr, t)
		}
	}
	addrText := strings.Join(cleanedAddr, "\n")

	if action == "alter" {
		for i := range s.Ledgers {
			if strings.EqualFold(s.Ledgers[i].Name, targetName) || strings.EqualFold(s.Ledgers[i].Name, name) {
				s.Company.AltMstID++
				s.Ledgers[i].AlterID = s.Company.AltMstID
				if name != "" {
					s.Ledgers[i].Name = name
				}
				if strings.TrimSpace(xl.Parent) != "" {
					s.Ledgers[i].ParentGroup = strings.TrimSpace(xl.Parent)
				}
				if gstin != "" {
					s.Ledgers[i].GSTIN = gstin
				}
				if stateName != "" {
					s.Ledgers[i].StateName = stateName
				}
				if pincode != "" {
					s.Ledgers[i].Pincode = pincode
				}
				if addrText != "" {
					s.Ledgers[i].AddressText = addrText
				}
				if strings.TrimSpace(xl.Mobile) != "" {
					s.Ledgers[i].Mobile = strings.TrimSpace(xl.Mobile)
				}
				if strings.TrimSpace(xl.Email) != "" {
					s.Ledgers[i].Email = strings.TrimSpace(xl.Email)
				}
				lastMID := s.Ledgers[i].MasterID
				if s.NextImportLastMIDZero {
					lastMID = 0
				}
				return fmt.Sprintf(`<ENVELOPE><HEADER><VERSION>1</VERSION><STATUS>1</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>0</CREATED><ALTERED>1</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>0</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>0</EXCEPTIONS><LASTMID>%d</LASTMID></IMPORTRESULT></DATA></BODY></ENVELOPE>`, lastMID)
			}
		}
		return fmt.Sprintf(`<ENVELOPE><HEADER><STATUS>0</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>0</CREATED><ALTERED>0</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>1</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>0</EXCEPTIONS></IMPORTRESULT><LINEERROR>Ledger '%s' does not exist!</LINEERROR></DATA></BODY></ENVELOPE>`, tally.EscapeXMLText(targetName))
	}

	s.nextMasterID++
	s.Company.AltMstID++
	newGUID := "tally-led-" + strconv.FormatInt(s.nextMasterID, 10)
	s.Ledgers = append(s.Ledgers, parsers.Ledger{
		GUID:        newGUID,
		MasterID:    s.nextMasterID,
		AlterID:     s.Company.AltMstID,
		Name:        name,
		ParentGroup: strings.TrimSpace(xl.Parent),
		GSTIN:       gstin,
		StateName:   stateName,
		Pincode:     pincode,
		AddressText: addrText,
		Mobile:      strings.TrimSpace(xl.Mobile),
		Email:       strings.TrimSpace(xl.Email),
	})
	lastMID := s.nextMasterID
	if s.NextImportLastMIDZero {
		lastMID = 0
	}
	return fmt.Sprintf(`<ENVELOPE><HEADER><VERSION>1</VERSION><STATUS>1</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>1</CREATED><ALTERED>0</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>0</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>0</EXCEPTIONS><LASTMID>%d</LASTMID></IMPORTRESULT></DATA></BODY></ENVELOPE>`, lastMID)
}

func (s *Server) handleStockItemImportLocked(reqXML string) string {
	var env struct {
		Body struct {
			ImportData struct {
				RequestData struct {
					Messages []struct {
						Item struct {
							NameAttr   string `xml:"NAME,attr"`
							RemoteID   string `xml:"REMOTEID,attr"`
							ActionAttr string `xml:"ACTION,attr"`
							Name       string `xml:"NAME"`
							Parent     string `xml:"PARENT"`
							BaseUnits  string `xml:"BASEUNITS"`
							HSNDetails []struct {
								HSNCode string `xml:"HSNCODE"`
							} `xml:"HSNDETAILS.LIST"`
						} `xml:"STOCKITEM"`
					} `xml:"TALLYMESSAGE"`
				} `xml:"REQUESTDATA"`
			} `xml:"IMPORTDATA"`
		} `xml:"BODY"`
	}
	if err := xml.Unmarshal([]byte(reqXML), &env); err != nil || len(env.Body.ImportData.RequestData.Messages) == 0 {
		return `<ENVELOPE><HEADER><STATUS>0</STATUS></HEADER><BODY><DATA><LINEERROR>Malformed stock item XML</LINEERROR></DATA></BODY></ENVELOPE>`
	}
	xi := env.Body.ImportData.RequestData.Messages[0].Item
	action := strings.ToLower(strings.TrimSpace(xi.ActionAttr))
	if action == "delete" {
		return `<ENVELOPE><HEADER><STATUS>0</STATUS></HEADER><BODY><DATA><LINEERROR>Delete action rejected</LINEERROR></DATA></BODY></ENVELOPE>`
	}
	name := strings.TrimSpace(xi.Name)
	if name == "" {
		name = strings.TrimSpace(xi.NameAttr)
	}
	targetName := strings.TrimSpace(xi.NameAttr)
	if targetName == "" {
		targetName = name
	}
	hsn := ""
	if len(xi.HSNDetails) > 0 {
		hsn = strings.TrimSpace(xi.HSNDetails[len(xi.HSNDetails)-1].HSNCode)
	}

	if action == "alter" {
		for i := range s.StockItems {
			if strings.EqualFold(s.StockItems[i].Name, targetName) || strings.EqualFold(s.StockItems[i].Name, name) {
				s.Company.AltMstID++
				s.StockItems[i].AlterID = s.Company.AltMstID
				if name != "" {
					s.StockItems[i].Name = name
				}
				if strings.TrimSpace(xi.Parent) != "" {
					s.StockItems[i].StockGroupName = strings.TrimSpace(xi.Parent)
				}
				if strings.TrimSpace(xi.BaseUnits) != "" {
					s.StockItems[i].BaseUnit = strings.TrimSpace(xi.BaseUnits)
				}
				if hsn != "" {
					s.StockItems[i].HSNCode = hsn
				}
				lastMID := s.StockItems[i].MasterID
				if s.NextImportLastMIDZero {
					lastMID = 0
				}
				return fmt.Sprintf(`<ENVELOPE><HEADER><VERSION>1</VERSION><STATUS>1</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>0</CREATED><ALTERED>1</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>0</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>0</EXCEPTIONS><LASTMID>%d</LASTMID></IMPORTRESULT></DATA></BODY></ENVELOPE>`, lastMID)
			}
		}
		return fmt.Sprintf(`<ENVELOPE><HEADER><STATUS>0</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>0</CREATED><ALTERED>0</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>1</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>0</EXCEPTIONS></IMPORTRESULT><LINEERROR>Stock Item '%s' does not exist!</LINEERROR></DATA></BODY></ENVELOPE>`, tally.EscapeXMLText(targetName))
	}

	s.nextMasterID++
	s.Company.AltMstID++
	newGUID := "tally-si-" + strconv.FormatInt(s.nextMasterID, 10)
	s.StockItems = append(s.StockItems, parsers.StockItem{
		GUID:           newGUID,
		MasterID:       s.nextMasterID,
		AlterID:        s.Company.AltMstID,
		Name:           name,
		StockGroupName: strings.TrimSpace(xi.Parent),
		BaseUnit:       strings.TrimSpace(xi.BaseUnits),
		HSNCode:        hsn,
	})
	lastMID := s.nextMasterID
	if s.NextImportLastMIDZero {
		lastMID = 0
	}
	return fmt.Sprintf(`<ENVELOPE><HEADER><VERSION>1</VERSION><STATUS>1</STATUS></HEADER><BODY><DATA><IMPORTRESULT><CREATED>1</CREATED><ALTERED>0</ALTERED><DELETED>0</DELETED><IGNORED>0</IGNORED><ERRORS>0</ERRORS><CANCELLED>0</CANCELLED><EXCEPTIONS>0</EXCEPTIONS><LASTMID>%d</LASTMID></IMPORTRESULT></DATA></BODY></ENVELOPE>`, lastMID)
}

func (s *Server) renderEnvProbeLocked() string {
	edu := "No"
	silver := "Yes"
	if s.EducationalMode {
		edu = "Yes"
		silver = "No"
	}
	simple := s.Company.Name
	if s.GroupCompany {
		simple = ""
	}
	return fmt.Sprintf(`<ENVELOPE><HEADER><VERSION>1</VERSION><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>
		<OPENTALLYENVOBJ>
			<APPNAME>%s</APPNAME>
			<APPVERSION>%s</APPVERSION>
			<SERIALNUMBER>700012345</SERIALNUMBER>
			<ISEDUCATIONALMODE>%s</ISEDUCATIONALMODE>
			<ISSILVER>%s</ISSILVER>
			<ISGOLD>No</ISGOLD>
			<ACTIVECOMPANY>%s</ACTIVECOMPANY>
			<CURRENTSIMPLECOMPANY>%s</CURRENTSIMPLECOMPANY>
		</OPENTALLYENVOBJ>
	</COLLECTION></DATA></BODY></ENVELOPE>`,
		tally.EscapeXMLText(s.AppName), tally.EscapeXMLText(s.AppVersion), edu, silver,
		tally.EscapeXMLText(s.Company.Name), tally.EscapeXMLText(simple))
}

func (s *Server) renderSimpleCompanyProbeLocked() string {
	simple := s.Company.Name
	if s.GroupCompany {
		simple = ""
	}
	return fmt.Sprintf(`<ENVELOPE><HEADER><VERSION>1</VERSION><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>
		<OPENTALLYSIMPLECOMPANYOBJ><CURRENTSIMPLECOMPANY>%s</CURRENTSIMPLECOMPANY></OPENTALLYSIMPLECOMPANYOBJ>
	</COLLECTION></DATA></BODY></ENVELOPE>`, tally.EscapeXMLText(simple))
}

func (s *Server) renderCompanyLocked() string {
	c := s.Company
	editLog := "No"
	if c.IsEditLogEnabled {
		editLog = "Yes"
	}
	return fmt.Sprintf(`<ENVELOPE><HEADER><VERSION>1</VERSION><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>
		<COMPANY NAME="%s">
			<NAME>%s</NAME>
			<GUID>%s</GUID>
			<COMPANYNUMBER>%s</COMPANYNUMBER>
			<FORMALNAME>%s</FORMALNAME>
			<COMPANYGSTIN>%s</COMPANYGSTIN>
			<STATENAME>%s</STATENAME>
			<BOOKSFROM>%s</BOOKSFROM>
			<STARTINGFROM>%s</STARTINGFROM>
			<ENDINGAT>%s</ENDINGAT>
			<LASTVOUCHERDATE>%s</LASTVOUCHERDATE>
			<ALTMSTID>%d</ALTMSTID>
			<ALTVCHID>%d</ALTVCHID>
			<ISEDITLOGENABLED>%s</ISEDITLOGENABLED>
			<DIRECTORY>%s</DIRECTORY>
		</COMPANY>
	</COLLECTION></DATA></BODY></ENVELOPE>`,
		tally.EscapeXMLAttr(c.Name), tally.EscapeXMLText(c.Name), tally.EscapeXMLText(c.GUID),
		tally.EscapeXMLText(c.CompanyNumber), tally.EscapeXMLText(c.FormalName), tally.EscapeXMLText(c.GSTIN),
		tally.EscapeXMLText(c.StateName), c.BooksFrom, c.StartingFrom, c.EndingAt, c.LastVoucherDate,
		c.AltMstID, c.AltVchID, editLog, tally.EscapeXMLText(c.Directory))
}

func (s *Server) renderUnitsLocked(reqXML string) string {
	minA, maxA := parseAlterBounds(reqXML)
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	for _, u := range s.Units {
		if !inAlterBounds(u.AlterID, minA, maxA) {
			continue
		}
		fmt.Fprintf(&b, `<UNIT NAME="%s"><NAME>%s</NAME><GUID>%s</GUID><MASTERID>%d</MASTERID><ALTERID>%d</ALTERID><ORIGINALNAME>%s</ORIGINALNAME><BASEUNITS>%s</BASEUNITS><ADDITIONALUNITS>%s</ADDITIONALUNITS><CONVERSION>%g</CONVERSION><DECIMALPLACES>%d</DECIMALPLACES><ISSIMPLEUNIT>%s</ISSIMPLEUNIT><GSTREPUOM>%s</GSTREPUOM></UNIT>`,
			tally.EscapeXMLAttr(u.Name), tally.EscapeXMLText(u.Name), u.GUID, u.MasterID, u.AlterID, u.OriginalName,
			u.BaseUnits, u.AdditionalUnits, u.Conversion, u.DecimalPlaces, boolYN(u.IsSimpleUnit), u.GSTRepUOM)
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

func (s *Server) renderVoucherTypesLocked(reqXML string) string {
	minA, maxA := parseAlterBounds(reqXML)
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	for _, vt := range s.VoucherTypes {
		if !inAlterBounds(vt.AlterID, minA, maxA) {
			continue
		}
		fmt.Fprintf(&b, `<VOUCHERTYPE NAME="%s"><NAME>%s</NAME><PARENT>%s</PARENT><GUID>%s</GUID><MASTERID>%d</MASTERID><ALTERID>%d</ALTERID><NUMBERINGMETHOD>%s</NUMBERINGMETHOD><PREVENTDUPLICATES>%s</PREVENTDUPLICATES>`,
			tally.EscapeXMLAttr(vt.Name), tally.EscapeXMLText(vt.Name), tally.EscapeXMLText(vt.Parent), vt.GUID, vt.MasterID, vt.AlterID, vt.NumberingMethod, boolYN(vt.PreventDuplicates))
		for _, ser := range vt.Series {
			fmt.Fprintf(&b, `<VOUCHERNUMBERSERIES.LIST><NAME>%s</NAME><STARTDATE>%s</STARTDATE><NUMBERINGMETHOD>%s</NUMBERINGMETHOD><NUMBERINGSUBMETHOD>%s</NUMBERINGSUBMETHOD><PREVENTDUPLICATES>%s</PREVENTDUPLICATES></VOUCHERNUMBERSERIES.LIST>`,
				tally.EscapeXMLText(ser.Name), ser.StartDate, ser.NumberingMethod, ser.NumberingSubMethod, boolYN(ser.PreventDuplicates))
		}
		b.WriteString(`</VOUCHERTYPE>`)
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

func (s *Server) renderLedgerGroupsLocked(reqXML string) string {
	minA, maxA := parseAlterBounds(reqXML)
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	for _, g := range s.LedgerGroups {
		if !inAlterBounds(g.AlterID, minA, maxA) {
			continue
		}
		parent := g.Parent
		if parent == "Primary" {
			parent = "&#4; Primary" // Inject authentic Tally &#4; control ref!
		}
		fmt.Fprintf(&b, `<GROUP NAME="%s"><NAME>%s</NAME><GUID>%s</GUID><MASTERID>%d</MASTERID><ALTERID>%d</ALTERID><PARENT>%s</PARENT><ISREVENUE>%s</ISREVENUE><ISDEEMEDPOSITIVE>%s</ISDEEMEDPOSITIVE></GROUP>`,
			tally.EscapeXMLAttr(g.Name), tally.EscapeXMLText(g.Name), g.GUID, g.MasterID, g.AlterID, parent, boolYN(g.IsRevenue), boolYN(g.IsDeemedPositive))
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

func (s *Server) renderStockGroupsLocked(reqXML string) string {
	minA, maxA := parseAlterBounds(reqXML)
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	for _, g := range s.StockGroups {
		if !inAlterBounds(g.AlterID, minA, maxA) {
			continue
		}
		parent := g.ParentName
		if parent == "Primary" {
			parent = "&#4; Primary"
		}
		fmt.Fprintf(&b, `<STOCKGROUP NAME="%s"><NAME>%s</NAME><GUID>%s</GUID><MASTERID>%d</MASTERID><ALTERID>%d</ALTERID><PARENT>%s</PARENT>`,
			tally.EscapeXMLAttr(g.Name), tally.EscapeXMLText(g.Name), g.GUID, g.MasterID, g.AlterID, parent)
		if g.GSTRate > 0 || g.HSNCode != "" {
			if s.Profile == tally.SchemaLegacyERP9 {
				fmt.Fprintf(&b, `<GSTDETAILS.LIST><APPLICABLEFROM>20260401</APPLICABLEFROM><HSNCODE>%s</HSNCODE><TAXABILITY>%s</TAXABILITY><STATEWISEDETAILS.LIST><STATENAME>&#4; Any</STATENAME><RATEDETAILS.LIST><GSTRATEDUTYHEAD>Integrated Tax</GSTRATEDUTYHEAD><GSTRATE>%g</GSTRATE></RATEDETAILS.LIST></STATEWISEDETAILS.LIST></GSTDETAILS.LIST>`,
					g.HSNCode, g.Taxability, g.GSTRate)
			} else {
				fmt.Fprintf(&b, `<GSTDETAILS.LIST><APPLICABLEFROM>20260401</APPLICABLEFROM><TAXABILITY>%s</TAXABILITY><STATEWISEDETAILS.LIST><STATENAME>&#4; Any</STATENAME><RATEDETAILS.LIST><GSTRATEDUTYHEAD>Integrated Tax</GSTRATEDUTYHEAD><GSTRATE>%g</GSTRATE></RATEDETAILS.LIST></STATEWISEDETAILS.LIST></GSTDETAILS.LIST><HSNDETAILS.LIST><APPLICABLEFROM>20260401</APPLICABLEFROM><HSNCODE>%s</HSNCODE></HSNDETAILS.LIST>`,
					g.Taxability, g.GSTRate, g.HSNCode)
			}
		}
		b.WriteString(`</STOCKGROUP>`)
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

func (s *Server) renderGodownsLocked(reqXML string) string {
	minA, maxA := parseAlterBounds(reqXML)
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	for _, g := range s.Godowns {
		if !inAlterBounds(g.AlterID, minA, maxA) {
			continue
		}
		fmt.Fprintf(&b, `<GODOWN NAME="%s"><NAME>%s</NAME><GUID>%s</GUID><MASTERID>%d</MASTERID><ALTERID>%d</ALTERID><PARENT>&#4; Primary</PARENT></GODOWN>`,
			tally.EscapeXMLAttr(g.Name), tally.EscapeXMLText(g.Name), g.GUID, g.MasterID, g.AlterID)
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

func (s *Server) renderStockItemsLocked(reqXML string) string {
	minA, maxA := parseAlterBounds(reqXML)
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	for _, it := range s.StockItems {
		if !inAlterBounds(it.AlterID, minA, maxA) {
			continue
		}
		fmt.Fprintf(&b, `<STOCKITEM NAME="%s"><NAME>%s</NAME><GUID>%s</GUID><MASTERID>%d</MASTERID><ALTERID>%d</ALTERID><PARENT>%s</PARENT><BASEUNITS>%s</BASEUNITS><ADDITIONALUNITS>%s</ADDITIONALUNITS><CONVERSION>%g</CONVERSION><PARTNO>%s</PARTNO><OPENINGBALANCE>%g %s</OPENINGBALANCE><OPENINGQTYNUM>%g</OPENINGQTYNUM><CLOSINGBALANCE>%s</CLOSINGBALANCE><CLOSINGQTYNUM>%g</CLOSINGQTYNUM><CLOSINGRATE>%g/%s</CLOSINGRATE><CLOSINGVALUE>%s</CLOSINGVALUE><GSTAPPLICABLE>&#4; Applicable</GSTAPPLICABLE>`,
			tally.EscapeXMLAttr(it.Name), tally.EscapeXMLText(it.Name), it.GUID, it.MasterID, it.AlterID,
			tally.EscapeXMLText(it.StockGroupName), tally.EscapeXMLText(it.BaseUnit), tally.EscapeXMLText(it.AdditionalUnit),
			it.UnitConversion, tally.EscapeXMLText(it.PartNo), it.OpeningQty, it.BaseUnit, it.OpeningQty,
			tally.EscapeXMLText(it.ClosingQtyDisplay), it.ClosingQty, it.ClosingRate, it.BaseUnit,
			envelopes.FormatPaise(it.ClosingValuePaise))
		if s.Profile == tally.SchemaPrime3Plus {
			if it.HSNCode != "" {
				fmt.Fprintf(&b, `<EFFECTIVEHSN>%s</EFFECTIVEHSN><HSNDETAILS.LIST><APPLICABLEFROM>20260401</APPLICABLEFROM><HSNCODE>%s</HSNCODE></HSNDETAILS.LIST>`, it.HSNCode, it.HSNCode)
			}
			fmt.Fprintf(&b, `<GSTDETAILS.LIST><APPLICABLEFROM>20260401</APPLICABLEFROM><TAXABILITY>%s</TAXABILITY><STATEWISEDETAILS.LIST><STATENAME>&#4; Any</STATENAME><RATEDETAILS.LIST><GSTRATEDUTYHEAD>Integrated Tax</GSTRATEDUTYHEAD><GSTRATE>%g</GSTRATE></RATEDETAILS.LIST></STATEWISEDETAILS.LIST></GSTDETAILS.LIST>`, it.GSTTaxability, it.GSTRate)
		} else {
			// ERP 9 embedded HSNCODE inside GSTDETAILS.LIST (and blank on item 2 to verify StockGroup fallback).
			fmt.Fprintf(&b, `<GSTDETAILS.LIST><APPLICABLEFROM>20260401</APPLICABLEFROM><HSNCODE>%s</HSNCODE><TAXABILITY>%s</TAXABILITY><STATEWISEDETAILS.LIST><STATENAME>&#4; Any</STATENAME><RATEDETAILS.LIST><GSTRATEDUTYHEAD>Integrated Tax</GSTRATEDUTYHEAD><GSTRATE>%g</GSTRATE></RATEDETAILS.LIST></STATEWISEDETAILS.LIST></GSTDETAILS.LIST>`, it.HSNCode, it.GSTTaxability, it.GSTRate)
		}
		for _, gb := range it.GodownBalances {
			fmt.Fprintf(&b, `<BATCHALLOCATIONS.LIST><GODOWNNAME>%s</GODOWNNAME><BATCHNAME>%s</BATCHNAME><CLOSINGBALANCE>%s</CLOSINGBALANCE><CLOSINGVALUE>%s</CLOSINGVALUE></BATCHALLOCATIONS.LIST>`,
				tally.EscapeXMLText(gb.GodownName), tally.EscapeXMLText(gb.BatchName), tally.EscapeXMLText(gb.ClosingQtyDisplay), envelopes.FormatPaise(gb.ClosingValuePaise))
		}
		b.WriteString(`</STOCKITEM>`)
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

func (s *Server) renderLedgersLocked(reqXML string) string {
	minA, maxA := parseAlterBounds(reqXML)
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	for _, l := range s.Ledgers {
		if !inAlterBounds(l.AlterID, minA, maxA) {
			continue
		}
		fmt.Fprintf(&b, `<LEDGER NAME="%s"><NAME>%s</NAME><GUID>%s</GUID><MASTERID>%d</MASTERID><ALTERID>%d</ALTERID><PARENT>%s</PARENT><OPENINGBALANCE>%s</OPENINGBALANCE><CLOSINGBALANCE>%s</CLOSINGBALANCE><ISBILLWISEON>%s</ISBILLWISEON><BILLCREDITPERIOD>%d Days</BILLCREDITPERIOD><LEDGERMOBILE>%s</LEDGERMOBILE><EMAIL>%s</EMAIL>`,
			tally.EscapeXMLAttr(l.Name), tally.EscapeXMLText(l.Name), l.GUID, l.MasterID, l.AlterID, tally.EscapeXMLText(l.ParentGroup),
			envelopes.FormatPaise(l.OpeningBalancePaise), envelopes.FormatPaise(l.ClosingBalancePaise), boolYN(l.IsBillWiseOn), l.CreditDays, l.Mobile, l.Email)
		if s.Profile == tally.SchemaPrime3Plus {
			fmt.Fprintf(&b, `<LEDMAILINGDETAILS.LIST><APPLICABLEFROM>20260401</APPLICABLEFROM><STATE>%s</STATE><PINCODE>%s</PINCODE></LEDMAILINGDETAILS.LIST><LEDGSTREGDETAILS.LIST><APPLICABLEFROM>20260401</APPLICABLEFROM><STATE>%s</STATE><GSTREGISTRATIONTYPE>%s</GSTREGISTRATIONTYPE><GSTIN>%s</GSTIN></LEDGSTREGDETAILS.LIST>`,
				tally.EscapeXMLText(l.StateName), l.Pincode, tally.EscapeXMLText(l.StateName), tally.EscapeXMLText(l.GSTRegType), l.GSTIN)
		} else {
			fmt.Fprintf(&b, `<LEDSTATENAME>%s</LEDSTATENAME><PINCODE>%s</PINCODE><GSTREGISTRATIONTYPE>%s</GSTREGISTRATIONTYPE><PARTYGSTIN>%s</PARTYGSTIN>`,
				tally.EscapeXMLText(l.StateName), l.Pincode, tally.EscapeXMLText(l.GSTRegType), l.GSTIN)
		}
		b.WriteString(`</LEDGER>`)
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

func (s *Server) renderVoucherDateCountsLocked(reqXML string) string {
	minA, maxA := parseAlterBounds(reqXML)
	from, to := parseDateBounds(reqXML)
	counts := make(map[string]int)
	for _, v := range s.Vouchers {
		if !inAlterBounds(v.AlterID, minA, maxA) {
			continue
		}
		if (from != "" && v.Date < from) || (to != "" && v.Date > to) {
			continue
		}
		counts[v.Date]++
	}
	dates := make([]string, 0, len(counts))
	for d := range counts {
		dates = append(dates, d)
	}
	sort.Strings(dates)
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	for _, d := range dates {
		fmt.Fprintf(&b, `<OBJECT><VCHDATE>%s</VCHDATE><VCHCOUNT>%d</VCHCOUNT></OBJECT>`, d, counts[d])
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

func (s *Server) renderVouchersLocked(reqXML string) string {
	minA, maxA := parseAlterBounds(reqXML)
	from, to := parseDateBounds(reqXML)
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	for _, v := range s.Vouchers {
		if !inAlterBounds(v.AlterID, minA, maxA) {
			continue
		}
		if (from != "" && v.Date < from) || (to != "" && v.Date > to) {
			continue
		}
		s.writeVoucherXMLLocked(&b, v)
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

func (s *Server) renderVoucherLookupLocked(reqXML string) string {
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	for _, v := range s.Vouchers {
		if (v.GUID != "" && strings.Contains(reqXML, `"`+v.GUID+`"`)) ||
			(v.RemoteID != "" && strings.Contains(reqXML, `"`+v.RemoteID+`"`)) {
			s.writeVoucherXMLLocked(&b, v)
		}
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

func (s *Server) renderMasterLookupLocked(reqXML string) string {
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	matchesName := func(name string) bool {
		return strings.Contains(reqXML, `"`+name+`"`) ||
			strings.Contains(reqXML, `"`+tally.EscapeXMLText(name)+`"`)
	}
	if strings.Contains(reqXML, "<TYPE>Ledger</TYPE>") {
		for _, l := range s.Ledgers {
			if matchesName(l.Name) {
				fmt.Fprintf(&b, `<LEDGER NAME="%s"><NAME>%s</NAME><GUID>%s</GUID><MASTERID>%d</MASTERID><ALTERID>%d</ALTERID><PARENT>%s</PARENT></LEDGER>`,
					tally.EscapeXMLAttr(l.Name), tally.EscapeXMLText(l.Name), l.GUID, l.MasterID, l.AlterID, tally.EscapeXMLText(l.ParentGroup))
			}
		}
	} else {
		for _, it := range s.StockItems {
			if matchesName(it.Name) {
				fmt.Fprintf(&b, `<STOCKITEM NAME="%s"><NAME>%s</NAME><GUID>%s</GUID><MASTERID>%d</MASTERID><ALTERID>%d</ALTERID><PARENT>%s</PARENT></STOCKITEM>`,
					tally.EscapeXMLAttr(it.Name), tally.EscapeXMLText(it.Name), it.GUID, it.MasterID, it.AlterID, tally.EscapeXMLText(it.StockGroupName))
			}
		}
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

func (s *Server) writeVoucherXMLLocked(b *strings.Builder, v StoredVoucher) {
	fmt.Fprintf(b, `<VOUCHER REMOTEID="%s" VCHTYPE="%s"><GUID>%s</GUID><MASTERID>%d</MASTERID><ALTERID>%d</ALTERID><REMOTEID>%s</REMOTEID><DATE>%s</DATE><EFFECTIVEDATE>%s</EFFECTIVEDATE><VOUCHERTYPENAME>%s</VOUCHERTYPENAME><VOUCHERTYPEPARENT>%s</VOUCHERTYPEPARENT><VOUCHERNUMBER>%s</VOUCHERNUMBER><PARTYLEDGERNAME>%s</PARTYLEDGERNAME><PARTYGSTIN>%s</PARTYGSTIN><PLACEOFSUPPLY>%s</PLACEOFSUPPLY><NARRATION>%s</NARRATION><ISINVOICE>%s</ISINVOICE><ISCANCELLED>%s</ISCANCELLED><ISOPTIONAL>%s</ISOPTIONAL>`,
		tally.EscapeXMLAttr(v.RemoteID), tally.EscapeXMLAttr(v.VoucherTypeName), v.GUID, v.MasterID, v.AlterID,
		tally.EscapeXMLText(v.RemoteID), v.Date, v.Date, tally.EscapeXMLText(v.VoucherTypeName),
		tally.EscapeXMLText(v.VoucherParent), tally.EscapeXMLText(v.VoucherNumber), tally.EscapeXMLText(v.PartyName),
		v.PartyGSTIN, tally.EscapeXMLText(v.PlaceOfSupply), tally.EscapeXMLText(v.Narration),
		boolYN(v.IsInvoice), boolYN(v.IsCancelled), boolYN(v.IsOptional))

	ledgerTag := "LEDGERENTRIES.LIST"
	if v.AccountingMode || !v.IsInvoice {
		ledgerTag = "ALLLEDGERENTRIES.LIST"
	}
	for _, le := range v.LedgerEntries {
		fmt.Fprintf(b, `<%s><LEDGERNAME>%s</LEDGERNAME><ISDEEMEDPOSITIVE>%s</ISDEEMEDPOSITIVE><ISPARTYLEDGER>%s</ISPARTYLEDGER><AMOUNT>%s</AMOUNT></%s>`,
			ledgerTag, tally.EscapeXMLText(le.LedgerName), boolYN(le.IsDebit), boolYN(le.IsPartyLedger), envelopes.FormatPaise(le.SignedPaise), ledgerTag)
	}
	for _, ln := range v.Lines {
		fmt.Fprintf(b, `<ALLINVENTORYENTRIES.LIST><STOCKITEMNAME>%s</STOCKITEMNAME><ISDEEMEDPOSITIVE>%s</ISDEEMEDPOSITIVE><ACTUALQTY>%g %s</ACTUALQTY><BILLEDQTY>%g %s</BILLEDQTY><RATE>%g/%s</RATE><DISCOUNT>%g</DISCOUNT><AMOUNT>%s</AMOUNT><GSTOVRDNHSNCODE>%s</GSTOVRDNHSNCODE><BATCHALLOCATIONS.LIST><GODOWNNAME>%s</GODOWNNAME><BATCHNAME>%s</BATCHNAME></BATCHALLOCATIONS.LIST><ACCOUNTINGALLOCATIONS.LIST><LEDGERNAME>%s</LEDGERNAME><ISDEEMEDPOSITIVE>%s</ISDEEMEDPOSITIVE><AMOUNT>%s</AMOUNT></ACCOUNTINGALLOCATIONS.LIST></ALLINVENTORYENTRIES.LIST>`,
			tally.EscapeXMLText(ln.StockItemName), boolYN(ln.IsDebit), ln.ActualQty, ln.Unit, ln.BilledQty, ln.Unit,
			ln.Rate, ln.Unit, ln.DiscountPct, envelopes.FormatPaise(ln.AmountPaise), ln.HSNCode,
			tally.EscapeXMLText(ln.GodownName), tally.EscapeXMLText(ln.BatchName),
			tally.EscapeXMLText(ln.AccountingLedgerName), boolYN(ln.IsDebit), envelopes.FormatPaise(ln.AmountPaise))
	}
	b.WriteString(`</VOUCHER>`)
}

func (s *Server) renderStockBalancesLocked() string {
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	for _, it := range s.StockItems {
		fmt.Fprintf(&b, `<STOCKITEM NAME="%s"><NAME>%s</NAME><GUID>%s</GUID><MASTERID>%d</MASTERID><CLOSINGBALANCE>%s</CLOSINGBALANCE><CLOSINGQTYNUM>%g</CLOSINGQTYNUM><CLOSINGRATE>%g/%s</CLOSINGRATE><CLOSINGVALUE>%s</CLOSINGVALUE>`,
			tally.EscapeXMLAttr(it.Name), tally.EscapeXMLText(it.Name), it.GUID, it.MasterID,
			tally.EscapeXMLText(it.ClosingQtyDisplay), it.ClosingQty, it.ClosingRate, it.BaseUnit, envelopes.FormatPaise(it.ClosingValuePaise))
		for _, gb := range it.GodownBalances {
			fmt.Fprintf(&b, `<BATCHALLOCATIONS.LIST><GODOWNNAME>%s</GODOWNNAME><BATCHNAME>%s</BATCHNAME><CLOSINGBALANCE>%s</CLOSINGBALANCE><CLOSINGVALUE>%s</CLOSINGVALUE></BATCHALLOCATIONS.LIST>`,
				tally.EscapeXMLText(gb.GodownName), tally.EscapeXMLText(gb.BatchName), tally.EscapeXMLText(gb.ClosingQtyDisplay), envelopes.FormatPaise(gb.ClosingValuePaise))
		}
		b.WriteString(`</STOCKITEM>`)
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

func (s *Server) renderLedgerBalancesLocked() string {
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	for _, l := range s.Ledgers {
		fmt.Fprintf(&b, `<LEDGER NAME="%s"><NAME>%s</NAME><GUID>%s</GUID><MASTERID>%d</MASTERID><PARENT>%s</PARENT><OPENINGBALANCE>%s</OPENINGBALANCE><CLOSINGBALANCE>%s</CLOSINGBALANCE></LEDGER>`,
			tally.EscapeXMLAttr(l.Name), tally.EscapeXMLText(l.Name), l.GUID, l.MasterID, tally.EscapeXMLText(l.ParentGroup),
			envelopes.FormatPaise(l.OpeningBalancePaise), envelopes.FormatPaise(l.ClosingBalancePaise))
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

func (s *Server) renderPendingBillsLocked() string {
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	for _, bl := range s.Bills {
		fmt.Fprintf(&b, `<BILL><NAME>%s</NAME><PARENT>%s</PARENT><PARTYNAME>%s</PARTYNAME><PARTYGROUP>%s</PARTYGROUP><PARTYGUID>%s</PARTYGUID><BILLDATE>%s</BILLDATE><BILLCREDITPERIOD>%d Days</BILLCREDITPERIOD><DUEDATE>%s</DUEDATE><OPENINGBALANCE>%s</OPENINGBALANCE><CLOSINGBALANCE>%s</CLOSINGBALANCE><ISADVANCE>%s</ISADVANCE></BILL>`,
			tally.EscapeXMLText(bl.BillName), tally.EscapeXMLText(bl.PartyName), tally.EscapeXMLText(bl.PartyName),
			tally.EscapeXMLText(bl.PartyGroup), bl.LedgerGUID, bl.BillDate, bl.CreditDays, bl.DueDate,
			envelopes.FormatPaise(bl.OpeningAmountPaise), envelopes.FormatPaise(bl.PendingAmountPaise), boolYN(bl.IsAdvance))
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

func (s *Server) renderVoucherGUIDIndexLocked() string {
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	for _, v := range s.Vouchers {
		fmt.Fprintf(&b, `<VOUCHER><GUID>%s</GUID><MASTERID>%d</MASTERID><ALTERID>%d</ALTERID><DATE>%s</DATE><VOUCHERNUMBER>%s</VOUCHERNUMBER></VOUCHER>`,
			v.GUID, v.MasterID, v.AlterID, v.Date, tally.EscapeXMLText(v.VoucherNumber))
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

func (s *Server) renderMasterGUIDIndexLocked(reqXML string) string {
	var b strings.Builder
	b.WriteString(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>`)
	if strings.Contains(reqXML, "<TYPE>StockItem</TYPE>") {
		for _, it := range s.StockItems {
			fmt.Fprintf(&b, `<STOCKITEM><GUID>%s</GUID><MASTERID>%d</MASTERID><ALTERID>%d</ALTERID><NAME>%s</NAME></STOCKITEM>`,
				it.GUID, it.MasterID, it.AlterID, tally.EscapeXMLText(it.Name))
		}
	} else {
		for _, l := range s.Ledgers {
			fmt.Fprintf(&b, `<LEDGER><GUID>%s</GUID><MASTERID>%d</MASTERID><ALTERID>%d</ALTERID><NAME>%s</NAME></LEDGER>`,
				l.GUID, l.MasterID, l.AlterID, tally.EscapeXMLText(l.Name))
		}
	}
	b.WriteString(`</COLLECTION></DATA></BODY></ENVELOPE>`)
	return b.String()
}

// Authentic TallyPrime P&L asymmetry: DSPACCNAME + PLAMT (with BSMAINAMT inside PLAMT & empty PLSUBAMT).
func (s *Server) renderProfitAndLossLocked() string {
	return `<ENVELOPE>
  <DSPACCNAME><DSPDISPNAME>Sales Accounts</DSPDISPNAME></DSPACCNAME>
  <PLAMT><PLSUBAMT/><BSMAINAMT>4520000.00</BSMAINAMT></PLAMT>
  <DSPACCNAME><DSPDISPNAME>Purchase Accounts</DSPDISPNAME></DSPACCNAME>
  <PLAMT><PLSUBAMT>-3100000.00</PLSUBAMT><BSMAINAMT/></PLAMT>
  <DSPACCNAME><DSPDISPNAME>Indirect Expenses</DSPDISPNAME></DSPACCNAME>
  <PLAMT><PLSUBAMT>0.00</PLSUBAMT><BSMAINAMT>-420000.00</BSMAINAMT></PLAMT>
  <DSPACCNAME><DSPDISPNAME>Nett Profit</DSPDISPNAME></DSPACCNAME>
  <PLAMT><PLSUBAMT/><BSMAINAMT>1000000.00</BSMAINAMT></PLAMT>
</ENVELOPE>`
}

// Authentic TallyPrime Balance Sheet asymmetry: BSNAME wrapping DSPACCNAME + BSAMT (BSSUBAMT / BSMAINAMT).
func (s *Server) renderBalanceSheetLocked() string {
	return `<ENVELOPE>
  <BSNAME><DSPACCNAME><DSPDISPNAME>Capital Account</DSPDISPNAME></DSPACCNAME></BSNAME>
  <BSAMT><BSSUBAMT/><BSMAINAMT>1000000.00</BSMAINAMT></BSAMT>
  <BSNAME><DSPACCNAME><DSPDISPNAME>Current Liabilities</DSPDISPNAME></DSPACCNAME></BSNAME>
  <BSAMT><BSSUBAMT>59000.00</BSSUBAMT><BSMAINAMT>59000.00</BSMAINAMT></BSAMT>
  <BSNAME><DSPACCNAME><DSPDISPNAME>Current Assets</DSPDISPNAME></DSPACCNAME></BSNAME>
  <BSAMT><BSSUBAMT/><BSMAINAMT>-1059000.00</BSMAINAMT></BSAMT>
</ENVELOPE>`
}

func (s *Server) renderTrialBalanceLocked() string {
	return fmt.Sprintf(`<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>
  <LEDGER NAME="Capital Account"><NAME>Capital Account</NAME><GUID>led-cap</GUID><PARENT>Capital Account</PARENT><COMPANYGUID>%s</COMPANYGUID><TBALOPENING>100000.00</TBALOPENING><DEBITTOTALS>0.00</DEBITTOTALS><CREDITTOTALS>0.00</CREDITTOTALS><TBALCLOSING>100000.00</TBALCLOSING></LEDGER>
  <LEDGER NAME="Cash"><NAME>Cash</NAME><GUID>led-cash</GUID><PARENT>Cash-in-Hand</PARENT><COMPANYGUID>%s</COMPANYGUID><TBALOPENING>-100000.00</TBALOPENING><DEBITTOTALS>-50000.00</DEBITTOTALS><CREDITTOTALS>20000.00</CREDITTOTALS><TBALCLOSING>-130000.00</TBALCLOSING></LEDGER>
  <LEDGER NAME="Sales GST 18%%"><NAME>Sales GST 18%%</NAME><GUID>led-sales-18</GUID><PARENT>Sales Accounts</PARENT><COMPANYGUID>%s</COMPANYGUID><TBALOPENING>0.00</TBALOPENING><DEBITTOTALS>0.00</DEBITTOTALS><CREDITTOTALS>30000.00</CREDITTOTALS><TBALCLOSING>30000.00</TBALCLOSING></LEDGER>
</COLLECTION></DATA></BODY></ENVELOPE>`, s.Company.GUID, s.Company.GUID, s.Company.GUID)
}

func (s *Server) renderStockSummaryLocked() string {
	return `<ENVELOPE>
  <DSPACCNAME><DSPDISPNAME>Door Hardware</DSPDISPNAME></DSPACCNAME>
  <DSPSTKINFO><DSPSTKCL><DSPCLQTY>190 Pcs</DSPCLQTY><DSPCLRATE>397.37</DSPCLRATE><DSPCLAMTA>75500.00</DSPCLAMTA></DSPSTKCL></DSPSTKINFO>
</ENVELOPE>`
}

func (s *Server) renderReorderStatusLocked() string {
	return `<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>
  <STOCKITEM NAME="Mortise Handle Set Matte Black"><NAME>Mortise Handle Set Matte Black</NAME><GUID>si-handle-1</GUID><PARENT>Door Hardware</PARENT><BASEUNITS>Set</BASEUNITS><CLOSINGBALANCE>40 Set</CLOSINGBALANCE><CLOSINGQTYNUM>40</CLOSINGQTYNUM><REORDERVALUE>60 Set</REORDERVALUE><MINIMUMORDERBASE>25 Set</MINIMUMORDERBASE></STOCKITEM>
</COLLECTION></DATA></BODY></ENVELOPE>`
}

func (s *Server) renderCostCentresLocked() string {
	return `<ENVELOPE><HEADER><STATUS>1</STATUS></HEADER><BODY><DATA><COLLECTION>
  <COSTCENTRE NAME="Showroom Counter"><NAME>Showroom Counter</NAME><GUID>cc-1</GUID><PARENT>&#4; Primary</PARENT><OPENINGBALANCE>0.00</OPENINGBALANCE><CLOSINGBALANCE>150000.00</CLOSINGBALANCE></COSTCENTRE>
</COLLECTION></DATA></BODY></ENVELOPE>`
}

func (s *Server) renderNativeBillsReportLocked() string {
	return `<ENVELOPE>
  <BILLFIXED><BILLDATE>10-Jun-2026</BILLDATE><BILLREF>INV/26-27/0001</BILLREF><BILLPARTY>Apex Interior Works</BILLPARTY></BILLFIXED>
  <BILLCL>-6188.00</BILLCL>
  <BILLDUE>25-Jun-2026</BILLDUE>
  <BILLOVERDUE>5</BILLOVERDUE>
</ENVELOPE>`
}

func (s *Server) writeEncoded(w http.ResponseWriter, enc WireEncoding, body string) {
	var out []byte
	switch enc {
	case EncodingUTF16LEBOM:
		w.Header().Set("Content-Type", "text/xml; charset=utf-16")
		out = tally.EncodeUTF16LEBOM(body)
	case EncodingUTF16BEBOM:
		w.Header().Set("Content-Type", "text/xml; charset=utf-16")
		u16 := utf16.Encode([]rune(body))
		out = make([]byte, 2+len(u16)*2)
		out[0], out[1] = 0xFE, 0xFF
		for i, c := range u16 {
			binary.BigEndian.PutUint16(out[2+i*2:], c)
		}
	case EncodingBOMless16LE:
		w.Header().Set("Content-Type", "text/xml")
		full := tally.EncodeUTF16LEBOM(body)
		out = full[2:]
	case EncodingUTF8BOM:
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		out = append([]byte{0xEF, 0xBB, 0xBF}, []byte(body)...)
	default:
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		out = []byte(body)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func parseAlterBounds(reqXML string) (minA, maxA int64) {
	// Envelopes emit XML-escaped "$AlterId &gt; N" and "$AlterId &lt;= M"; unescape first
	// so both real escaped envelopes and raw TDL expressions parse accurately.
	unescaped := html.UnescapeString(reqXML)
	// Parse "($AlterId > 10) AND ($AlterId <= 200)" or "$AlterId > 10"
	if idx := strings.Index(unescaped, "$AlterId > "); idx >= 0 {
		minA = extractIntAfter(unescaped[idx+len("$AlterId > "):])
	}
	if idx := strings.Index(unescaped, "$AlterId <= "); idx >= 0 {
		maxA = extractIntAfter(unescaped[idx+len("$AlterId <= "):])
	}
	return minA, maxA
}

func parseDateBounds(reqXML string) (from, to string) {
	from = extractTagValue(reqXML, "SVFROMDATE")
	to = extractTagValue(reqXML, "SVTODATE")
	return from, to
}

func extractTagValue(xmlStr, tag string) string {
	start := strings.Index(xmlStr, "<"+tag)
	if start < 0 {
		return ""
	}
	gt := strings.IndexByte(xmlStr[start:], '>')
	if gt < 0 {
		return ""
	}
	valStart := start + gt + 1
	end := strings.Index(xmlStr[valStart:], "</"+tag+">")
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(xmlStr[valStart : valStart+end])
}

func extractIntAfter(s string) int64 {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0
	}
	v, _ := strconv.ParseInt(s[:i], 10, 64)
	return v
}

func inAlterBounds(alterID, minA, maxA int64) bool {
	if alterID <= minA {
		return false
	}
	if maxA > 0 && alterID > maxA {
		return false
	}
	return true
}

func boolYN(v bool) string {
	if v {
		return "Yes"
	}
	return "No"
}
