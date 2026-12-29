package envelopes_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
)

func TestReadEnvelopesExplicitFetchAndVersionAdaptation(t *testing.T) {
	coXML := envelopes.CompanyDiscovery()
	if strings.Contains(coXML, "FETCH *") || strings.Contains(coXML, "<FETCH>*</FETCH>") {
		t.Fatalf("CompanyDiscovery must NEVER use FETCH *")
	}
	if !strings.Contains(coXML, "AltMstId") || !strings.Contains(coXML, "AltVchId") || !strings.Contains(coXML, "Directory") {
		t.Fatalf("CompanyDiscovery missing required explicit FETCH fields")
	}

	vtXML := envelopes.VoucherTypes("Demo Co", 0, 100)
	if !strings.Contains(vtXML, "VOUCHERNUMBERSERIES.*") {
		t.Fatalf("VoucherTypes must fetch VOUCHERNUMBERSERIES.*")
	}

	primeSI, err := envelopes.StockItems("Demo Co", "20260401", "20270331", 0, 100, tally.SchemaPrime3Plus)
	if err != nil {
		t.Fatalf("StockItems prime failed: %v", err)
	}
	if !strings.Contains(primeSI, "$$GetHSNCode:$Name") || !strings.Contains(primeSI, "HSNDetails") {
		t.Fatalf("TallyPrime 3.0+ StockItems should include $$GetHSNCode and HSNDetails")
	}

	erp9SI, err := envelopes.StockItems("Demo Co", "20260401", "20270331", 0, 100, tally.SchemaLegacyERP9)
	if err != nil {
		t.Fatalf("StockItems erp9 failed: %v", err)
	}
	if strings.Contains(erp9SI, "$$GetHSNCode") || strings.Contains(erp9SI, "HSNDetails") {
		t.Fatalf("Tally.ERP 9 StockItems must omit $$GetHSNCode and HSNDetails")
	}

	// All 13 allowlisted Financial/Inventory reports build cleanly; unknown report rejected.
	if len(envelopes.AllReportTypes) != 13 {
		t.Fatalf("expected 13 allowlisted report types, got %d", len(envelopes.AllReportTypes))
	}
	for _, rt := range envelopes.AllReportTypes {
		xmlStr, err := envelopes.ReportEnvelope(rt, "Demo Co", "20260401", "20270331")
		if err != nil || !strings.Contains(xmlStr, "<ENVELOPE>") {
			t.Fatalf("ReportEnvelope(%s) failed: %v", rt, err)
		}
	}
	if _, err := envelopes.ReportEnvelope("arbitrary_report", "Demo Co", "20260401", "20270331"); err == nil {
		t.Fatalf("expected unknown report type to be rejected")
	}
}

func TestAll14VoucherBuildersAndAntiCorruptionValidators(t *testing.T) {
	if len(envelopes.AllVoucherEntityTypes) != 14 {
		t.Fatalf("expected 14 Livekeeping voucher types, got %d", len(envelopes.AllVoucherEntityTypes))
	}

	sampleReqs := []envelopes.VoucherWriteRequest{
		{
			CompanyName: "Demo Co", CompanyStateCode: "08", EntityType: envelopes.VoucherSalesInvoice,
			RemoteID: "ot-1-sinv-01", Date: "20260615", VoucherNumber: "INV/001", IsOptional: true,
			PartyLedgerName: "Buyer A", PartyGSTIN: "08AABCS1429B1ZU", PlaceOfSupply: "Rajasthan",
			LedgerEntries: []envelopes.VoucherLedgerLeg{
				{LedgerName: "Buyer A", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -1118800, BillAllocations: []envelopes.BillAllocationInput{{Name: "INV/001", BillType: "New Ref", BillCreditPeriod: "15 Days", AmountPaise: -1118800}}},
				{LedgerName: "Output CGST 9%", IsDeemedPositive: false, TaxComponent: "cgst", AmountPaise: 85329},
				{LedgerName: "Output SGST 9%", IsDeemedPositive: false, TaxComponent: "sgst", AmountPaise: 85329},
				{LedgerName: "Round Off", IsDeemedPositive: false, TaxComponent: "round_off", AmountPaise: 42},
			},
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Handle Set", IsDeemedPositive: false, Rate: "998.00/Set", DiscountPct: "5", ActualQty: "10 Set", BilledQty: "10 Set", HSNOverride: "83024110", AccountingLedgerName: "Sales GST 18%", AmountPaise: 948100, Batches: []envelopes.VoucherBatchInput{{GodownName: "Main Location", BatchName: "Primary Batch", ActualQty: "10 Set", BilledQty: "10 Set", AmountPaise: 948100}}},
			},
		},
		{
			CompanyName: "Demo Co", EntityType: envelopes.VoucherQuotation,
			RemoteID: "ot-1-qtn-01", Date: "20260615", IsOptional: false, // Must be FORCED to Yes!
			PartyLedgerName: "Buyer A",
			LedgerEntries: []envelopes.VoucherLedgerLeg{
				{LedgerName: "Buyer A", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -1000000},
			},
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Handle Set", IsDeemedPositive: false, Rate: "1000.00/Set", ActualQty: "10 Set", BilledQty: "10 Set", AccountingLedgerName: "Sales GST 18%", AmountPaise: 1000000, Batches: []envelopes.VoucherBatchInput{{OrderNo: "QTN/001", OrderDueDate: "20260630", ActualQty: "10 Set", BilledQty: "10 Set", AmountPaise: 1000000}}},
			},
		},
		{
			CompanyName: "Demo Co", EntityType: envelopes.VoucherSalesOrder,
			RemoteID: "ot-1-so-01", Date: "20260615", PartyLedgerName: "Buyer A",
			LedgerEntries:    []envelopes.VoucherLedgerLeg{{LedgerName: "Buyer A", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -1000000}},
			InventoryEntries: []envelopes.VoucherInventoryLine{{StockItemName: "Handle Set", IsDeemedPositive: false, ActualQty: "10 Set", BilledQty: "10 Set", AccountingLedgerName: "Sales GST 18%", AmountPaise: 1000000, Batches: []envelopes.VoucherBatchInput{{OrderNo: "SO/001", OrderDueDate: "20260630", AmountPaise: 1000000}}}},
		},
		{
			CompanyName: "Demo Co", EntityType: envelopes.VoucherDeliveryNote,
			RemoteID: "ot-1-dn-01", Date: "20260615", PartyLedgerName: "Buyer A",
			LedgerEntries:    []envelopes.VoucherLedgerLeg{{LedgerName: "Buyer A", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -1000000}},
			InventoryEntries: []envelopes.VoucherInventoryLine{{StockItemName: "Handle Set", IsDeemedPositive: false, ActualQty: "10 Set", BilledQty: "10 Set", AccountingLedgerName: "Sales GST 18%", AmountPaise: 1000000, Batches: []envelopes.VoucherBatchInput{{TrackingNumber: "TRK-01", AmountPaise: 1000000}}}},
		},
		{
			CompanyName: "Demo Co", CompanyStateCode: "08", EntityType: envelopes.VoucherCreditNote,
			RemoteID: "ot-1-cn-01", Date: "20260622", PartyLedgerName: "Buyer A", PartyStateCode: "08",
			OrigVoucherNo: "INV/001", OrigVoucherDate: "20260615", GSTReasonForNote: "01-Sales Return",
			LedgerEntries: []envelopes.VoucherLedgerLeg{
				{LedgerName: "Buyer A", IsDeemedPositive: false, IsPartyLedger: true, AmountPaise: 224200, BillAllocations: []envelopes.BillAllocationInput{{Name: "INV/001", BillType: "Agst Ref", AmountPaise: 224200}}},
				{LedgerName: "Output CGST 9%", IsDeemedPositive: true, TaxComponent: "cgst", AmountPaise: -17100},
				{LedgerName: "Output SGST 9%", IsDeemedPositive: true, TaxComponent: "sgst", AmountPaise: -17100},
			},
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Handle Set", IsDeemedPositive: true, ActualQty: "2 Set", BilledQty: "2 Set", AccountingLedgerName: "Sales GST 18%", AmountPaise: -190000},
			},
		},
		{
			CompanyName: "Demo Co", EntityType: envelopes.VoucherReceipt,
			RemoteID: "ot-1-rcpt-01", Date: "20260620", PartyLedgerName: "Buyer A",
			LedgerEntries: []envelopes.VoucherLedgerLeg{
				{LedgerName: "Buyer A", IsDeemedPositive: false, IsPartyLedger: true, AmountPaise: 1500000, BillAllocations: []envelopes.BillAllocationInput{
					{Name: "INV/001", BillType: "Agst Ref", AmountPaise: 1118800},
					{Name: "ADV-01", BillType: "Advance", AmountPaise: 381200},
				}},
				{LedgerName: "Primary Bank", IsDeemedPositive: true, AmountPaise: -1500000, BankAllocations: []envelopes.BankAllocationInput{
					{Date: "20260620", TransactionType: "e-Fund Transfer", TransferMode: "UPI", InstrumentNumber: "UTR123456", AmountPaise: -1500000},
				}},
			},
		},
		{
			CompanyName: "Demo Co", CompanyStateCode: "08", EntityType: envelopes.VoucherPurchase,
			RemoteID: "ot-1-purc-01", Date: "20260616", PartyLedgerName: "Supplier B", PartyStateCode: "27",
			LedgerEntries: []envelopes.VoucherLedgerLeg{
				{LedgerName: "Supplier B", IsDeemedPositive: false, IsPartyLedger: true, AmountPaise: 5900000},
				{LedgerName: "Input IGST 18%", IsDeemedPositive: true, TaxComponent: "igst", AmountPaise: -900000},
			},
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Hinge 110deg", IsDeemedPositive: true, ActualQty: "200 Pcs", BilledQty: "200 Pcs", AccountingLedgerName: "Purchase IGST 18%", AmountPaise: -5000000},
			},
		},
		{
			CompanyName: "Demo Co", EntityType: envelopes.VoucherPurchaseOrder,
			RemoteID: "ot-1-po-01", Date: "20260616", PartyLedgerName: "Supplier B",
			LedgerEntries:    []envelopes.VoucherLedgerLeg{{LedgerName: "Supplier B", IsDeemedPositive: false, IsPartyLedger: true, AmountPaise: 5000000}},
			InventoryEntries: []envelopes.VoucherInventoryLine{{StockItemName: "Hinge 110deg", IsDeemedPositive: true, ActualQty: "200 Pcs", BilledQty: "200 Pcs", AccountingLedgerName: "Purchase IGST 18%", AmountPaise: -5000000, Batches: []envelopes.VoucherBatchInput{{OrderNo: "PO/001", OrderDueDate: "20260630", AmountPaise: -5000000}}}},
		},
		{
			CompanyName: "Demo Co", EntityType: envelopes.VoucherReceiptNote,
			RemoteID: "ot-1-rn-01", Date: "20260616", PartyLedgerName: "Supplier B",
			LedgerEntries:    []envelopes.VoucherLedgerLeg{{LedgerName: "Supplier B", IsDeemedPositive: false, IsPartyLedger: true, AmountPaise: 5000000}},
			InventoryEntries: []envelopes.VoucherInventoryLine{{StockItemName: "Hinge 110deg", IsDeemedPositive: true, ActualQty: "200 Pcs", BilledQty: "200 Pcs", AccountingLedgerName: "Purchase IGST 18%", AmountPaise: -5000000, Batches: []envelopes.VoucherBatchInput{{TrackingNumber: "GRN-01", AmountPaise: -5000000}}}},
		},
		{
			CompanyName: "Demo Co", CompanyStateCode: "08", EntityType: envelopes.VoucherDebitNote,
			RemoteID: "ot-1-dbn-01", Date: "20260623", PartyLedgerName: "Supplier B", PartyStateCode: "27",
			OrigVoucherNo: "SUP-7741", OrigVoucherDate: "20260614", GSTReasonForNote: "01-Sales Return",
			LedgerEntries: []envelopes.VoucherLedgerLeg{
				{LedgerName: "Supplier B", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -590000},
				{LedgerName: "Input IGST 18%", IsDeemedPositive: false, TaxComponent: "igst", AmountPaise: 90000},
			},
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Hinge 110deg", IsDeemedPositive: false, ActualQty: "20 Pcs", BilledQty: "20 Pcs", AccountingLedgerName: "Purchase IGST 18%", AmountPaise: 500000},
			},
		},
		{
			CompanyName: "Demo Co", EntityType: envelopes.VoucherPayment,
			RemoteID: "ot-1-paym-01", Date: "20260621", PartyLedgerName: "Supplier B",
			LedgerEntries: []envelopes.VoucherLedgerLeg{
				{LedgerName: "Supplier B", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -5900000},
				{LedgerName: "Primary Bank", IsDeemedPositive: false, AmountPaise: 5900000, BankAllocations: []envelopes.BankAllocationInput{
					{Date: "20260621", TransactionType: "Inter Bank Transfer", TransferMode: "NEFT", InstrumentNumber: "NEFT9911", AmountPaise: 5900000},
				}},
			},
		},
		{
			CompanyName: "Demo Co", EntityType: envelopes.VoucherContra,
			RemoteID: "ot-1-cntr-01", Date: "20260624",
			LedgerEntries: []envelopes.VoucherLedgerLeg{
				{LedgerName: "Cash", IsDeemedPositive: false, AmountPaise: 2500000},
				{LedgerName: "Primary Bank", IsDeemedPositive: true, AmountPaise: -2500000},
			},
		},
		{
			CompanyName: "Demo Co", EntityType: envelopes.VoucherJournal,
			RemoteID: "ot-1-jrnl-01", Date: "20260624",
			LedgerEntries: []envelopes.VoucherLedgerLeg{
				{LedgerName: "Discount Allowed", IsDeemedPositive: true, AmountPaise: -50000},
				{LedgerName: "Buyer A", IsDeemedPositive: false, AmountPaise: 50000},
			},
		},
		{
			CompanyName: "Demo Co", EntityType: envelopes.VoucherStockJournal,
			RemoteID: "ot-1-sj-01", Date: "20260624",
			InventoryEntries: []envelopes.VoucherInventoryLine{
				{StockItemName: "Handle Set", Direction: "out", IsDeemedPositive: false, ActualQty: "5 Set", BilledQty: "5 Set", AmountPaise: 475000, Batches: []envelopes.VoucherBatchInput{{GodownName: "North Warehouse", AmountPaise: 475000}}},
				{StockItemName: "Handle Set", Direction: "in", IsDeemedPositive: true, ActualQty: "5 Set", BilledQty: "5 Set", AmountPaise: -475000, Batches: []envelopes.VoucherBatchInput{{GodownName: "Main Location", AmountPaise: -475000}}},
			},
		},
	}

	seen := make(map[envelopes.VoucherEntityType]bool)
	for _, req := range sampleReqs {
		seen[req.EntityType] = true
		xmlStr, err := envelopes.BuildVoucherCreateEnvelope(req)
		if err != nil {
			t.Fatalf("BuildVoucherCreateEnvelope(%s) failed: %v", req.EntityType, err)
		}
		if !strings.Contains(xmlStr, `ACTION="Create"`) {
			t.Fatalf("%s missing ACTION=Create", req.EntityType)
		}
		if req.EntityType == envelopes.VoucherQuotation && !strings.Contains(xmlStr, "<ISOPTIONAL>Yes</ISOPTIONAL>") {
			t.Fatalf("quotation MUST force ISOPTIONAL=Yes")
		}
		if req.EntityType == envelopes.VoucherStockJournal {
			if !strings.Contains(xmlStr, "<INVENTORYENTRIESOUT.LIST>") || !strings.Contains(xmlStr, "<INVENTORYENTRIESIN.LIST>") {
				t.Fatalf("stock_journal missing IN/OUT lists")
			}
		}
	}
	if len(seen) != 14 {
		t.Fatalf("expected all 14 voucher types tested, got %d", len(seen))
	}

	// Hard-disallow ACTION="Delete".
	delReq := sampleReqs[0]
	delReq.Action = "Delete"
	if _, err := envelopes.BuildVoucherCreateEnvelope(delReq); !errors.Is(err, tally.ErrDeleteActionForbidden) {
		t.Fatalf("expected ErrDeleteActionForbidden, got %v", err)
	}

	// Reject unbalanced paise.
	unbal := sampleReqs[12]
	unbal.LedgerEntries = []envelopes.VoucherLedgerLeg{
		{LedgerName: "Discount Allowed", IsDeemedPositive: true, AmountPaise: -50000},
		{LedgerName: "Buyer A", IsDeemedPositive: false, AmountPaise: 49999},
	}
	if _, err := envelopes.BuildVoucherCreateEnvelope(unbal); err == nil {
		t.Fatalf("expected unbalanced Dr/Cr voucher to fail")
	}

	// Reject inverted sign polarity.
	invPol := sampleReqs[12]
	invPol.LedgerEntries = []envelopes.VoucherLedgerLeg{
		{LedgerName: "Discount Allowed", IsDeemedPositive: true, AmountPaise: 50000},
		{LedgerName: "Buyer A", IsDeemedPositive: false, AmountPaise: -50000},
	}
	if _, err := envelopes.BuildVoucherCreateEnvelope(invPol); err == nil {
		t.Fatalf("expected inverted polarity to fail")
	}

	// Reject intra-state IGST and inter-state CGST+SGST.
	intraIGST := sampleReqs[0]
	intraIGST.LedgerEntries = []envelopes.VoucherLedgerLeg{
		{LedgerName: "Buyer A", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -1118800},
		{LedgerName: "Output IGST 18%", IsDeemedPositive: false, TaxComponent: "igst", AmountPaise: 170658},
		{LedgerName: "Round Off", IsDeemedPositive: false, TaxComponent: "round_off", AmountPaise: 42},
	}
	if _, err := envelopes.BuildVoucherCreateEnvelope(intraIGST); err == nil {
		t.Fatalf("expected intra-state (08->08) IGST to be rejected")
	}

	interCGST := sampleReqs[0]
	interCGST.PartyGSTIN = ""
	interCGST.PartyStateCode = "07"
	if _, err := envelopes.BuildVoucherCreateEnvelope(interCGST); err == nil {
		t.Fatalf("expected inter-state (08->07) CGST+SGST to be rejected")
	}

	// Reject invalid GSTIN Mod-36 checksum.
	badGSTIN := sampleReqs[0]
	badGSTIN.PartyGSTIN = "08AABCS1429B1Z0"
	if _, err := envelopes.BuildVoucherCreateEnvelope(badGSTIN); err == nil {
		t.Fatalf("expected invalid GSTIN checksum to fail")
	}

	// Reject Round Off > 100 paise unless overridden.
	bigRound := sampleReqs[0]
	bigRound.LedgerEntries = []envelopes.VoucherLedgerLeg{
		{LedgerName: "Buyer A", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -1119000},
		{LedgerName: "Output CGST 9%", IsDeemedPositive: false, TaxComponent: "cgst", AmountPaise: 85329},
		{LedgerName: "Output SGST 9%", IsDeemedPositive: false, TaxComponent: "sgst", AmountPaise: 85329},
		{LedgerName: "Round Off", IsDeemedPositive: false, TaxComponent: "round_off", AmountPaise: 242},
	}
	if _, err := envelopes.BuildVoucherCreateEnvelope(bigRound); err == nil {
		t.Fatalf("expected round_off > 100 paise to fail without override")
	}
}

func TestMastersAndSafeCancelBuilders(t *testing.T) {
	// StockItem Prime 3.0+: GSTDETAILS.LIST MUST appear strictly BEFORE HSNDETAILS.LIST, preserving &#4; SysNames!
	primeItemXML, err := envelopes.BuildStockItemCreateEnvelope(envelopes.StockItemWriteRequest{
		CompanyName: "Demo Co", RemoteID: "ot-si-1", Name: "Handle Set", Parent: "Door Hardware",
		BaseUnits: "Set", PartNo: "SKU-01", ApplicableFrom: "20260401",
		GSTApplicable: true, IGSTRate: 18, HSNCode: "83024110", Profile: tally.SchemaPrime3Plus,
	})
	if err != nil {
		t.Fatalf("BuildStockItemCreateEnvelope(Prime3+) failed: %v", err)
	}
	gstIdx := strings.Index(primeItemXML, "<GSTDETAILS.LIST>")
	hsnIdx := strings.Index(primeItemXML, "<HSNDETAILS.LIST>")
	if gstIdx < 0 || hsnIdx < 0 || gstIdx >= hsnIdx {
		t.Fatalf("expected GSTDETAILS.LIST strictly before HSNDETAILS.LIST on TallyPrime 3.0+")
	}
	if !strings.Contains(primeItemXML, "&#4; Applicable") || !strings.Contains(primeItemXML, "&#4; Any") {
		t.Fatalf("expected outbound &#4; SysName prefixes in StockItem XML")
	}

	// StockItem ERP 9: HSNCODE embedded inside GSTDETAILS.LIST and NO HSNDETAILS.LIST!
	erpItemXML, err := envelopes.BuildStockItemCreateEnvelope(envelopes.StockItemWriteRequest{
		CompanyName: "Demo Co", RemoteID: "ot-si-2", Name: "Handle Set", Parent: "Door Hardware",
		BaseUnits: "Set", ApplicableFrom: "20260401",
		GSTApplicable: true, IGSTRate: 18, HSNCode: "83024110", Profile: tally.SchemaLegacyERP9,
	})
	if err != nil {
		t.Fatalf("BuildStockItemCreateEnvelope(ERP9) failed: %v", err)
	}
	if strings.Contains(erpItemXML, "<HSNDETAILS.LIST>") || !strings.Contains(erpItemXML, "<HSNCODE>83024110</HSNCODE>") {
		t.Fatalf("expected ERP 9 embedded HSNCODE without HSNDETAILS.LIST")
	}

	// Ledger Prime 3.0+ vs ERP 9.
	primeLedXML, err := envelopes.BuildLedgerCreateEnvelope(envelopes.LedgerWriteRequest{
		CompanyName: "Demo Co", RemoteID: "ot-led-1", Name: "Buyer A", Parent: "Sundry Debtors",
		ApplicableFrom: "20260401", State: "Rajasthan", GSTRegistrationType: "Regular", GSTIN: "08AABCS1429B1ZU",
		Profile: tally.SchemaPrime3Plus,
	})
	if err != nil || !strings.Contains(primeLedXML, "<LEDGSTREGDETAILS.LIST>") {
		t.Fatalf("expected TallyPrime 3.0+ LEDGSTREGDETAILS.LIST, err=%v", err)
	}
	erpLedXML, err := envelopes.BuildLedgerCreateEnvelope(envelopes.LedgerWriteRequest{
		CompanyName: "Demo Co", RemoteID: "ot-led-2", Name: "Buyer A", Parent: "Sundry Debtors",
		State: "Rajasthan", GSTRegistrationType: "Regular", GSTIN: "08AABCS1429B1ZU",
		Profile: tally.SchemaLegacyERP9,
	})
	if err != nil || strings.Contains(erpLedXML, "<LEDGSTREGDETAILS.LIST>") || !strings.Contains(erpLedXML, "<PARTYGSTIN>08AABCS1429B1ZU</PARTYGSTIN>") {
		t.Fatalf("expected ERP 9 flat PARTYGSTIN, err=%v", err)
	}

	// Safe Cancel: refuses minimal stub, transforms full body cleanly to ACTION="Cancel".
	if _, err := envelopes.BuildVoucherCancelEnvelope(`<VOUCHER REMOTEID="x" ACTION="Create"><GUID>x</GUID><DATE>20260615</DATE><VOUCHERTYPENAME>Sales</VOUCHERTYPENAME></VOUCHER>`, ""); err == nil {
		t.Fatalf("expected minimal stub cancel envelope to be rejected")
	}
	fullVch, err := envelopes.BuildVoucherCreateEnvelope(envelopes.VoucherWriteRequest{
		CompanyName: "Demo Co", EntityType: envelopes.VoucherJournal, RemoteID: "ot-j-1", Date: "20260615",
		LedgerEntries: []envelopes.VoucherLedgerLeg{
			{LedgerName: "A", IsDeemedPositive: true, AmountPaise: -10000},
			{LedgerName: "B", IsDeemedPositive: false, AmountPaise: 10000},
		},
	})
	if err != nil {
		t.Fatalf("create journal failed: %v", err)
	}
	cancelXML, err := envelopes.BuildVoucherCancelEnvelope(fullVch, "Cancelled due to qty revision")
	if err != nil {
		t.Fatalf("BuildVoucherCancelEnvelope failed: %v", err)
	}
	if !strings.Contains(cancelXML, `ACTION="Cancel"`) || strings.Contains(cancelXML, `ACTION="Create"`) || !strings.Contains(cancelXML, "Cancelled due to qty revision") {
		t.Fatalf("unexpected cancel XML: %s", cancelXML)
	}
}

func TestVoucherSalesInvoiceViewMasterAlterAndStockJournalIsInward(t *testing.T) {
	// 1. VoucherSales ("sales") with InventoryEntries MUST emit Invoice Voucher View + ISINVOICE=Yes!
	salesXML, err := envelopes.BuildVoucherCreateEnvelope(envelopes.VoucherWriteRequest{
		CompanyName:      "Demo Co",
		CompanyStateCode: "08",
		EntityType:       envelopes.VoucherSales,
		RemoteID:         "ot-1-sales-item-01",
		Date:             "20260620",
		PartyLedgerName:  "Buyer A",
		PartyGSTIN:       "08AABCS1429B1ZU",
		PlaceOfSupply:    "Rajasthan",
		LedgerEntries: []envelopes.VoucherLedgerLeg{
			{LedgerName: "Buyer A", IsDeemedPositive: true, IsPartyLedger: true, AmountPaise: -1180000},
			{LedgerName: "Output CGST 9%", IsDeemedPositive: false, TaxComponent: "cgst", AmountPaise: 90000},
			{LedgerName: "Output SGST 9%", IsDeemedPositive: false, TaxComponent: "sgst", AmountPaise: 90000},
		},
		InventoryEntries: []envelopes.VoucherInventoryLine{
			{StockItemName: "Handle Set", IsDeemedPositive: false, Rate: "1000.00/Set", ActualQty: "10 Set", BilledQty: "10 Set", AccountingLedgerName: "Sales Accounts", AmountPaise: 1000000},
		},
	})
	if err != nil {
		t.Fatalf("BuildVoucherCreateEnvelope(sales) failed: %v", err)
	}
	for _, want := range []string{
		`OBJVIEW="Invoice Voucher View"`,
		`<ISINVOICE>Yes</ISINVOICE>`,
		`<PERSISTEDVIEW>Invoice Voucher View</PERSISTEDVIEW>`,
		`<LEDGERENTRIES.LIST>`,
		`<ALLINVENTORYENTRIES.LIST>`,
	} {
		if !strings.Contains(salesXML, want) {
			t.Fatalf("sales item invoice missing %s:\n%s", want, salesXML)
		}
	}

	// 2. Ledger & StockItem ACTION="Alter" supported while ACTION="Delete" remains hard-blocked!
	alterLedXML, err := envelopes.BuildLedgerCreateEnvelope(envelopes.LedgerWriteRequest{
		CompanyName:  "Demo Co",
		Action:       "alter",
		RemoteID:     "ot-led-alter-1",
		Name:         "Buyer A",
		Parent:       "Sundry Debtors",
		AddressLines: []string{"Plot 14, Industrial Area", "  ", "Jaipur 302020"},
		GSTIN:        "08AABCS1429B1ZU",
		Profile:      tally.SchemaPrime3Plus,
	})
	if err != nil {
		t.Fatalf("BuildLedgerCreateEnvelope(alter) failed: %v", err)
	}
	if !strings.Contains(alterLedXML, `ACTION="Alter"`) || !strings.Contains(alterLedXML, "<GSTIN>08AABCS1429B1ZU</GSTIN>") || !strings.Contains(alterLedXML, "<ADDRESS>Plot 14, Industrial Area</ADDRESS>") {
		t.Fatalf("unexpected alter ledger XML:\n%s", alterLedXML)
	}
	if _, err := envelopes.BuildLedgerCreateEnvelope(envelopes.LedgerWriteRequest{
		CompanyName: "Demo Co", Action: "Delete", RemoteID: "ot-led-del", Name: "Buyer A", Parent: "Sundry Debtors",
	}); !errors.Is(err, tally.ErrDeleteActionForbidden) {
		t.Fatalf("expected ErrDeleteActionForbidden on ledger delete, got %v", err)
	}

	alterItemXML, err := envelopes.BuildStockItemCreateEnvelope(envelopes.StockItemWriteRequest{
		CompanyName: "Demo Co",
		Action:      "alter",
		RemoteID:    "ot-si-alter-1",
		Name:        "Handle Set",
		BaseUnits:   "Set",
		GSTApplicable: true,
		IGSTRate:    18,
		HSNCode:     "83024110",
		Profile:     tally.SchemaPrime3Plus,
	})
	if err != nil {
		t.Fatalf("BuildStockItemCreateEnvelope(alter) failed: %v", err)
	}
	if !strings.Contains(alterItemXML, `ACTION="Alter"`) {
		t.Fatalf("expected ACTION=Alter on stock item XML:\n%s", alterItemXML)
	}
	if _, err := envelopes.BuildStockItemCreateEnvelope(envelopes.StockItemWriteRequest{
		CompanyName: "Demo Co", Action: "delete", RemoteID: "ot-si-del", Name: "Handle Set", BaseUnits: "Set",
	}); !errors.Is(err, tally.ErrDeleteActionForbidden) {
		t.Fatalf("expected ErrDeleteActionForbidden on stock_item delete, got %v", err)
	}

	// 3. Stock Journal supports is_inward boolean without Direction string!
	boolTrue := true
	boolFalse := false
	sjXML, err := envelopes.BuildVoucherCreateEnvelope(envelopes.VoucherWriteRequest{
		CompanyName: "Demo Co",
		EntityType:  envelopes.VoucherStockJournal,
		RemoteID:    "ot-sj-inward-1",
		Date:        "20260624",
		InventoryEntries: []envelopes.VoucherInventoryLine{
			{StockItemName: "Handle Set", IsInward: &boolFalse, ActualQty: "4 Set", BilledQty: "4 Set", AmountPaise: 400000},
			{StockItemName: "Handle Set", IsInward: &boolTrue, ActualQty: "4 Set", BilledQty: "4 Set", AmountPaise: -400000},
		},
	})
	if err != nil {
		t.Fatalf("BuildVoucherCreateEnvelope(stock_journal is_inward) failed: %v", err)
	}
	if !strings.Contains(sjXML, "<INVENTORYENTRIESOUT.LIST>") || !strings.Contains(sjXML, "<INVENTORYENTRIESIN.LIST>") {
		t.Fatalf("expected OUT and IN lists on stock_journal:\n%s", sjXML)
	}
}
