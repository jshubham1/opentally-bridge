package envelopes

import (
	"fmt"
	"strings"

	"github.com/opentally/opentally-bridge/internal/tally"
)

// EnvironmentProbe returns the startup probe querying Tally version, license, educational mode,
// active company, and $$CurrentSimpleCompany (Group Company guard).
func EnvironmentProbe() string {
	return `<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyEnvironmentProbe</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <OBJECT NAME="OpenTallyEnvObj">
            <LOCALFORMULA>AppName: $$SysInfo:ApplicationName</LOCALFORMULA>
            <LOCALFORMULA>AppVersion: $$SysInfo:ApplicationVersion</LOCALFORMULA>
            <LOCALFORMULA>SerialNumber: $$LicenseInfo:SerialNumber</LOCALFORMULA>
            <LOCALFORMULA>IsEducationalMode: $$LicenseInfo:IsEducationalMode</LOCALFORMULA>
            <LOCALFORMULA>IsSilver: $$LicenseInfo:IsSilver</LOCALFORMULA>
            <LOCALFORMULA>IsGold: $$LicenseInfo:IsGold</LOCALFORMULA>
            <LOCALFORMULA>ActiveCompany: ##SVCurrentCompany</LOCALFORMULA>
            <LOCALFORMULA>CurrentSimpleCompany: $$CurrentSimpleCompany</LOCALFORMULA>
          </OBJECT>
          <COLLECTION NAME="OpenTallyEnvironmentProbe" ISINITIALIZE="Yes">
            <OBJECTS>OpenTallyEnvObj</OBJECTS>
          </COLLECTION>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`
}

// CurrentSimpleCompanyProbe returns the lightweight $$CurrentSimpleCompany recovery probe.
func CurrentSimpleCompanyProbe() string {
	return `<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallySimpleCompanyProbe</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <OBJECT NAME="OpenTallySimpleCompanyObj">
            <LOCALFORMULA>CurrentSimpleCompany: $$CurrentSimpleCompany</LOCALFORMULA>
          </OBJECT>
          <COLLECTION NAME="OpenTallySimpleCompanyProbe" ISINITIALIZE="Yes">
            <OBJECTS>OpenTallySimpleCompanyObj</OBJECTS>
          </COLLECTION>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`
}

// SysPaths returns the inline TDL report reading $$SysInfo:ApplicationPath and $$SysInfo:CurrentPath.
func SysPaths() string {
	return `<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Data</TYPE>
    <ID>OpenTallySysPaths</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <REPORT NAME="OpenTallySysPaths"><FORMS>OpenTallySysPathsForm</FORMS></REPORT>
          <FORM NAME="OpenTallySysPathsForm"><PARTS>OpenTallySysPathsPart</PARTS></FORM>
          <PART NAME="OpenTallySysPathsPart"><LINES>OpenTallySysPathsLine</LINES></PART>
          <LINE NAME="OpenTallySysPathsLine"><FIELDS>OTAppPath, OTDataPath</FIELDS></LINE>
          <FIELD NAME="OTAppPath"><SET>$$SysInfo:ApplicationPath</SET></FIELD>
          <FIELD NAME="OTDataPath"><SET>$$SysInfo:CurrentPath</SET></FIELD>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`
}

// CompanyDiscovery exports all currently loaded Tally companies using an explicit FETCH list
// (strictly avoiding FETCH * which triggers TallyPrime 7.x crashes on internal methods).
func CompanyDiscovery() string {
	return `<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyCompanyDiscovery</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVIsSimpleCompany>No</SVIsSimpleCompany>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <COLLECTION NAME="OpenTallyCompanyDiscovery" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>Company</TYPE>
            <FETCH>Name, GUID, CompanyNumber, FormalName, StartingFrom, BooksFrom, EndingAt, LastVoucherDate, AltMstId, AltVchId, StateName, IsEditLogEnabled, Directory</FETCH>
            <COMPUTE>CompanyGSTIN : $GSTIN:Company:$Name</COMPUTE>
          </COLLECTION>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`
}

// CompanyExtent fetches the lightweight CompanyBookExtent fields for a specific company
// used for paired-extent bracketing.
func CompanyExtent(companyName string) string {
	escapedName := tally.EscapeXMLText(companyName)
	tdlName := tally.EscapeTDLString(companyName)
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyCompanyExtent</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVCURRENTCOMPANY>%s</SVCURRENTCOMPANY>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <COLLECTION NAME="OpenTallyCompanyExtent" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>Company</TYPE>
            <FETCH>Name, GUID, CompanyNumber, BooksFrom, StartingFrom, EndingAt, LastVoucherDate, AltMstId, AltVchId</FETCH>
            <FILTERS>OTCompanyMatch</FILTERS>
          </COLLECTION>
          <SYSTEM TYPE="Formulae" NAME="OTCompanyMatch">$Name = "%s"</SYSTEM>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, escapedName, tdlName)
}

// Units exports Units of Measure incrementally up to maxAlterID (or all if maxAlterID <= 0).
func Units(companyName string, sinceAlterID, maxAlterID int64) string {
	filter := buildAlterIDFilter(sinceAlterID, maxAlterID)
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyUnits</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVCURRENTCOMPANY>%s</SVCURRENTCOMPANY>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <COLLECTION NAME="OpenTallyUnits" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>Unit</TYPE>
            <FETCH>Name, GUID, MasterId, AlterId, OriginalName, BaseUnits, AdditionalUnits, Conversion, DecimalPlaces, IsSimpleUnit, GSTRepUOM</FETCH>
            <FILTERS>OTAlterFilter</FILTERS>
          </COLLECTION>
          <SYSTEM TYPE="Formulae" NAME="OTAlterFilter">%s</SYSTEM>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), filter)
}

// VoucherTypes exports VoucherType masters including series-level VOUCHERNUMBERSERIES.*
// required on TallyPrime 3.0+ to detect Automatic + Auto Renumber series accurately.
func VoucherTypes(companyName string, sinceAlterID, maxAlterID int64) string {
	filter := buildAlterIDFilter(sinceAlterID, maxAlterID)
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyVoucherTypes</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVCURRENTCOMPANY>%s</SVCURRENTCOMPANY>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <COLLECTION NAME="OpenTallyVoucherTypes" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>VoucherType</TYPE>
            <FETCH>NAME, PARENT, GUID, MASTERID, ALTERID, NUMBERINGMETHOD, PREVENTDUPLICATES, VOUCHERNUMBERSERIES.*</FETCH>
            <FILTERS>OTAlterFilter</FILTERS>
          </COLLECTION>
          <SYSTEM TYPE="Formulae" NAME="OTAlterFilter">%s</SYSTEM>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), filter)
}

// LedgerGroups exports Tally Group masters incrementally.
func LedgerGroups(companyName string, sinceAlterID, maxAlterID int64) string {
	filter := buildAlterIDFilter(sinceAlterID, maxAlterID)
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyLedgerGroups</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVCURRENTCOMPANY>%s</SVCURRENTCOMPANY>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <COLLECTION NAME="OpenTallyLedgerGroups" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>Group</TYPE>
            <FETCH>Name, GUID, MasterId, AlterId, Parent, IsRevenue, IsDeemedPositive, AffectsGrossProfit</FETCH>
            <FILTERS>OTAlterFilter</FILTERS>
          </COLLECTION>
          <SYSTEM TYPE="Formulae" NAME="OTAlterFilter">%s</SYSTEM>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), filter)
}

// StockGroups exports StockGroup masters (including HSNDetails/GSTDetails for StockItem fallback).
func StockGroups(companyName string, sinceAlterID, maxAlterID int64, profile tally.SchemaProfile) string {
	filter := buildAlterIDFilter(sinceAlterID, maxAlterID)
	fetch := "Name, GUID, MasterId, AlterId, Parent, BaseUnits, GSTDetails"
	if profile == tally.SchemaPrime3Plus {
		fetch += ", HSNDetails"
	}
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyStockGroups</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVCURRENTCOMPANY>%s</SVCURRENTCOMPANY>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <COLLECTION NAME="OpenTallyStockGroups" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>StockGroup</TYPE>
            <FETCH>%s</FETCH>
            <FILTERS>OTAlterFilter</FILTERS>
          </COLLECTION>
          <SYSTEM TYPE="Formulae" NAME="OTAlterFilter">%s</SYSTEM>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), fetch, filter)
}

// Godowns exports Tally Godown / Location masters incrementally.
func Godowns(companyName string, sinceAlterID, maxAlterID int64) string {
	filter := buildAlterIDFilter(sinceAlterID, maxAlterID)
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyGodowns</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVCURRENTCOMPANY>%s</SVCURRENTCOMPANY>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <COLLECTION NAME="OpenTallyGodowns" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>Godown</TYPE>
            <FETCH>Name, GUID, MasterId, AlterId, Parent</FETCH>
            <FILTERS>OTAlterFilter</FILTERS>
          </COLLECTION>
          <SYSTEM TYPE="Formulae" NAME="OTAlterFilter">%s</SYSTEM>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), filter)
}

// StockItems exports StockItem masters adapting GST/HSN fields to TallyPrime 3.0+ vs Tally.ERP 9.
// On TallyPrime 3.0+, includes HSNDetails and $$GetHSNCode:$Name; on ERP 9 / Prime <= 2.1, omits both.
func StockItems(companyName string, from, to tally.TallyDate, sinceAlterID, maxAlterID int64, profile tally.SchemaProfile) (string, error) {
	if _, err := tally.ParseTallyDate(string(from)); err != nil {
		return "", err
	}
	if _, err := tally.ParseTallyDate(string(to)); err != nil {
		return "", err
	}

	filter := buildAlterIDFilter(sinceAlterID, maxAlterID)
	fetch := "Name, GUID, MasterId, AlterId, Parent, Category, BaseUnits, AdditionalUnits, Denominator, Conversion, MailingName, PartNo, Description, Narration, OpeningBalance, OpeningRate, OpeningValue, ClosingBalance, ClosingRate, ClosingValue, StandardCostList, StandardPriceList, ReorderValue, MinimumOrderBase, IsBatchWiseOn, GSTApplicable, GSTTypeOfSupply, GSTDetails, BatchAllocations"
	extraCompute := ""
	if profile == tally.SchemaPrime3Plus {
		fetch += ", HSNDetails"
		extraCompute = "\n            <COMPUTE>EffectiveHSN : $$GetHSNCode:$Name</COMPUTE>"
	}

	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyStockItems</ID>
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
          <COLLECTION NAME="OpenTallyStockItems" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>StockItem</TYPE>
            <FETCH>%s</FETCH>
            <COMPUTE>ClosingQtyNum : $$Number:$ClosingBalance</COMPUTE>
            <COMPUTE>OpeningQtyNum : $$Number:$OpeningBalance</COMPUTE>%s
            <FILTERS>OTAlterFilter</FILTERS>
          </COLLECTION>
          <SYSTEM TYPE="Formulae" NAME="OTAlterFilter">%s</SYSTEM>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), from, to, fetch, extraCompute, filter), nil
}

// Ledgers exports Ledger masters adapting mailing/GST blocks to TallyPrime 3.0+ vs Tally.ERP 9.
func Ledgers(companyName string, from, to tally.TallyDate, sinceAlterID, maxAlterID int64, profile tally.SchemaProfile) (string, error) {
	if _, err := tally.ParseTallyDate(string(from)); err != nil {
		return "", err
	}
	if _, err := tally.ParseTallyDate(string(to)); err != nil {
		return "", err
	}

	filter := buildAlterIDFilter(sinceAlterID, maxAlterID)
	fetch := "Name, GUID, MasterId, AlterId, Parent, OpeningBalance, ClosingBalance, IsBillWiseOn, BillCreditPeriod, CreditLimit, PartyGSTIN, GSTRegistrationType, LedStateName, CountryOfResidence, PinCode, LedgerContact, LedgerPhone, LedgerMobile, Email, IncomeTaxNumber, Address, MailingName"
	if profile == tally.SchemaPrime3Plus {
		fetch += ", LedMailingDetails, LedGSTRegDetails"
	}

	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyLedgers</ID>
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
          <COLLECTION NAME="OpenTallyLedgers" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>Ledger</TYPE>
            <FETCH>%s</FETCH>
            <FILTERS>OTAlterFilter</FILTERS>
          </COLLECTION>
          <SYSTEM TYPE="Formulae" NAME="OTAlterFilter">%s</SYSTEM>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), from, to, fetch, filter), nil
}

// VoucherDateCounts queries date-aggregated voucher counts (BY : Date : $Date, AGGRCOMPUTE : Count)
// bounded to ($AlterId > sinceAlterID AND $AlterId <= maxAlterID) for gap-free batch pagination.
func VoucherDateCounts(companyName string, from, to tally.TallyDate, sinceAlterID, maxAlterID int64) (string, error) {
	if _, err := tally.ParseTallyDate(string(from)); err != nil {
		return "", err
	}
	if _, err := tally.ParseTallyDate(string(to)); err != nil {
		return "", err
	}
	filter := buildAlterIDFilter(sinceAlterID, maxAlterID)
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyVoucherDateCounts</ID>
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
          <COLLECTION NAME="OpenTallyVoucherSrc" ISMODIFY="No" ISINITIALIZE="Yes">
            <TYPE>Voucher</TYPE>
            <BELONGSTO>Yes</BELONGSTO>
            <FETCH>Date, AlterId</FETCH>
            <FILTERS>OTAlterFilter</FILTERS>
          </COLLECTION>
          <COLLECTION NAME="OpenTallyVoucherDateCounts" ISMODIFY="No" ISINITIALIZE="Yes">
            <SOURCECOLLECTION>OpenTallyVoucherSrc</SOURCECOLLECTION>
            <BY>VchDate : $Date</BY>
            <AGGRCOMPUTE>VchCount : SUM : $$Number:1</AGGRCOMPUTE>
          </COLLECTION>
          <SYSTEM TYPE="Formulae" NAME="OTAlterFilter">%s</SYSTEM>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), from, to, filter), nil
}

// VouchersBounded exports full vouchers inside [from, to] strictly bounded to
// ($AlterId > sinceAlterID AND $AlterId <= maxAlterID) for safe paired-extent delta sync.
func VouchersBounded(companyName string, from, to tally.TallyDate, sinceAlterID, maxAlterID int64) (string, error) {
	if _, err := tally.ParseTallyDate(string(from)); err != nil {
		return "", err
	}
	if _, err := tally.ParseTallyDate(string(to)); err != nil {
		return "", err
	}
	filter := buildAlterIDFilter(sinceAlterID, maxAlterID)
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyVouchersBounded</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVCURRENTCOMPANY>%s</SVCURRENTCOMPANY>
        <SVFROMDATE TYPE="Date">%s</SVFROMDATE>
        <SVTODATE TYPE="Date">%s</SVTODATE>
        <EXPLODEFLAG>Yes</EXPLODEFLAG>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <COLLECTION NAME="OpenTallyVouchersBounded" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>Voucher</TYPE>
            <BELONGSTO>Yes</BELONGSTO>
            <FETCH>GUID, MasterId, AlterId, VoucherKey, RemoteId, Date, EffectiveDate, VoucherTypeName, VoucherNumber, Reference, ReferenceDate, PartyLedgerName, PartyName, PartyGSTIN, PlaceOfSupply, StateName, Narration, IsCancelled, IsOptional, IsInvoice, IsPostDated, PersistedView, AllLedgerEntries.*, LedgerEntries.*, AllInventoryEntries.*, InventoryEntriesOut.*, InventoryEntriesIn.*</FETCH>
            <COMPUTE>VoucherTypeParent : $Parent:VoucherType:$VoucherTypeName</COMPUTE>
            <FILTERS>OTAlterFilter</FILTERS>
          </COLLECTION>
          <SYSTEM TYPE="Formulae" NAME="OTAlterFilter">%s</SYSTEM>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), from, to, filter), nil
}

// VoucherByGUIDOrRemoteID queries Tally for a specific voucher by GUID or REMOTEID
// for Layer-6 pre-write duplicate checks and Layer-9 mandatory post-write/cancel read-back.
func VoucherByGUIDOrRemoteID(companyName, guid, remoteID string) (string, error) {
	g := tally.EscapeTDLString(strings.TrimSpace(guid))
	r := tally.EscapeTDLString(strings.TrimSpace(remoteID))
	if g == "" && r == "" {
		return "", fmt.Errorf("envelopes: guid or remoteID required for voucher lookup")
	}
	var cond string
	switch {
	case g != "" && r != "":
		cond = fmt.Sprintf(`($GUID = "%s") OR ($RemoteId = "%s")`, g, r)
	case g != "":
		cond = fmt.Sprintf(`$GUID = "%s"`, g)
	default:
		cond = fmt.Sprintf(`$RemoteId = "%s"`, r)
	}
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyVoucherLookup</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVCURRENTCOMPANY>%s</SVCURRENTCOMPANY>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <COLLECTION NAME="OpenTallyVoucherLookup" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>Voucher</TYPE>
            <BELONGSTO>Yes</BELONGSTO>
            <FETCH>GUID, MasterId, AlterId, RemoteId, Date, EffectiveDate, VoucherTypeName, VoucherNumber, PartyLedgerName, IsCancelled, IsOptional, IsInvoice, Narration, AllLedgerEntries.*, LedgerEntries.*, AllInventoryEntries.*</FETCH>
            <COMPUTE>VoucherTypeParent : $Parent:VoucherType:$VoucherTypeName</COMPUTE>
            <FILTERS>OTLookupFilter</FILTERS>
          </COLLECTION>
          <SYSTEM TYPE="Formulae" NAME="OTLookupFilter">%s</SYSTEM>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), cond), nil
}

// MasterByNameOrRemoteID queries Tally for a created Ledger or StockItem master to capture
// Tally's authoritative GUID and MASTERID (since TallyPrime returns LASTMID=0 on master create).
func MasterByNameOrRemoteID(companyName, masterType, name, remoteID string) (string, error) {
	if masterType != "Ledger" && masterType != "StockItem" {
		return "", fmt.Errorf("envelopes: unsupported master lookup type %q", masterType)
	}
	n := tally.EscapeTDLString(strings.TrimSpace(name))
	r := tally.EscapeTDLString(strings.TrimSpace(remoteID))
	if n == "" && r == "" {
		return "", fmt.Errorf("envelopes: name or remoteID required for master lookup")
	}
	var cond string
	switch {
	case n != "" && r != "":
		cond = fmt.Sprintf(`($Name = "%s") OR ($RemoteId = "%s")`, n, r)
	case n != "":
		cond = fmt.Sprintf(`$Name = "%s"`, n)
	default:
		cond = fmt.Sprintf(`$RemoteId = "%s"`, r)
	}
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyMasterLookup</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVCURRENTCOMPANY>%s</SVCURRENTCOMPANY>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <COLLECTION NAME="OpenTallyMasterLookup" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>%s</TYPE>
            <FETCH>Name, GUID, MasterId, AlterId, Parent, RemoteId</FETCH>
            <FILTERS>OTMasterFilter</FILTERS>
          </COLLECTION>
          <SYSTEM TYPE="Formulae" NAME="OTMasterFilter">%s</SYSTEM>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), masterType, cond), nil
}

// StockBalances exports lightweight StockItem balances + godown allocations when AltVchId advances.
func StockBalances(companyName string, from, to tally.TallyDate) (string, error) {
	if _, err := tally.ParseTallyDate(string(from)); err != nil {
		return "", err
	}
	if _, err := tally.ParseTallyDate(string(to)); err != nil {
		return "", err
	}
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyStockBalances</ID>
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
          <COLLECTION NAME="OpenTallyStockBalances" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>StockItem</TYPE>
            <FETCH>GUID, MasterId, Name, ClosingBalance, ClosingRate, ClosingValue, BatchAllocations</FETCH>
            <COMPUTE>ClosingQtyNum : $$Number:$ClosingBalance</COMPUTE>
          </COLLECTION>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), from, to), nil
}

// LedgerBalances exports lightweight Ledger opening/closing balances scoped to [from, to]
// (always passing SVTODATE so historical as-of On-Account residuals stay exact).
func LedgerBalances(companyName string, from, to tally.TallyDate) (string, error) {
	if _, err := tally.ParseTallyDate(string(from)); err != nil {
		return "", err
	}
	if _, err := tally.ParseTallyDate(string(to)); err != nil {
		return "", err
	}
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyLedgerBalances</ID>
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
          <COLLECTION NAME="OpenTallyLedgerBalances" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>Ledger</TYPE>
            <FETCH>GUID, MasterId, Name, Parent, OpeningBalance, ClosingBalance</FETCH>
          </COLLECTION>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), from, to), nil
}

// PendingBills exports Tally's authoritative Bills collection with computed DueDate and PartyGUID.
func PendingBills(companyName string, from, to tally.TallyDate) (string, error) {
	if _, err := tally.ParseTallyDate(string(from)); err != nil {
		return "", err
	}
	if _, err := tally.ParseTallyDate(string(to)); err != nil {
		return "", err
	}
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyPendingBills</ID>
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
          <COLLECTION NAME="OpenTallyPendingBills" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>Bills</TYPE>
            <FETCH>Name, Parent, BillDate, BillCreditPeriod, OpeningBalance, ClosingBalance, FinalBalance, IsAdvance</FETCH>
            <COMPUTE>PartyName : $Parent</COMPUTE>
            <COMPUTE>PartyGroup : $Parent:Ledger:$Parent</COMPUTE>
            <COMPUTE>PartyGUID : $GUID:Ledger:$Parent</COMPUTE>
            <COMPUTE>DueDate : $$BillDueDate:$BillDate:$BillCreditPeriod</COMPUTE>
            <COMPUTE>OverdueDays : $$Number:(##SVToDate - $$BillDueDate:$BillDate:$BillCreditPeriod)</COMPUTE>
          </COLLECTION>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), from, to), nil
}

// VoucherGUIDIndex exports compact (GUID, MasterId, AlterId, Date, VoucherNumber) tuples
// powering both Tier-2 Alt+D tombstone detection and Automatic _vchnumber shift reconciliation.
func VoucherGUIDIndex(companyName string, from, to tally.TallyDate) (string, error) {
	if _, err := tally.ParseTallyDate(string(from)); err != nil {
		return "", err
	}
	if _, err := tally.ParseTallyDate(string(to)); err != nil {
		return "", err
	}
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyVoucherGUIDIndex</ID>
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
          <COLLECTION NAME="OpenTallyVoucherGUIDIndex" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>Voucher</TYPE>
            <BELONGSTO>Yes</BELONGSTO>
            <FETCH>GUID, MasterId, AlterId, Date, VoucherNumber</FETCH>
          </COLLECTION>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), from, to), nil
}

// MasterGUIDIndex exports compact (GUID, MasterId, AlterId, Name) tuples for daily master Alt+D sweeps.
func MasterGUIDIndex(companyName, masterType string) (string, error) {
	switch masterType {
	case "Ledger", "StockItem", "StockGroup", "Godown":
	default:
		return "", fmt.Errorf("envelopes: unsupported master index type %q", masterType)
	}
	return fmt.Sprintf(`<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyMasterGUIDIndex</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
        <SVCURRENTCOMPANY>%s</SVCURRENTCOMPANY>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <COLLECTION NAME="OpenTallyMasterGUIDIndex" ISMODIFY="No" ISFIXED="No" ISINITIALIZE="Yes">
            <TYPE>%s</TYPE>
            <FETCH>GUID, MasterId, AlterId, Name</FETCH>
          </COLLECTION>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`, tally.EscapeXMLText(companyName), masterType), nil
}

func buildAlterIDFilter(sinceAlterID, maxAlterID int64) string {
	if sinceAlterID < 0 {
		sinceAlterID = 0
	}
	if maxAlterID > 0 {
		return fmt.Sprintf("($AlterId &gt; %d) AND ($AlterId &lt;= %d)", sinceAlterID, maxAlterID)
	}
	return fmt.Sprintf("$AlterId &gt; %d", sinceAlterID)
}
