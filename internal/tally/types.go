package tally

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// SchemaProfile distinguishes TallyPrime 3.0+ GST/HSN/series schemas from Tally.ERP 9 / Prime <= 2.1.
type SchemaProfile string

const (
	SchemaPrime3Plus SchemaProfile = "prime_3_plus"
	SchemaLegacyERP9 SchemaProfile = "legacy_erp9"
)

// Typed protocol and transport errors for clean classification across syncer and outbox.
var (
	ErrTallyNotRunning         = errors.New("tally: server not reachable on configured host/port")
	ErrPortCollision           = errors.New("tally: non-tally service detected on configured port")
	ErrNoCompanyOpen           = errors.New("tally: no company open")
	ErrGroupCompanyUnsupported = errors.New("tally: active company is a consolidated group company")
	ErrResponseTooLarge        = errors.New("tally: response exceeded maximum allowed byte limit")
	ErrResponseBodyFailed      = errors.New("tally: response body read failed mid-stream")
	ErrCircuitOpen             = errors.New("tally: circuit breaker is open")
	ErrDeleteActionForbidden   = errors.New("tally: ACTION=Delete is permanently disabled")
	ErrInvalidTallyDate        = errors.New("tally: date must be a valid 8-digit ASCII YYYYMMDD")
	ErrInvalidTDLIdentifier    = errors.New("tally: invalid TDL identifier")
	ErrTallyBusy               = errors.New("tally: server busy or request timed out")
)

// TransportError wraps network/HTTP errors that count toward circuit breaker tripping.
type TransportError struct {
	Cause          error
	BodyReadFailed bool
}

func (e *TransportError) Error() string {
	if e.BodyReadFailed {
		return fmt.Sprintf("%s: %v", ErrResponseBodyFailed.Error(), e.Cause)
	}
	return fmt.Sprintf("tally transport error: %v", e.Cause)
}

func (e *TransportError) Unwrap() error {
	if e.BodyReadFailed {
		return errors.Join(ErrResponseBodyFailed, e.Cause)
	}
	return e.Cause
}

// IsTransportError returns true when err represents a connectivity, timeout, or HTTP 5xx failure.
func IsTransportError(err error) bool {
	if err == nil {
		return false
	}
	var te *TransportError
	return errors.As(err, &te) || errors.Is(err, ErrTallyNotRunning) || errors.Is(err, ErrTallyBusy) || errors.Is(err, ErrResponseBodyFailed)
}

// Environment holds startup probe metadata from TallyPrime / Tally.ERP 9.
type Environment struct {
	AppName              string        `json:"app_name"`
	AppVersion           string        `json:"app_version"`
	SerialNumber         string        `json:"serial_number,omitempty"`
	Edition              string        `json:"edition"`
	IsEducationalMode    bool          `json:"is_educational_mode"`
	IsSilver             bool          `json:"is_silver"`
	IsGold               bool          `json:"is_gold"`
	ActiveCompany        string        `json:"active_company"`
	CurrentSimpleCompany string        `json:"current_simple_company"`
	IsGroupCompany       bool          `json:"is_group_company"`
	SchemaProfile        SchemaProfile `json:"schema_profile"`
}

// DetectSchemaProfile determines whether Tally uses Prime 3.0+ schemas or legacy ERP 9 / Prime <= 2.1 schemas.
func DetectSchemaProfile(appName, appVersion string) SchemaProfile {
	nameLower := strings.ToLower(appName)
	verLower := strings.ToLower(appVersion)
	if strings.Contains(nameLower, "erp 9") || strings.Contains(nameLower, "erp9") || strings.Contains(verLower, "erp 9") {
		return SchemaLegacyERP9
	}
	// Parse first major version number from strings like "Release 5.1", "TallyPrime 3.0.1", "2.1", "7.1".
	major := extractMajorVersion(verLower)
	if strings.Contains(nameLower, "prime") {
		if major >= 3 {
			return SchemaPrime3Plus
		}
		if major > 0 && major < 3 {
			return SchemaLegacyERP9
		}
		return SchemaPrime3Plus
	}
	if major >= 3 {
		return SchemaPrime3Plus
	}
	return SchemaLegacyERP9
}

func extractMajorVersion(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			val := 0
			for i < len(s) && s[i] >= '0' && s[i] <= '9' {
				val = val*10 + int(s[i]-'0')
				i++
			}
			return val
		}
	}
	return 0
}

// CompanyIdentityHash computes the deterministic SHA-256 identity key for a Tally company:
// SHA256(company_guid|company_number|books_from_iso) matching the cloud Wire Protocol v1.1.
func CompanyIdentityHash(guid, companyNumber, booksFrom string) string {
	bf := strings.TrimSpace(booksFrom)
	if d, err := ParseTallyDate(bf); err == nil {
		bf = d.ISODate()
	}
	h := sha256.Sum256([]byte(strings.TrimSpace(guid) + "|" + strings.TrimSpace(companyNumber) + "|" + bf))
	return hex.EncodeToString(h[:])
}

// BookExtent captures an atomic company revision checkpoint used for paired-extent bracketing.
type BookExtent struct {
	CompanyGUID     string
	CompanyName     string
	CompanyNumber   string
	BooksFrom       string
	StartingFrom    string
	EndingAt        string
	LastVoucherDate string
	AltMstID        int64
	AltVchID        int64
}

// EqualSnapshot returns true iff two extents refer to the exact same company revision.
func (e BookExtent) EqualSnapshot(other BookExtent) bool {
	return e.CompanyGUID != "" &&
		e.CompanyGUID == other.CompanyGUID &&
		e.AltMstID == other.AltMstID &&
		e.AltVchID == other.AltVchID
}
