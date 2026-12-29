package parsers

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ImportResult captures Tally's full 7-counter write response plus LASTVCHID/LASTMID and LINEERRORs.
type ImportResult struct {
	Created    int      `json:"created"`
	Altered    int      `json:"altered"`
	Deleted    int      `json:"deleted"`
	Ignored    int      `json:"ignored"`
	Errors     int      `json:"errors"`
	Cancelled  int      `json:"cancelled"`
	Exceptions int      `json:"exceptions"`
	Combined   int      `json:"combined,omitempty"`
	LastVchID  int64    `json:"last_vch_id,omitempty"`
	LastMID    int64    `json:"last_mid,omitempty"`
	LineErrors []string `json:"line_errors,omitempty"`
	HasResult  bool     `json:"-"`
}

// ErrSilentImportException flags Tally's Manual+PreventDuplicates silent EXCEPTIONS=1 refusal
// where HTTP 200 returns CREATED=0, ERRORS=0, and zero <LINEERROR> tags.
var ErrSilentImportException = errors.New("tally import: silent EXCEPTIONS refusal")

// ParseImportResult parses both TallyPrime <ENVELOPE><BODY><DATA><IMPORTRESULT> and
// classic Tally.ERP 9 <RESPONSE> XML structures across all 7 counters.
func ParseImportResult(raw []byte) (*ImportResult, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("parsers: empty ImportResult XML")
	}

	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	res := &ImportResult{}
	var bareResponse string

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parsers: decode ImportResult XML: %w", err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		tag := strings.ToUpper(start.Name.Local)
		switch tag {
		case "CREATED":
			var v string
			if err := dec.DecodeElement(&v, &start); err == nil {
				res.Created = int(ParseInt64(v))
				res.HasResult = true
			}
		case "ALTERED":
			var v string
			if err := dec.DecodeElement(&v, &start); err == nil {
				res.Altered = int(ParseInt64(v))
				res.HasResult = true
			}
		case "DELETED":
			var v string
			if err := dec.DecodeElement(&v, &start); err == nil {
				res.Deleted = int(ParseInt64(v))
				res.HasResult = true
			}
		case "IGNORED":
			var v string
			if err := dec.DecodeElement(&v, &start); err == nil {
				res.Ignored = int(ParseInt64(v))
				res.HasResult = true
			}
		case "ERRORS":
			var v string
			if err := dec.DecodeElement(&v, &start); err == nil {
				res.Errors = int(ParseInt64(v))
				res.HasResult = true
			}
		case "CANCELLED":
			var v string
			if err := dec.DecodeElement(&v, &start); err == nil {
				res.Cancelled = int(ParseInt64(v))
				res.HasResult = true
			}
		case "EXCEPTIONS":
			var v string
			if err := dec.DecodeElement(&v, &start); err == nil {
				res.Exceptions = int(ParseInt64(v))
				res.HasResult = true
			}
		case "COMBINED":
			var v string
			if err := dec.DecodeElement(&v, &start); err == nil {
				res.Combined = int(ParseInt64(v))
				res.HasResult = true
			}
		case "LASTVCHID":
			var v string
			if err := dec.DecodeElement(&v, &start); err == nil {
				res.LastVchID = ParseInt64(v)
			}
		case "LASTMID":
			var v string
			if err := dec.DecodeElement(&v, &start); err == nil {
				res.LastMID = ParseInt64(v)
			}
		case "LINEERROR":
			var v string
			if err := dec.DecodeElement(&v, &start); err == nil {
				if s := cleanStr(v); s != "" {
					res.LineErrors = append(res.LineErrors, s)
				}
			}
		case "RESPONSE":
			// Peek inner text only if not structured (classic <RESPONSE><CREATED>1</CREATED>...</RESPONSE> handled above).
			var inner struct {
				Raw string `xml:",innerxml"`
			}
			if err := dec.DecodeElement(&inner, &start); err == nil {
				rawInner := strings.TrimSpace(inner.Raw)
				if strings.Contains(rawInner, "<") {
					// Re-parse inner structured <RESPONSE> counters.
					nested, err := ParseImportResult([]byte("<IMPORTRESULT>" + rawInner + "</IMPORTRESULT>"))
					if err == nil {
						return nested, nil
					}
				} else if rawInner != "" {
					bareResponse = rawInner
				}
			}
		}
	}

	if !res.HasResult && len(res.LineErrors) == 0 && bareResponse != "" {
		res.LineErrors = append(res.LineErrors, bareResponse)
	}
	if !res.HasResult && len(res.LineErrors) == 0 {
		return nil, errors.New("parsers: response contained neither ImportResult counters nor LINEERROR")
	}
	return res, nil
}

// ValidateCreate strictly verifies all 7 counters for a single ACTION="Create" write:
// CREATED==1 and ALTERED==DELETED==IGNORED==ERRORS==CANCELLED==EXCEPTIONS==0 with zero LINEERROR.
func (r *ImportResult) ValidateCreate() error {
	if r == nil {
		return errors.New("tally import: nil ImportResult")
	}
	if len(r.LineErrors) > 0 {
		return fmt.Errorf("tally import create failed: %s", strings.Join(r.LineErrors, "; "))
	}
	if r.Exceptions > 0 {
		return fmt.Errorf("%w: exceptions=%d created=%d errors=%d", ErrSilentImportException, r.Exceptions, r.Created, r.Errors)
	}
	if r.Errors > 0 {
		return fmt.Errorf("tally import create reported errors=%d", r.Errors)
	}
	if r.Created != 1 || r.Altered != 0 || r.Deleted != 0 || r.Ignored != 0 || r.Cancelled != 0 {
		return fmt.Errorf("tally import create unexpected counters: created=%d altered=%d deleted=%d ignored=%d cancelled=%d exceptions=%d",
			r.Created, r.Altered, r.Deleted, r.Ignored, r.Cancelled, r.Exceptions)
	}
	return nil
}

// ValidateAlter strictly verifies all 7 counters for a single ACTION="Alter" write:
// ALTERED==1 and CREATED==DELETED==IGNORED==ERRORS==CANCELLED==EXCEPTIONS==0 with zero LINEERROR.
func (r *ImportResult) ValidateAlter() error {
	if r == nil {
		return errors.New("tally import: nil ImportResult")
	}
	if len(r.LineErrors) > 0 {
		return fmt.Errorf("tally import alter failed: %s", strings.Join(r.LineErrors, "; "))
	}
	if r.Exceptions > 0 {
		return fmt.Errorf("%w: alter exceptions=%d", ErrSilentImportException, r.Exceptions)
	}
	if r.Errors > 0 {
		return fmt.Errorf("tally import alter reported errors=%d", r.Errors)
	}
	if r.Altered != 1 || r.Created != 0 || r.Deleted != 0 || r.Ignored != 0 || r.Cancelled != 0 {
		return fmt.Errorf("tally import alter unexpected counters: created=%d altered=%d deleted=%d ignored=%d cancelled=%d exceptions=%d",
			r.Created, r.Altered, r.Deleted, r.Ignored, r.Cancelled, r.Exceptions)
	}
	return nil
}

// ValidateCancel strictly enforces TallyPrime's empirically verified ACTION="Cancel" counter law:
// ALTERED==1 and CANCELLED==0 (with CREATED==DELETED==IGNORED==ERRORS==EXCEPTIONS==0 and zero LINEERROR).
func (r *ImportResult) ValidateCancel() error {
	if r == nil {
		return errors.New("tally import: nil ImportResult")
	}
	if len(r.LineErrors) > 0 {
		return fmt.Errorf("tally import cancel failed: %s", strings.Join(r.LineErrors, "; "))
	}
	if r.Exceptions > 0 {
		return fmt.Errorf("%w: cancel exceptions=%d", ErrSilentImportException, r.Exceptions)
	}
	if r.Errors > 0 {
		return fmt.Errorf("tally import cancel reported errors=%d", r.Errors)
	}
	if r.Altered != 1 || r.Cancelled != 0 || r.Created != 0 || r.Deleted != 0 || r.Ignored != 0 {
		return fmt.Errorf("tally import cancel unexpected counters (expected altered=1, cancelled=0): created=%d altered=%d deleted=%d ignored=%d cancelled=%d exceptions=%d",
			r.Created, r.Altered, r.Deleted, r.Ignored, r.Cancelled, r.Exceptions)
	}
	return nil
}

// IsMissingDependencyError checks LINEERROR messages for renamed/missing Tally masters
// (Ledger, Stock Item, Unit, Godown, Voucher Type) so jobs transition cleanly to waiting_dependency.
func (r *ImportResult) IsMissingDependencyError() bool {
	if r == nil {
		return false
	}
	for _, msg := range r.LineErrors {
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "does not exist") ||
			strings.Contains(lower, "not found") ||
			strings.Contains(lower, "invalid ledger") ||
			strings.Contains(lower, "invalid stock item") ||
			strings.Contains(lower, "invalid unit") ||
			strings.Contains(lower, "invalid godown") {
			return true
		}
	}
	return false
}
