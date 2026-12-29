package parsers

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/opentally/opentally-bridge/internal/tally"
)

// TallyXMLError captures structured Tally XML error responses (<LINEERROR>, <STATUS>0</STATUS>, bare <RESPONSE>).
type TallyXMLError struct {
	Status     string
	LineErrors []string
	Response   string
}

func (e *TallyXMLError) Error() string {
	if len(e.LineErrors) > 0 {
		return fmt.Sprintf("tally xml error: %s", strings.Join(e.LineErrors, "; "))
	}
	if e.Response != "" {
		return fmt.Sprintf("tally xml response error: %s", e.Response)
	}
	return fmt.Sprintf("tally xml status=%s", e.Status)
}

// CheckXMLErrors scans a sanitized Tally XML response for fatal <LINEERROR>, <STATUS>0</STATUS>,
// or bare <RESPONSE> errors (such as "Unknown Request" or "No Company Open").
func CheckXMLErrors(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("tally xml: empty response body")
	}

	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	var rootName string
	var statusVal string
	var lineErrors []string
	var respText string
	var inImportResult bool

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("tally xml: malformed XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := strings.ToUpper(t.Name.Local)
			if rootName == "" {
				rootName = name
			}
			if name == "IMPORTRESULT" {
				inImportResult = true
			}
			switch name {
			case "STATUS":
				var val string
				if err := dec.DecodeElement(&val, &t); err == nil {
					statusVal = strings.TrimSpace(val)
				}
			case "LINEERROR":
				var val string
				if err := dec.DecodeElement(&val, &t); err == nil {
					if s := strings.TrimSpace(val); s != "" {
						lineErrors = append(lineErrors, s)
					}
				}
			case "RESPONSE":
				if rootName == "RESPONSE" && !inImportResult {
					// Check if bare text response vs structured import <RESPONSE><CREATED>...
					var rawInner struct {
						Inner string `xml:",innerxml"`
					}
					if err := dec.DecodeElement(&rawInner, &t); err == nil {
						inner := strings.TrimSpace(rawInner.Inner)
						if !strings.Contains(inner, "<") {
							respText = inner
						}
					}
				}
			}
		case xml.EndElement:
			if strings.ToUpper(t.Name.Local) == "IMPORTRESULT" {
				inImportResult = false
			}
		}
	}

	if respText != "" {
		lower := strings.ToLower(respText)
		if strings.Contains(lower, "no company open") {
			return fmt.Errorf("%w: %s", tally.ErrNoCompanyOpen, respText)
		}
		if !strings.Contains(lower, "server is running") {
			return &TallyXMLError{Response: respText}
		}
	}
	if len(lineErrors) > 0 {
		for _, le := range lineErrors {
			if strings.Contains(strings.ToLower(le), "no company open") {
				return fmt.Errorf("%w: %s", tally.ErrNoCompanyOpen, le)
			}
		}
		return &TallyXMLError{Status: statusVal, LineErrors: lineErrors}
	}
	if statusVal == "0" {
		return &TallyXMLError{Status: statusVal}
	}
	return nil
}

// cleanStr trims whitespace and collapses stray carriage returns.
func cleanStr(s string) string {
	return strings.TrimSpace(s)
}
