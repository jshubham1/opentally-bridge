package envelopes

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/opentally/opentally-bridge/internal/tally"
)

var (
	reActionAttr  = regexp.MustCompile(`(?i)\bACTION\s*=\s*"[^"]*"`)
	reVoucherOpen = regexp.MustCompile(`(?i)<VOUCHER\b[^>]*>`)
	reNarration   = regexp.MustCompile(`(?is)<NARRATION>.*?</NARRATION>`)
)

// BuildVoucherCancelEnvelope transforms a full original voucher XML envelope into a safe
// full-body ACTION="Cancel" (Alt+X equivalent) envelope.
// It explicitly refuses minimal stubs (which cause TallyPrime duplicate-create bugs)
// and hard-disallows ACTION="Delete".
func BuildVoucherCancelEnvelope(originalEnvelopeXML string, cancelNarration string) (string, error) {
	orig := strings.TrimSpace(originalEnvelopeXML)
	if orig == "" {
		return "", errors.New("cancel: original voucher XML envelope is required (minimal stubs are disallowed)")
	}
	if strings.Contains(strings.ToUpper(orig), `ACTION="DELETE"`) {
		return "", tally.ErrDeleteActionForbidden
	}

	// Guard against minimal stubs lacking required identifying and entry elements.
	requiredTags := []string{"<VOUCHER", "<GUID>", "<DATE>", "<VOUCHERTYPENAME>"}
	upper := strings.ToUpper(orig)
	for _, tag := range requiredTags {
		if !strings.Contains(upper, tag) {
			return "", fmt.Errorf("cancel: incomplete voucher envelope missing %s (full original body required)", tag)
		}
	}
	hasEntries := strings.Contains(upper, "LEDGERENTRIES.LIST") ||
		strings.Contains(upper, "ALLLEDGERENTRIES.LIST") ||
		strings.Contains(upper, "INVENTORYENTRIESOUT.LIST")
	if !hasEntries {
		return "", errors.New("cancel: voucher envelope missing original ledger/inventory entries (refusing minimal stub)")
	}

	loc := reVoucherOpen.FindStringIndex(orig)
	if loc == nil {
		return "", errors.New("cancel: <VOUCHER> start tag not found")
	}
	openTag := orig[loc[0]:loc[1]]
	var newOpenTag string
	if reActionAttr.MatchString(openTag) {
		newOpenTag = reActionAttr.ReplaceAllString(openTag, `ACTION="Cancel"`)
	} else {
		newOpenTag = openTag[:len(openTag)-1] + ` ACTION="Cancel">`
	}

	out := orig[:loc[0]] + newOpenTag + orig[loc[1]:]

	if strings.TrimSpace(cancelNarration) != "" {
		escaped := "<NARRATION>" + tally.EscapeXMLText(strings.TrimSpace(cancelNarration)) + "</NARRATION>"
		if reNarration.MatchString(out) {
			out = reNarration.ReplaceAllString(out, escaped)
		} else {
			insertAt := strings.Index(strings.ToUpper(out), "</VOUCHER>")
			if insertAt > 0 {
				out = out[:insertAt] + "            " + escaped + "\n          " + out[insertAt:]
			}
		}
	}

	if strings.Contains(strings.ToUpper(out), `ACTION="DELETE"`) {
		return "", tally.ErrDeleteActionForbidden
	}
	return out, nil
}
