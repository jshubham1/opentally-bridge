package parsers

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/opentally/opentally-bridge/internal/tally"
)

// OptionalPaise faithfully distinguishes Tally XML empty elements (<BSSUBAMT/>)
// from explicit numeric zero (<BSSUBAMT>0.00</BSSUBAMT>).
type OptionalPaise struct {
	Present bool  `json:"present"`
	Value   int64 `json:"value"`
}

// ParseOptionalPaise parses a Tally numeric field into OptionalPaise.
func ParseOptionalPaise(raw string) (OptionalPaise, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return OptionalPaise{Present: false}, nil
	}
	v, err := ParsePaise(trimmed)
	if err != nil {
		return OptionalPaise{}, err
	}
	return OptionalPaise{Present: true, Value: v}, nil
}

// ParsePaise parses Tally monetary strings into exact signed int64 paise without float64 drift.
// Supports signs ("-11188.00", "853.29"), parentheses ("(500.00)"), Indian/international commas
// ("1,25,000.50"), currency glyphs ("₹", "Rs."), and trailing Dr/Cr suffixes
// ("500.00 Dr" -> -50000, "500.00 Cr" -> +50000 per canonical Tally Debit=- / Credit=+ convention).
func ParsePaise(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("paise: empty amount")
	}

	// Strip common currency glyphs/prefixes.
	s = strings.ReplaceAll(s, "₹", "")
	s = strings.ReplaceAll(s, "Rs.", "")
	s = strings.ReplaceAll(s, "INR", "")
	s = strings.TrimSpace(s)

	drSuffix := false
	crSuffix := false
	lower := strings.ToLower(s)
	switch {
	case strings.HasSuffix(lower, " dr"):
		drSuffix = true
		s = strings.TrimSpace(s[:len(s)-3])
	case strings.HasSuffix(lower, " cr"):
		crSuffix = true
		s = strings.TrimSpace(s[:len(s)-3])
	}

	neg := false
	if strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		neg = true
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if strings.HasPrefix(s, "-") {
		neg = !neg
		s = strings.TrimSpace(s[1:])
	} else if strings.HasPrefix(s, "+") {
		s = strings.TrimSpace(s[1:])
	}

	// Remove thousands separators.
	s = strings.ReplaceAll(s, ",", "")
	// Some Tally exports attach "/Unit" or trailing currency token; strip after space if numeric prefix.
	if sp := strings.IndexByte(s, ' '); sp > 0 {
		s = s[:sp]
	}
	if s == "" {
		return 0, fmt.Errorf("paise: invalid amount %q", raw)
	}

	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return 0, fmt.Errorf("paise: invalid decimal %q", raw)
	}

	intPartStr := parts[0]
	if intPartStr == "" {
		intPartStr = "0"
	}
	rupees, err := strconv.ParseInt(intPartStr, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("paise: parse integer part %q: %w", raw, err)
	}

	var frac int64
	if len(parts) == 2 && parts[1] != "" {
		fracStr := parts[1]
		for i := 0; i < len(fracStr); i++ {
			if fracStr[i] < '0' || fracStr[i] > '9' {
				return 0, fmt.Errorf("paise: invalid fractional part %q", raw)
			}
		}
		switch len(fracStr) {
		case 1:
			frac = int64(fracStr[0]-'0') * 10
		case 2:
			frac = int64(fracStr[0]-'0')*10 + int64(fracStr[1]-'0')
		default:
			frac = int64(fracStr[0]-'0')*10 + int64(fracStr[1]-'0')
			// Round half up on 3rd decimal digit.
			if fracStr[2] >= '5' {
				frac++
			}
		}
	}

	if rupees > (math.MaxInt64-frac)/100 {
		return 0, fmt.Errorf("paise: overflow parsing %q", raw)
	}
	total := rupees*100 + frac

	if drSuffix {
		neg = true
	} else if crSuffix {
		neg = false
	}
	if neg && total != 0 {
		total = -total
	}
	return total, nil
}

// ParsePaiseOrZero parses an amount returning 0 when empty.
func ParsePaiseOrZero(raw string) int64 {
	if strings.TrimSpace(raw) == "" {
		return 0
	}
	v, err := ParsePaise(raw)
	if err != nil {
		return 0
	}
	return v
}

// ParseQty extracts the numeric quantity and unit string from Tally formatted quantities
// such as " 150.00 Pcs", "-10 Set", or " 12 Box (120 Pcs)".
func ParseQty(raw string) (float64, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, ""
	}
	// Strip parenthetical compound display like "(120 Pcs)" after capturing base unit.
	if idx := strings.IndexByte(s, '('); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0, ""
	}
	numStr := strings.ReplaceAll(fields[0], ",", "")
	val, err := strconv.ParseFloat(numStr, 64)
	if err != nil {
		return 0, strings.TrimSpace(raw)
	}
	unit := ""
	if len(fields) > 1 {
		unit = strings.Join(fields[1:], " ")
	}
	return val, unit
}

// ParseRate extracts the numeric rate from strings like "998.00/Set" or "250.00".
func ParseRate(raw string) float64 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	if idx := strings.IndexByte(s, '/'); idx > 0 {
		s = s[:idx]
	}
	s = strings.ReplaceAll(strings.TrimSpace(s), ",", "")
	v, _ := strconv.ParseFloat(s, 64)
	return v
}

// ParseFloat parses a clean decimal number (ignoring commas/whitespace).
func ParseFloat(raw string) float64 {
	s := strings.ReplaceAll(strings.TrimSpace(raw), ",", "")
	if s == "" {
		return 0
	}
	v, _ := strconv.ParseFloat(s, 64)
	return v
}

// ParseInt64 parses an integer string safely.
func ParseInt64(raw string) int64 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	v, _ := strconv.ParseInt(s, 10, 64)
	return v
}

// ParseBool interprets Tally's Yes/No/True/False/1/0 flags.
func ParseBool(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "yes", "true", "1":
		return true
	default:
		return false
	}
}

// NormalizeTallyDate converts Tally date formats ("20260615", "15-Jun-2026", "15-Jun-26", "2026-06-15")
// into strict YYYYMMDD TallyDate (returning empty string if input is empty).
func NormalizeTallyDate(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if d, err := tally.ParseTallyDate(s); err == nil {
		return string(d)
	}
	if d, err := tally.ParseISODate(s); err == nil {
		return string(d)
	}
	layouts := []string{"2-Jan-2006", "02-Jan-2006", "2-Jan-06", "02-Jan-06", "2/1/2006", "02/01/2006"}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.Format("20060102")
		}
	}
	return s
}

// ParseCreditDays extracts integer days from strings like "15 Days", "30", "45 days".
func ParseCreditDays(raw string) int {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return 0
	}
	v, _ := strconv.Atoi(fields[0])
	if v < 0 {
		return 0
	}
	return v
}
