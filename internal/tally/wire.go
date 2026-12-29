package tally

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// DefaultMaxInboundBytes caps Tally HTTP responses to 64 MiB to prevent OOM.
	DefaultMaxInboundBytes int64 = 64 << 20
)

// TallyDate is a strictly validated 8-digit ASCII YYYYMMDD date safe for TDL embedding.
type TallyDate string

// ParseTallyDate validates that s is exactly 8 ASCII digits representing a real calendar date.
func ParseTallyDate(s string) (TallyDate, error) {
	if len(s) != 8 {
		return "", fmt.Errorf("%w: %q", ErrInvalidTallyDate, s)
	}
	for i := 0; i < 8; i++ {
		if s[i] < '0' || s[i] > '9' {
			return "", fmt.Errorf("%w: %q", ErrInvalidTallyDate, s)
		}
	}
	year := int(s[0]-'0')*1000 + int(s[1]-'0')*100 + int(s[2]-'0')*10 + int(s[3]-'0')
	month := int(s[4]-'0')*10 + int(s[5]-'0')
	day := int(s[6]-'0')*10 + int(s[7]-'0')

	if year < 1900 || year > 2199 || month < 1 || month > 12 || day < 1 || day > 31 {
		return "", fmt.Errorf("%w: %q", ErrInvalidTallyDate, s)
	}
	t := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
	if t.Year() != year || int(t.Month()) != month || t.Day() != day {
		return "", fmt.Errorf("%w: invalid calendar date %q", ErrInvalidTallyDate, s)
	}
	return TallyDate(s), nil
}

// ParseISODate converts YYYY-MM-DD (or already-valid YYYYMMDD) into a strict TallyDate.
func ParseISODate(s string) (TallyDate, error) {
	s = strings.TrimSpace(s)
	if len(s) == 10 && s[4] == '-' && s[7] == '-' {
		return ParseTallyDate(s[0:4] + s[5:7] + s[8:10])
	}
	return ParseTallyDate(s)
}

// FromTime formats t as a strict TallyDate.
func FromTime(t time.Time) TallyDate {
	return TallyDate(t.Format("20060102"))
}

// String returns the YYYYMMDD representation.
func (d TallyDate) String() string {
	return string(d)
}

// ISODate formats the TallyDate as YYYY-MM-DD.
func (d TallyDate) ISODate() string {
	if len(d) != 8 {
		return ""
	}
	return string(d[0:4]) + "-" + string(d[4:6]) + "-" + string(d[6:8])
}

// YearMonth returns YYYY-MM for monthly GUID reconciliation bucketing.
func (d TallyDate) YearMonth() string {
	if len(d) != 8 {
		return ""
	}
	return string(d[0:4]) + "-" + string(d[4:6])
}

// Time parses the TallyDate as UTC midnight.
func (d TallyDate) Time() time.Time {
	t, _ := time.Parse("20060102", string(d))
	return t
}

// OrderDueDate formats the TallyDate as Tally's DD-Mon-YYYY format (e.g., 30-Jun-2026).
func (d TallyDate) OrderDueDate() string {
	return d.Time().Format("02-Jan-2006")
}

// AddDays returns a new TallyDate offset by n days.
func (d TallyDate) AddDays(n int) TallyDate {
	return FromTime(d.Time().AddDate(0, 0, n))
}

// EncodeUTF16LEBOM encodes outbound XML into BOM-prefixed UTF-16LE (0xFF 0xFE),
// preserving Tally's outbound literal &#4; SysName prefixes intact.
func EncodeUTF16LEBOM(xmlStr string) []byte {
	runes := []rune(xmlStr)
	u16 := utf16.Encode(runes)
	out := make([]byte, 2+len(u16)*2)
	out[0] = 0xFF
	out[1] = 0xFE
	for i, code := range u16 {
		binary.LittleEndian.PutUint16(out[2+i*2:], code)
	}
	return out
}

// DecodeInboundXML reads a bounded Tally HTTP response stream, auto-detects UTF-16LE/BE BOM,
// UTF-8 BOM, or BOM-less NUL-pattern UTF-16LE/BE, converts to UTF-8, rewrites the XML encoding
// declaration, and runs O(n) C0/&#4; sanitization for strict Go encoding/xml parsing.
func DecodeInboundXML(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxInboundBytes
	}

	raw, err := readBounded(r, maxBytes)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}

	utf8Bytes := decodeToUTF8(raw)
	utf8Bytes = rewriteXMLDeclarationUTF8(utf8Bytes)
	return SanitizeTallyXML(utf8Bytes), nil
}

func readBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	lr := io.LimitReader(r, maxBytes+1)
	var buf bytes.Buffer
	chunk := make([]byte, 32*1024)
	for {
		n, err := lr.Read(chunk)
		if n > 0 {
			if int64(buf.Len()+n) > maxBytes {
				return nil, fmt.Errorf("%w (limit %d bytes)", ErrResponseTooLarge, maxBytes)
			}
			buf.Write(chunk[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, &TransportError{Cause: err, BodyReadFailed: true}
		}
	}
	return buf.Bytes(), nil
}

func decodeToUTF8(raw []byte) []byte {
	// 1. UTF-8 BOM (EF BB BF)
	if len(raw) >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
		return raw[3:]
	}
	// 2. UTF-16LE BOM (FF FE)
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		return decodeUTF16(raw[2:], binary.LittleEndian)
	}
	// 3. UTF-16BE BOM (FE FF)
	if len(raw) >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
		return decodeUTF16(raw[2:], binary.BigEndian)
	}
	// 4. BOM-less UTF-16 heuristic via NUL-byte distribution in first 64 bytes.
	if enc, ok := sniffBOMlessUTF16(raw); ok {
		return decodeUTF16(raw, enc)
	}
	return raw
}

func sniffBOMlessUTF16(raw []byte) (binary.ByteOrder, bool) {
	sampleLen := len(raw)
	if sampleLen > 64 {
		sampleLen = 64
	}
	if sampleLen < 4 {
		return nil, false
	}
	evenNuls := 0
	oddNuls := 0
	pairs := sampleLen / 2
	for i := 0; i < pairs; i++ {
		if raw[2*i] == 0x00 {
			evenNuls++
		}
		if raw[2*i+1] == 0x00 {
			oddNuls++
		}
	}
	// Typical ASCII XML in UTF-16LE has NULs at odd indices ('<' = 0x3C 0x00).
	if oddNuls >= pairs/2 && evenNuls == 0 {
		return binary.LittleEndian, true
	}
	if evenNuls >= pairs/2 && oddNuls == 0 {
		return binary.BigEndian, true
	}
	return nil, false
}

func decodeUTF16(b []byte, order binary.ByteOrder) []byte {
	n := len(b) / 2
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = order.Uint16(b[2*i:])
	}
	runes := utf16.Decode(u16)
	var out bytes.Buffer
	out.Grow(len(runes))
	var tmp [utf8.UTFMax]byte
	for _, r := range runes {
		w := utf8.EncodeRune(tmp[:], r)
		out.Write(tmp[:w])
	}
	return out.Bytes()
}

func rewriteXMLDeclarationUTF8(in []byte) []byte {
	trimmed := bytes.TrimLeft(in, " \t\r\n")
	if !bytes.HasPrefix(trimmed, []byte("<?xml")) {
		return in
	}
	end := bytes.Index(trimmed, []byte("?>"))
	if end < 0 || end > 256 {
		return in
	}
	decl := string(trimmed[:end+2])
	lower := strings.ToLower(decl)
	if !strings.Contains(lower, "utf-16") && !strings.Contains(lower, "ucs-2") {
		return in
	}
	var out bytes.Buffer
	out.Grow(len(in))
	out.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	out.Write(trimmed[end+2:])
	return out.Bytes()
}

// SanitizeTallyXML removes illegal XML 1.0 C0 control bytes and numeric character
// references (including Tally's &#4; SysName marker and its trailing separator space)
// in a single bounded O(n) pass without backtracking regular expressions.
func SanitizeTallyXML(in []byte) []byte {
	out := make([]byte, 0, len(in))
	n := len(in)
	for i := 0; i < n; {
		b := in[i]

		// Strip raw illegal XML 1.0 C0 control characters (keep TAB 0x09, LF 0x0A, CR 0x0D).
		if b < 0x20 && b != 0x09 && b != 0x0A && b != 0x0D {
			i++
			continue
		}

		// Inspect numeric character references: &#<dec>; or &#x<hex>; (bounded scan <= 12 bytes).
		if b == '&' && i+3 < n && in[i+1] == '#' {
			if refEnd, codePoint, ok := parseNumericCharRef(in, i); ok {
				if isIllegalXML10Char(codePoint) {
					i = refEnd
					// Tally formats SysNames as "&#4; Primary" or "&#4; Applicable": strip single following space.
					if codePoint == 4 && i < n && in[i] == ' ' {
						i++
					}
					continue
				}
			}
		}

		out = append(out, b)
		i++
	}
	return out
}

func parseNumericCharRef(in []byte, start int) (end int, val uint32, ok bool) {
	n := len(in)
	j := start + 2
	if j >= n {
		return 0, 0, false
	}
	hexMode := false
	if in[j] == 'x' || in[j] == 'X' {
		hexMode = true
		j++
	}
	digitStart := j
	limit := start + 14
	if limit > n {
		limit = n
	}

	var acc uint32
	for j < limit && in[j] != ';' {
		c := in[j]
		var d uint32
		if hexMode {
			switch {
			case c >= '0' && c <= '9':
				d = uint32(c - '0')
			case c >= 'a' && c <= 'f':
				d = uint32(c-'a') + 10
			case c >= 'A' && c <= 'F':
				d = uint32(c-'A') + 10
			default:
				return 0, 0, false
			}
			if acc <= 0x10FFFF {
				acc = acc*16 + d
			}
		} else {
			if c < '0' || c > '9' {
				return 0, 0, false
			}
			d = uint32(c - '0')
			if acc <= 0x10FFFF {
				acc = acc*10 + d
			}
		}
		j++
	}
	if j == digitStart || j >= limit || in[j] != ';' {
		return 0, 0, false
	}
	return j + 1, acc, true
}

func isIllegalXML10Char(cp uint32) bool {
	if cp == 0x09 || cp == 0x0A || cp == 0x0D {
		return false
	}
	if cp < 0x20 {
		return true
	}
	if cp >= 0xD800 && cp <= 0xDFFF {
		return true
	}
	if cp == 0xFFFE || cp == 0xFFFF || cp > 0x10FFFF {
		return true
	}
	return false
}

// EscapeXMLText escapes XML special characters and strips illegal raw C0 control characters.
func EscapeXMLText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			continue
		}
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&apos;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// EscapeXMLAttr escapes text for XML attribute values.
func EscapeXMLAttr(s string) string {
	return EscapeXMLText(s)
}

// SysName emits Tally's outbound SysName prefix (&#4; <name>) safely escaped for XML.
func SysName(name string) string {
	return "&#4; " + EscapeXMLText(strings.TrimSpace(name))
}

// EscapeTDLString prevents TDL quote/formula injection when interpolating values into
// quoted TDL filter expressions like ($GUID = "...").
func EscapeTDLString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		// Reject/strip characters that can break out of TDL double-quoted strings or inject formulas.
		if r < 0x20 || r == '"' || r == '\'' || r == '$' || r == '#' || r == '`' || r == '\\' {
			continue
		}
		b.WriteRune(r)
	}
	return EscapeXMLText(b.String())
}

// ValidateTDLIdentifier ensures collection/formula/report IDs contain only safe ASCII tokens.
func ValidateTDLIdentifier(id string) error {
	if len(id) == 0 || len(id) > 80 {
		return fmt.Errorf("%w: %q", ErrInvalidTDLIdentifier, id)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == ' ' || c == '-'
		if !ok {
			return fmt.Errorf("%w: %q", ErrInvalidTDLIdentifier, id)
		}
	}
	return nil
}
