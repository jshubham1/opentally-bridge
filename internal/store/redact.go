package store

import (
	"regexp"
	"strings"
)

var (
	reGSTIN       = regexp.MustCompile(`\b[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b`)
	reEmail       = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	reMobile      = regexp.MustCompile(`(?:\+91[\-\s]?)?\b[6-9]\d{9}\b`)
	reBearer      = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._\-+/=]{8,}`)
	reSecretKV    = regexp.MustCompile(`(?i)\b(token|secret|hmac|password|recovery_key|pairing_code)\s*[:=]\s*["']?[^\s"',;}{]+["']?`)
	rePairingCode = regexp.MustCompile(`\b[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}\b`)
	reRecoveryKey = regexp.MustCompile(`(?i)\bOTBK-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}\b`)
	reXMLBlock    = regexp.MustCompile(`(?s)<ENVELOPE\b.*?</ENVELOPE>|<VOUCHER\b.*?</VOUCHER>|<LEDGER\b.*?</LEDGER>`)
)

// RedactPII scrubs GSTINs, emails, Indian mobile numbers, tokens, pairing codes,
// recovery keys, and raw Tally XML payloads from diagnostic text before persisting to SQLite.
func RedactPII(input string) string {
	s := strings.TrimSpace(input)
	if s == "" {
		return ""
	}
	s = reXMLBlock.ReplaceAllString(s, "[XML_REDACTED]")
	s = reRecoveryKey.ReplaceAllString(s, "[RECOVERY_KEY_REDACTED]")
	s = reBearer.ReplaceAllString(s, "${1}[REDACTED]")
	s = reSecretKV.ReplaceAllString(s, "$1=[REDACTED]")
	s = reGSTIN.ReplaceAllString(s, "[GSTIN_REDACTED]")
	s = reEmail.ReplaceAllString(s, "[EMAIL_REDACTED]")
	s = reMobile.ReplaceAllString(s, "[PHONE_REDACTED]")
	s = rePairingCode.ReplaceAllString(s, "[CODE_REDACTED]")
	if len(s) > 1000 {
		s = s[:1000] + "...[truncated]"
	}
	return s
}

// RedactMeta returns a shallow copy of meta with sensitive keys and values scrubbed.
func RedactMeta(meta map[string]string) map[string]string {
	if len(meta) == 0 {
		return nil
	}
	out := make(map[string]string, len(meta))
	for k, v := range meta {
		lower := strings.ToLower(k)
		if strings.Contains(lower, "token") ||
			strings.Contains(lower, "secret") ||
			strings.Contains(lower, "hmac") ||
			strings.Contains(lower, "signature") ||
			strings.Contains(lower, "authorization") ||
			strings.Contains(lower, "recovery_key") ||
			strings.Contains(lower, "pairing_code") ||
			strings.Contains(lower, "password") ||
			strings.Contains(lower, "gstin") ||
			strings.Contains(lower, "phone") ||
			strings.Contains(lower, "mobile") ||
			strings.Contains(lower, "email") ||
			strings.Contains(lower, "party") ||
			strings.Contains(lower, "amount") ||
			strings.Contains(lower, "xml") {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = RedactPII(v)
	}
	return out
}
