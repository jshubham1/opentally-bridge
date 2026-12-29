//go:build !windows

package backup

import "context"

// IsVSSSupported always returns false on non-Windows platforms.
func IsVSSSupported(_ string) bool {
	return false
}

// CreateVSSSnapshot returns ErrVSSUnsupported on non-Windows platforms.
func CreateVSSSnapshot(_ context.Context, _ string) (*VSSSnapshot, error) {
	return nil, ErrVSSUnsupported
}
