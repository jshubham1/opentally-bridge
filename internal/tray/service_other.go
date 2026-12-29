//go:build !windows

package tray

import "context"

// IsWindowsService always returns false on non-Windows platforms.
func IsWindowsService() (bool, error) {
	return false, nil
}

// RunAsService returns ErrWindowsServiceUnsupported on non-Windows platforms.
func RunAsService(_ string, _ func(ctx context.Context) error, _ func()) error {
	return ErrWindowsServiceUnsupported
}
