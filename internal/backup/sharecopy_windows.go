//go:build windows

package backup

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// openShareSafeRead opens a source file with FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE
// so TallyPrime / Tally.ERP 9 is never locked out during backup copy.
func openShareSafeRead(path string) (*os.File, error) {
	utf16Path, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("backup: encode path %q: %w", path, err)
	}
	shareMode := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
	flags := uint32(windows.FILE_ATTRIBUTE_NORMAL | windows.FILE_FLAG_SEQUENTIAL_SCAN)
	h, err := windows.CreateFile(
		utf16Path,
		windows.GENERIC_READ,
		shareMode,
		nil,
		windows.OPEN_EXISTING,
		flags,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("backup: CreateFile share-safe %q: %w", path, err)
	}
	return os.NewFile(uintptr(h), path), nil
}
