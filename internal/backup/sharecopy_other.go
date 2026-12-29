//go:build !windows

package backup

import "os"

func openShareSafeRead(path string) (*os.File, error) {
	return os.Open(path)
}
