package backup

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
)

// ErrVSSUnsupported is returned on non-Windows platforms, non-elevated sessions,
// or non-NTFS / UNC volumes where Mode B quiescent copy should be used instead.
var ErrVSSUnsupported = errors.New("backup: Windows VSS snapshot unsupported in current environment")

// VSSSnapshot represents an active Windows Volume Shadow Copy snapshot handle.
// Callers MUST always call Close() (via defer) to release and delete the shadow copy.
type VSSSnapshot struct {
	SnapshotID  string
	SetID       string
	DevicePath  string // e.g. \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN
	VolumeRoot  string // e.g. C:\
	cleanupOnce sync.Once
	cleanupFn   func() error
}

// MapPath translates a local NTFS path on VolumeRoot into its corresponding path
// inside the read-only shadow copy device.
func (s *VSSSnapshot) MapPath(localPath string) (string, error) {
	if s == nil || s.DevicePath == "" || s.VolumeRoot == "" {
		return "", ErrVSSUnsupported
	}
	absLocal, err := filepath.Abs(localPath)
	if err != nil {
		return "", err
	}
	normLocal := strings.ReplaceAll(absLocal, "/", `\`)
	normRoot := strings.ReplaceAll(s.VolumeRoot, "/", `\`)
	if !strings.HasSuffix(normRoot, `\`) {
		normRoot += `\`
	}
	if !strings.HasPrefix(strings.ToLower(normLocal), strings.ToLower(normRoot)) {
		return "", fmt.Errorf("backup: path %q is outside VSS volume root %q", localPath, s.VolumeRoot)
	}
	rel := strings.TrimPrefix(normLocal[len(normRoot):], `\`)
	dev := strings.TrimRight(s.DevicePath, `\`)
	if rel == "" {
		return dev + `\`, nil
	}
	return dev + `\` + rel, nil
}

// Close executes BackupComplete, DeleteSnapshots, and COM Release exactly once.
func (s *VSSSnapshot) Close() error {
	if s == nil {
		return nil
	}
	var closeErr error
	s.cleanupOnce.Do(func() {
		if s.cleanupFn != nil {
			closeErr = s.cleanupFn()
		}
	})
	return closeErr
}
