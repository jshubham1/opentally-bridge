package tray

import (
	"context"
	"errors"
)

// ErrWindowsServiceUnsupported is returned when --service is invoked on non-Windows OSes.
var ErrWindowsServiceUnsupported = errors.New("tray: Windows SCM service mode is only supported on Windows")

// Callbacks wires Win32 tray menu items and WM_POWERBROADCAST wake hooks to the bridge engine.
type Callbacks struct {
	OnOpenUI      func()
	OnSyncNow     func()
	OnBackupNow   func()
	OnPowerResume func()
	OnQuit        func()
}

// Status reflects the current connection/sync state shown in the tray tooltip.
type Status struct {
	State      string // "online" | "syncing" | "offline" | "error"
	Tooltip    string
	LocalUIURL string
}

// Controller manages the system tray lifecycle (pure-Go Win32 on Windows, headless wait on Unix).
type Controller interface {
	Run(ctx context.Context) error
	UpdateStatus(st Status)
	Stop()
}
