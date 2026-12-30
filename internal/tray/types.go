package tray

import (
	"context"
	"errors"
	"time"
)

const (
	// SingletonMutexName prevents duplicate interactive tray/daemon processes on Windows.
	SingletonMutexName = `Local\OpenTallyBridgeSingleton`
	// ServiceSingletonMutexName isolates Windows SCM service launches from interactive tray launches.
	ServiceSingletonMutexName = `Local\OpenTallyBridgeServiceSingleton`
)

// ErrWindowsServiceUnsupported is returned when --service is invoked on non-Windows OSes.
var ErrWindowsServiceUnsupported = errors.New("tray: Windows SCM service mode is only supported on Windows")

// ErrAlreadyRunning indicates another instance of OpenTally Bridge already holds the single-instance mutex.
var ErrAlreadyRunning = errors.New("tray: another OpenTally Bridge instance is already running")

// SingleInstanceLock holds an OS-level named mutex preventing duplicate daemon processes.
type SingleInstanceLock interface {
	Release() error
}

// Callbacks wires Win32 tray menu items and WM_POWERBROADCAST wake hooks to the bridge engine.
type Callbacks struct {
	OnOpenUI      func()
	OnSyncNow     func()
	OnTogglePause func()
	OnBackupNow   func()
	OnPowerResume func()
	OnQuit        func()
}

// Status reflects the current connection/sync state shown in the tray tooltip.
type Status struct {
	State       string // "online" | "syncing" | "paused" | "offline" | "error"
	Paused      bool
	PausedUntil time.Time
	Tooltip     string
	LocalUIURL  string
}

// Controller manages the system tray lifecycle (pure-Go Win32 on Windows, headless wait on Unix).
type Controller interface {
	Run(ctx context.Context) error
	UpdateStatus(st Status)
	Stop()
}
