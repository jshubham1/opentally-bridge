//go:build windows

package tray

import (
	"errors"
	"fmt"
	"sync"

	"golang.org/x/sys/windows"
)

type winSingleInstanceLock struct {
	once   sync.Once
	handle windows.Handle
}

// AcquireSingleInstance acquires a named Win32 mutex via CreateMutexW.
// Returns ErrAlreadyRunning when ERROR_ALREADY_EXISTS is reported so duplicate
// opentally-bridge.exe launches cannot double-poll Tally.
func AcquireSingleInstance(name string) (SingleInstanceLock, error) {
	if name == "" {
		name = SingletonMutexName
	}
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("tray: invalid mutex name: %w", err)
	}
	h, err := windows.CreateMutex(nil, false, namePtr)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		return nil, ErrAlreadyRunning
	}
	if err != nil {
		return nil, fmt.Errorf("tray: CreateMutexW(%q) failed: %w", name, err)
	}
	return &winSingleInstanceLock{handle: h}, nil
}

func (l *winSingleInstanceLock) Release() error {
	var closeErr error
	l.once.Do(func() {
		if l.handle != 0 {
			closeErr = windows.CloseHandle(l.handle)
			l.handle = 0
		}
	})
	return closeErr
}
