//go:build windows

package tray

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmNull           = 0x0000
	wmDestroy        = 0x0002
	wmClose          = 0x0010
	wmCommand        = 0x0111
	wmPowerBroadcast = 0x0218
	wmLButtonDblClk  = 0x0203
	wmRButtonUp      = 0x0205
	wmUser           = 0x0400
	wmTrayCallback   = wmUser + 1
	wmUpdateStatus   = wmUser + 2

	pbtApmResumeSuspend   = 0x0007
	pbtApmResumeAutomatic = 0x0012

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString    = 0x00000000
	mfSeparator = 0x00000800

	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020

	idiApplication = 32512
	swShowNormal   = 1

	menuIDOpenUI      = 1001
	menuIDSyncNow     = 1002
	menuIDBackupNow   = 1003
	menuIDQuit        = 1004
	menuIDTogglePause = 1005
)

var (
	modUser32               = windows.NewLazySystemDLL("user32.dll")
	procRegisterClassExW    = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW     = modUser32.NewProc("CreateWindowExW")
	procDestroyWindow       = modUser32.NewProc("DestroyWindow")
	procDefWindowProcW      = modUser32.NewProc("DefWindowProcW")
	procGetMessageW         = modUser32.NewProc("GetMessageW")
	procTranslateMessage    = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW    = modUser32.NewProc("DispatchMessageW")
	procPostMessageW        = modUser32.NewProc("PostMessageW")
	procPostQuitMessage     = modUser32.NewProc("PostQuitMessage")
	procLoadIconW           = modUser32.NewProc("LoadIconW")
	procCreatePopupMenu     = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW         = modUser32.NewProc("AppendMenuW")
	procDestroyMenu         = modUser32.NewProc("DestroyMenu")
	procTrackPopupMenu      = modUser32.NewProc("TrackPopupMenu")
	procGetCursorPos        = modUser32.NewProc("GetCursorPos")
	procSetForegroundWindow = modUser32.NewProc("SetForegroundWindow")

	modShell32          = windows.NewLazySystemDLL("shell32.dll")
	procShellNotifyIcon = modShell32.NewProc("Shell_NotifyIconW")
	procShellExecuteW   = modShell32.NewProc("ShellExecuteW")

	modKernel32Tray     = windows.NewLazySystemDLL("kernel32.dll")
	procGetModuleHandle = modKernel32Tray.NewProc("GetModuleHandleW")
)

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     windows.Handle
	HIcon         windows.Handle
	HCursor       windows.Handle
	HbrBackground windows.Handle
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       windows.Handle
}

type point struct {
	X int32
	Y int32
}

type msg struct {
	HWnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             windows.Handle
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            windows.Handle
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     windows.Handle
}

var (
	activeTrayMu    sync.RWMutex
	activeTrays     = make(map[windows.Handle]*winTrayController)
	wndProcOnce     sync.Once
	wndProcCallback uintptr
)

func getTrayWndProc() uintptr {
	wndProcOnce.Do(func() {
		wndProcCallback = syscall.NewCallback(trayWndProc)
	})
	return wndProcCallback
}

type winTrayController struct {
	mu      sync.Mutex
	cb      Callbacks
	status  Status
	hwnd    windows.Handle
	icon    windows.Handle
	stopped bool
}

// New creates a pure-Go Win32 system tray controller (Shell_NotifyIconW + WM_POWERBROADCAST).
func New(initial Status, cb Callbacks) Controller {
	if initial.Tooltip == "" {
		initial.Tooltip = "OpenTally Bridge"
	}
	return &winTrayController{
		cb:     cb,
		status: initial,
	}
}

// Run creates the hidden message window, installs the tray icon, and runs the Win32 message loop.
func (t *winTrayController) Run(ctx context.Context) error {
	t.mu.Lock()
	if t.stopped || ctx.Err() != nil {
		t.stopped = true
		t.mu.Unlock()
		return nil
	}
	t.mu.Unlock()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hInst, _, _ := procGetModuleHandle.Call(0)
	className, err := windows.UTF16PtrFromString("OpenTallyBridgeTrayClass")
	if err != nil {
		return err
	}
	windowTitle, err := windows.UTF16PtrFromString("OpenTally Bridge")
	if err != nil {
		return err
	}

	// Prefer the embedded RT_GROUP_ICON resource (ID 1); fall back to IDI_APPLICATION in tests.
	hIcon, _, _ := procLoadIconW.Call(hInst, 1)
	if hIcon == 0 {
		hIcon, _, _ = procLoadIconW.Call(0, uintptr(idiApplication))
	}
	wc := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		LpfnWndProc:   getTrayWndProc(),
		HInstance:     windows.Handle(hInst),
		HIcon:         windows.Handle(hIcon),
		LpszClassName: className,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwndRaw, _, callErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(windowTitle)),
		0, 0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwndRaw == 0 {
		return fmt.Errorf("tray: CreateWindowExW failed: %w", callErr)
	}
	hwnd := windows.Handle(hwndRaw)

	activeTrayMu.Lock()
	activeTrays[hwnd] = t
	activeTrayMu.Unlock()
	defer func() {
		activeTrayMu.Lock()
		delete(activeTrays, hwnd)
		activeTrayMu.Unlock()
	}()

	t.mu.Lock()
	if t.stopped || ctx.Err() != nil {
		t.stopped = true
		t.mu.Unlock()
		_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
		return nil
	}
	t.hwnd = hwnd
	t.icon = windows.Handle(hIcon)
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		t.hwnd = 0
		t.mu.Unlock()
	}()

	if err := t.addOrModifyIcon(nimAdd); err != nil {
		_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
		return err
	}
	defer t.deleteIcon()

	// Wake message pump when context is canceled.
	doneWatch := make(chan struct{})
	defer close(doneWatch)
	go func() {
		select {
		case <-ctx.Done():
			t.Stop()
		case <-doneWatch:
		}
	}()

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

// UpdateStatus updates the tray tooltip safely from any goroutine.
func (t *winTrayController) UpdateStatus(st Status) {
	t.mu.Lock()
	if st.Tooltip == "" {
		st.Tooltip = "OpenTally Bridge"
	}
	t.status = st
	hwnd := t.hwnd
	stopped := t.stopped
	t.mu.Unlock()
	if hwnd != 0 && !stopped {
		_, _, _ = procPostMessageW.Call(uintptr(hwnd), wmUpdateStatus, 0, 0)
	}
}

// Stop signals the hidden tray window to close and exit the Win32 message loop.
func (t *winTrayController) Stop() {
	t.mu.Lock()
	hwnd := t.hwnd
	alreadyStopped := t.stopped
	t.stopped = true
	t.mu.Unlock()
	if hwnd != 0 && !alreadyStopped {
		_, _, _ = procPostMessageW.Call(uintptr(hwnd), wmClose, 0, 0)
	}
}

func (t *winTrayController) addOrModifyIcon(action uint32) error {
	t.mu.Lock()
	hwnd := t.hwnd
	hIcon := t.icon
	tip := t.status.Tooltip
	t.mu.Unlock()

	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = hwnd
	nid.UID = 1
	nid.UFlags = nifMessage | nifIcon | nifTip
	nid.UCallbackMessage = wmTrayCallback
	nid.HIcon = hIcon
	copyUTF16Fixed(nid.SzTip[:], tip)

	r1, _, callErr := procShellNotifyIcon.Call(uintptr(action), uintptr(unsafe.Pointer(&nid)))
	if r1 == 0 {
		return fmt.Errorf("tray: Shell_NotifyIconW(%d) failed: %w", action, callErr)
	}
	return nil
}

func (t *winTrayController) deleteIcon() {
	t.mu.Lock()
	hwnd := t.hwnd
	t.mu.Unlock()
	if hwnd == 0 {
		return
	}
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = hwnd
	nid.UID = 1
	_, _, _ = procShellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func (t *winTrayController) showContextMenu() {
	t.mu.Lock()
	hwnd := t.hwnd
	paused := t.status.Paused
	t.mu.Unlock()
	if hwnd == 0 {
		return
	}

	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer func() {
		_, _, _ = procDestroyMenu.Call(hMenu)
	}()

	pauseLabel := "Pause Sync (1 Hour)"
	if paused {
		pauseLabel = "Resume Sync"
	}

	appendMenuItem(hMenu, mfString, menuIDOpenUI, "Open OpenTally Bridge UI")
	appendMenuItem(hMenu, mfString, menuIDSyncNow, "Sync Now")
	appendMenuItem(hMenu, mfString, menuIDTogglePause, pauseLabel)
	appendMenuItem(hMenu, mfString, menuIDBackupNow, "Take Backup Now")
	appendMenuItem(hMenu, mfSeparator, 0, "")
	appendMenuItem(hMenu, mfString, menuIDQuit, "Quit")

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(uintptr(hwnd))
	_, _, _ = procTrackPopupMenu.Call(hMenu, tpmRightButton|tpmBottomAlign, uintptr(pt.X), uintptr(pt.Y), 0, uintptr(hwnd), 0)
	_, _, _ = procPostMessageW.Call(uintptr(hwnd), wmNull, 0, 0)
}

func trayWndProc(hwndRaw uintptr, uMsg uint32, wParam, lParam uintptr) uintptr {
	hwnd := windows.Handle(hwndRaw)
	activeTrayMu.RLock()
	ctrl := activeTrays[hwnd]
	activeTrayMu.RUnlock()

	if ctrl != nil {
		switch uMsg {
		case wmTrayCallback:
			switch uint32(lParam & 0xFFFF) {
			case wmLButtonDblClk:
				ctrl.invokeOpenUI()
				return 0
			case wmRButtonUp:
				ctrl.showContextMenu()
				return 0
			}
		case wmUpdateStatus:
			_ = ctrl.addOrModifyIcon(nimModify)
			return 0
		case wmPowerBroadcast:
			if wParam == pbtApmResumeAutomatic || wParam == pbtApmResumeSuspend {
				if ctrl.cb.OnPowerResume != nil {
					go ctrl.cb.OnPowerResume()
				}
			}
			return 1
		case wmCommand:
			switch uint32(wParam & 0xFFFF) {
			case menuIDOpenUI:
				ctrl.invokeOpenUI()
			case menuIDSyncNow:
				if ctrl.cb.OnSyncNow != nil {
					go ctrl.cb.OnSyncNow()
				}
			case menuIDTogglePause:
				if ctrl.cb.OnTogglePause != nil {
					go ctrl.cb.OnTogglePause()
				}
			case menuIDBackupNow:
				if ctrl.cb.OnBackupNow != nil {
					go ctrl.cb.OnBackupNow()
				}
			case menuIDQuit:
				if ctrl.cb.OnQuit != nil {
					go ctrl.cb.OnQuit()
				}
				_, _, _ = procDestroyWindow.Call(hwndRaw)
			}
			return 0
		case wmClose:
			_, _, _ = procDestroyWindow.Call(hwndRaw)
			return 0
		case wmDestroy:
			_, _, _ = procPostQuitMessage.Call(0)
			return 0
		}
	}

	ret, _, _ := procDefWindowProcW.Call(hwndRaw, uintptr(uMsg), wParam, lParam)
	return ret
}

func (t *winTrayController) invokeOpenUI() {
	if t.cb.OnOpenUI != nil {
		go t.cb.OnOpenUI()
		return
	}
	t.mu.Lock()
	u := t.status.LocalUIURL
	t.mu.Unlock()
	if u != "" {
		go func() {
			_ = OpenBrowser(u)
		}()
	}
}

// OpenBrowser opens a local HTTP URL in the default Windows browser via ShellExecuteW.
func OpenBrowser(rawURL string) error {
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(rawURL)
	if err != nil {
		return err
	}
	r, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(target)),
		0,
		0,
		swShowNormal,
	)
	if r <= 32 {
		return fmt.Errorf("tray: ShellExecuteW failed (%d): %w", r, callErr)
	}
	return nil
}

func appendMenuItem(hMenu uintptr, flags uint32, id uintptr, label string) {
	if flags&mfSeparator != 0 {
		_, _, _ = procAppendMenuW.Call(hMenu, uintptr(flags), 0, 0)
		return
	}
	txt, err := windows.UTF16PtrFromString(label)
	if err != nil {
		return
	}
	_, _, _ = procAppendMenuW.Call(hMenu, uintptr(flags), id, uintptr(unsafe.Pointer(txt)))
}

func copyUTF16Fixed(dst []uint16, src string) {
	u16, err := windows.UTF16FromString(src)
	if err != nil || len(dst) == 0 {
		return
	}
	max := len(dst) - 1
	if len(u16)-1 < max {
		max = len(u16) - 1
	}
	copy(dst[:max], u16[:max])
	dst[max] = 0
}
