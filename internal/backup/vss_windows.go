//go:build windows

package backup

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	coinitMultithreaded   = 0x0
	rpcEChangedMode       = 0x80010106
	vssCtxBackup          = 0
	vssBtCopy             = 5
	vssObjectSnapshotSet  = 2
	vssSAsyncFinished     = 0x0004230A
	vssSAsyncPending      = 0x00042309
	driveFixed            = 3
	vssWaitTimeoutMs      = 60_000
)

var (
	modOle32                       = windows.NewLazySystemDLL("ole32.dll")
	procCoInitializeEx             = modOle32.NewProc("CoInitializeEx")
	procCoUninitialize             = modOle32.NewProc("CoUninitialize")
	procCoTaskMemFree              = modOle32.NewProc("CoTaskMemFree")

	modVssAPI                      = windows.NewLazySystemDLL("vssapi.dll")
	procCreateVssComponentsInt     = modVssAPI.NewProc("CreateVssBackupComponentsInternal")
	procCreateVssComponentsMangled = modVssAPI.NewProc("?CreateVssBackupComponents@@YAJPEAPEAVIVssBackupComponents@@@Z")
	procFreeSnapshotPropsInt       = modVssAPI.NewProc("VssFreeSnapshotPropertiesInternal")

	modKernel32VSS                 = windows.NewLazySystemDLL("kernel32.dll")
	procGetVolumePathNameW         = modKernel32VSS.NewProc("GetVolumePathNameW")
	procGetDriveTypeW              = modKernel32VSS.NewProc("GetDriveTypeW")
	procGetVolumeInformationW      = modKernel32VSS.NewProc("GetVolumeInformationW")
)

type vssGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

func (g vssGUID) String() string {
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		g.Data1, g.Data2, g.Data3,
		g.Data4[0], g.Data4[1],
		g.Data4[2], g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7],
	)
}

// vssBackupComponentsVtbl maps Windows SDK vsbackup.h IVssBackupComponents COM vtable slots.
type vssBackupComponentsVtbl struct {
	QueryInterface              uintptr // 0
	AddRef                      uintptr // 1
	Release                     uintptr // 2
	GetWriterComponentsCount    uintptr // 3
	GetWriterComponents         uintptr // 4
	InitializeForBackup         uintptr // 5
	SetBackupState              uintptr // 6
	InitializeForRestore        uintptr // 7
	SetRestoreState             uintptr // 8
	GatherWriterMetadata        uintptr // 9
	GetWriterMetadataCount      uintptr // 10
	GetWriterMetadata           uintptr // 11
	FreeWriterMetadata          uintptr // 12
	AddComponent                uintptr // 13
	PrepareForBackup            uintptr // 14
	AbortBackup                 uintptr // 15
	GatherWriterStatus          uintptr // 16
	GetWriterStatusCount        uintptr // 17
	FreeWriterStatus            uintptr // 18
	GetWriterStatus             uintptr // 19
	SetBackupSucceeded          uintptr // 20
	SetBackupOptions            uintptr // 21
	SetSelectedForRestore       uintptr // 22
	SetRestoreOptions           uintptr // 23
	SetAdditionalRestores       uintptr // 24
	SetBackupStamp              uintptr // 25
	SaveAsXML                   uintptr // 26
	BackupComplete              uintptr // 27
	AddAlternativeLocationMap   uintptr // 28
	AddRestoreSubcomponent      uintptr // 29
	SetFileRestoreStatus        uintptr // 30
	AddNewTarget                uintptr // 31
	SetRangesFilePath           uintptr // 32
	PreRestore                  uintptr // 33
	PostRestore                 uintptr // 34
	SetContext                  uintptr // 35
	StartSnapshotSet            uintptr // 36
	AddToSnapshotSet            uintptr // 37
	DoSnapshotSet               uintptr // 38
	DeleteSnapshots             uintptr // 39
	ImportSnapshots             uintptr // 40
	BreakSnapshotSet            uintptr // 41
	GetSnapshotProperties       uintptr // 42
}

type iVssBackupComponents struct {
	vtbl *vssBackupComponentsVtbl
}

type vssAsyncVtbl struct {
	QueryInterface uintptr // 0
	AddRef         uintptr // 1
	Release        uintptr // 2
	Cancel         uintptr // 3
	Wait           uintptr // 4
	QueryStatus    uintptr // 5
}

type iVssAsync struct {
	vtbl *vssAsyncVtbl
}

// vssSnapshotProp matches Windows SDK VSS_SNAPSHOT_PROP layout on 64-bit Windows.
type vssSnapshotProp struct {
	SnapshotID           vssGUID
	SnapshotSetID        vssGUID
	SnapshotsCount       int32
	_pad0                int32
	SnapshotDeviceObject *uint16
	OriginalVolumeName   *uint16
	OriginatingMachine   *uint16
	ServiceMachine       *uint16
	ExposedName          *uint16
	ExposedPath          *uint16
	ProviderID           vssGUID
	SnapshotAttributes   int32
	_pad1                int32
	CreationTimestamp    int64
	Status               int32
	_pad2                int32
}

// IsVSSSupported returns true only when running elevated on a local fixed NTFS volume.
// UNC shares (\\server\share) and non-elevated user sessions cleanly fall back to Mode B.
func IsVSSSupported(localDir string) bool {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return false
	}
	clean := strings.TrimSpace(localDir)
	if clean == "" || strings.HasPrefix(clean, `\\`) {
		return false
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return false
	}
	_, err := resolveLocalNTFSVolume(clean)
	return err == nil
}

// CreateVSSSnapshot creates an atomic NTFS Volume Shadow Copy via pure-Go COM calls
// into vssapi.dll + ole32.dll (zero CGO, works on Windows 10/11 Home/Pro & Server).
// The returned VSSSnapshot guarantees DeleteSnapshots + Release on Close().
func CreateVSSSnapshot(ctx context.Context, localDir string) (*VSSSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !IsVSSSupported(localDir) {
		return nil, ErrVSSUnsupported
	}
	volRoot, err := resolveLocalNTFSVolume(localDir)
	if err != nil {
		return nil, err
	}

	hr, _, _ := procCoInitializeEx.Call(0, coinitMultithreaded)
	comInit := false
	if hr == 0 || hr == 1 {
		comInit = true
	} else if uint32(hr) != rpcEChangedMode {
		return nil, fmt.Errorf("backup: vss CoInitializeEx failed: 0x%08x", uint32(hr))
	}

	var vss *iVssBackupComponents
	createProc := procCreateVssComponentsInt
	if createProc.Find() != nil {
		createProc = procCreateVssComponentsMangled
		if err := createProc.Find(); err != nil {
			if comInit {
				_, _, _ = procCoUninitialize.Call()
			}
			return nil, fmt.Errorf("backup: vssapi.dll CreateVssBackupComponents unavailable: %w", err)
		}
	}

	hr, _, _ = createProc.Call(uintptr(unsafe.Pointer(&vss)))
	if int32(hr) < 0 || vss == nil {
		if comInit {
			_, _, _ = procCoUninitialize.Call()
		}
		return nil, fmt.Errorf("backup: CreateVssBackupComponents failed: 0x%08x", uint32(hr))
	}

	var setID vssGUID
	var setCreated bool
	var released bool
	cleanup := func() error {
		if released {
			return nil
		}
		released = true
		var firstErr error
		if vss != nil {
			if setCreated {
				var asyncComplete *iVssAsync
				if h2, _, _ := syscall.SyscallN(vss.vtbl.BackupComplete, uintptr(unsafe.Pointer(vss)), uintptr(unsafe.Pointer(&asyncComplete))); int32(h2) >= 0 && asyncComplete != nil {
					_ = waitAndReleaseAsync(ctx, asyncComplete)
				}
				var deletedCount int32
				var nonDeletedID vssGUID
				// DeleteSnapshots(VSS_ID SourceObjectId, VSS_OBJECT_TYPE eSourceObjectType, BOOL bForceDelete, LONG* plDeletedSnapshots, VSS_ID* pNondeletedSnapshotID)
				// On x64 Windows ABI, 16-byte struct by value (VSS_ID) is passed by pointer.
				hDel, _, _ := syscall.SyscallN(
					vss.vtbl.DeleteSnapshots,
					uintptr(unsafe.Pointer(vss)),
					uintptr(unsafe.Pointer(&setID)),
					uintptr(vssObjectSnapshotSet),
					1,
					uintptr(unsafe.Pointer(&deletedCount)),
					uintptr(unsafe.Pointer(&nonDeletedID)),
				)
				if int32(hDel) < 0 {
					firstErr = fmt.Errorf("backup: vss DeleteSnapshots failed: 0x%08x", uint32(hDel))
				}
			}
			_, _, _ = syscall.SyscallN(vss.vtbl.Release, uintptr(unsafe.Pointer(vss)))
			vss = nil
		}
		if comInit {
			_, _, _ = procCoUninitialize.Call()
			comInit = false
		}
		return firstErr
	}

	fail := func(step string, code uintptr) (*VSSSnapshot, error) {
		_ = cleanup()
		return nil, fmt.Errorf("backup: vss %s failed: 0x%08x", step, uint32(code))
	}

	// 1. InitializeForBackup(NULL)
	if hr, _, _ = syscall.SyscallN(vss.vtbl.InitializeForBackup, uintptr(unsafe.Pointer(vss)), 0); int32(hr) < 0 {
		return fail("InitializeForBackup", hr)
	}
	// 2. SetContext(VSS_CTX_BACKUP)
	if hr, _, _ = syscall.SyscallN(vss.vtbl.SetContext, uintptr(unsafe.Pointer(vss)), uintptr(vssCtxBackup)); int32(hr) < 0 {
		return fail("SetContext", hr)
	}
	// 3. SetBackupState(false, false, VSS_BT_COPY, false)
	if hr, _, _ = syscall.SyscallN(vss.vtbl.SetBackupState, uintptr(unsafe.Pointer(vss)), 0, 0, uintptr(vssBtCopy), 0); int32(hr) < 0 {
		return fail("SetBackupState", hr)
	}

	// 4. GatherWriterMetadata
	var asyncMeta *iVssAsync
	if hr, _, _ = syscall.SyscallN(vss.vtbl.GatherWriterMetadata, uintptr(unsafe.Pointer(vss)), uintptr(unsafe.Pointer(&asyncMeta))); int32(hr) < 0 {
		return fail("GatherWriterMetadata", hr)
	}
	if err := waitAndReleaseAsync(ctx, asyncMeta); err != nil {
		_ = cleanup()
		return nil, fmt.Errorf("backup: vss GatherWriterMetadata wait: %w", err)
	}

	// 5. StartSnapshotSet(&setID)
	if hr, _, _ = syscall.SyscallN(vss.vtbl.StartSnapshotSet, uintptr(unsafe.Pointer(vss)), uintptr(unsafe.Pointer(&setID))); int32(hr) < 0 {
		return fail("StartSnapshotSet", hr)
	}
	setCreated = true

	// 6. AddToSnapshotSet(volumeRoot, GUID_NULL, &snapID)
	volUTF16, err := windows.UTF16PtrFromString(volRoot)
	if err != nil {
		_ = cleanup()
		return nil, err
	}
	var nullProvider vssGUID
	var snapID vssGUID
	if hr, _, _ = syscall.SyscallN(
		vss.vtbl.AddToSnapshotSet,
		uintptr(unsafe.Pointer(vss)),
		uintptr(unsafe.Pointer(volUTF16)),
		uintptr(unsafe.Pointer(&nullProvider)),
		uintptr(unsafe.Pointer(&snapID)),
	); int32(hr) < 0 {
		return fail("AddToSnapshotSet", hr)
	}

	// 7. PrepareForBackup
	var asyncPrep *iVssAsync
	if hr, _, _ = syscall.SyscallN(vss.vtbl.PrepareForBackup, uintptr(unsafe.Pointer(vss)), uintptr(unsafe.Pointer(&asyncPrep))); int32(hr) < 0 {
		return fail("PrepareForBackup", hr)
	}
	if err := waitAndReleaseAsync(ctx, asyncPrep); err != nil {
		_ = cleanup()
		return nil, fmt.Errorf("backup: vss PrepareForBackup wait: %w", err)
	}

	// 8. DoSnapshotSet
	var asyncSnap *iVssAsync
	if hr, _, _ = syscall.SyscallN(vss.vtbl.DoSnapshotSet, uintptr(unsafe.Pointer(vss)), uintptr(unsafe.Pointer(&asyncSnap))); int32(hr) < 0 {
		return fail("DoSnapshotSet", hr)
	}
	if err := waitAndReleaseAsync(ctx, asyncSnap); err != nil {
		_ = cleanup()
		return nil, fmt.Errorf("backup: vss DoSnapshotSet wait: %w", err)
	}

	// 9. GetSnapshotProperties(snapID, &prop)
	var prop vssSnapshotProp
	if hr, _, _ = syscall.SyscallN(
		vss.vtbl.GetSnapshotProperties,
		uintptr(unsafe.Pointer(vss)),
		uintptr(unsafe.Pointer(&snapID)),
		uintptr(unsafe.Pointer(&prop)),
	); int32(hr) < 0 {
		return fail("GetSnapshotProperties", hr)
	}

	devicePath := ""
	if prop.SnapshotDeviceObject != nil {
		devicePath = windows.UTF16PtrToString(prop.SnapshotDeviceObject)
	}
	freeSnapshotProp(&prop)

	if devicePath == "" {
		_ = cleanup()
		return nil, fmt.Errorf("backup: vss returned empty SnapshotDeviceObject")
	}

	return &VSSSnapshot{
		SnapshotID: snapID.String(),
		SetID:      setID.String(),
		DevicePath: devicePath,
		VolumeRoot: volRoot,
		cleanupFn:  cleanup,
	}, nil
}

func waitAndReleaseAsync(ctx context.Context, async *iVssAsync) error {
	if async == nil {
		return nil
	}
	defer func() {
		_, _, _ = syscall.SyscallN(async.vtbl.Release, uintptr(unsafe.Pointer(async)))
	}()

	if err := ctx.Err(); err != nil {
		_, _, _ = syscall.SyscallN(async.vtbl.Cancel, uintptr(unsafe.Pointer(async)))
		return err
	}
	hr, _, _ := syscall.SyscallN(async.vtbl.Wait, uintptr(unsafe.Pointer(async)), uintptr(vssWaitTimeoutMs))
	if int32(hr) < 0 {
		return fmt.Errorf("IVssAsync::Wait returned 0x%08x", uint32(hr))
	}
	var status int32
	hr, _, _ = syscall.SyscallN(async.vtbl.QueryStatus, uintptr(unsafe.Pointer(async)), uintptr(unsafe.Pointer(&status)), 0)
	if int32(hr) < 0 {
		return fmt.Errorf("IVssAsync::QueryStatus returned 0x%08x", uint32(hr))
	}
	if uint32(status) != vssSAsyncFinished && status != 0 {
		if uint32(status) == vssSAsyncPending {
			_, _, _ = syscall.SyscallN(async.vtbl.Cancel, uintptr(unsafe.Pointer(async)))
			return fmt.Errorf("IVssAsync timed out (pending)")
		}
		return fmt.Errorf("IVssAsync finished with status 0x%08x", uint32(status))
	}
	return nil
}

func freeSnapshotProp(prop *vssSnapshotProp) {
	if prop == nil {
		return
	}
	if procFreeSnapshotPropsInt.Find() == nil {
		_, _, _ = procFreeSnapshotPropsInt.Call(uintptr(unsafe.Pointer(prop)))
		return
	}
	ptrs := []*uint16{
		prop.SnapshotDeviceObject,
		prop.OriginalVolumeName,
		prop.OriginatingMachine,
		prop.ServiceMachine,
		prop.ExposedName,
		prop.ExposedPath,
	}
	for _, p := range ptrs {
		if p != nil {
			_, _, _ = procCoTaskMemFree.Call(uintptr(unsafe.Pointer(p)))
		}
	}
}

func resolveLocalNTFSVolume(localDir string) (string, error) {
	abs, err := filepath.Abs(localDir)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(abs, `\\`) {
		return "", ErrVSSUnsupported
	}
	srcUTF16, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return "", err
	}
	volBuf := make([]uint16, windows.MAX_PATH+1)
	r1, _, callErr := procGetVolumePathNameW.Call(
		uintptr(unsafe.Pointer(srcUTF16)),
		uintptr(unsafe.Pointer(&volBuf[0])),
		uintptr(len(volBuf)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("backup: GetVolumePathNameW failed: %w", callErr)
	}
	volRoot := windows.UTF16ToString(volBuf)
	volUTF16, err := windows.UTF16PtrFromString(volRoot)
	if err != nil {
		return "", err
	}

	driveType, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(volUTF16)))
	if driveType != driveFixed {
		return "", ErrVSSUnsupported
	}

	fsNameBuf := make([]uint16, 64)
	r2, _, _ := procGetVolumeInformationW.Call(
		uintptr(unsafe.Pointer(volUTF16)),
		0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&fsNameBuf[0])),
		uintptr(len(fsNameBuf)),
	)
	if r2 == 0 {
		return "", ErrVSSUnsupported
	}
	if !strings.EqualFold(windows.UTF16ToString(fsNameBuf), "NTFS") {
		return "", ErrVSSUnsupported
	}
	return volRoot, nil
}
