//go:build windows

package backup

import (
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// findRunningTallyIniPaths inspects running tally.exe processes via Win32
// CreateToolhelp32Snapshot + QueryFullProcessImageNameW and returns sibling
// UserTally.ini / tally.ini candidate paths.
func findRunningTallyIniPaths() []string {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil
	}

	var out []string
	seen := make(map[string]struct{})
	for {
		exe := strings.ToLower(windows.UTF16ToString(entry.ExeFile[:]))
		if exe == "tally.exe" || exe == "tallyprime.exe" {
			if dir := queryProcessDir(entry.ProcessID); dir != "" {
				for _, name := range []string{"UserTally.ini", "tally.ini"} {
					p := filepath.Join(dir, name)
					key := strings.ToLower(p)
					if _, dup := seen[key]; !dup {
						seen[key] = struct{}{}
						out = append(out, p)
					}
				}
			}
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return out
}

func queryProcessDir(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return filepath.Dir(windows.UTF16ToString(buf[:size]))
}
