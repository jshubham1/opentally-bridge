package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestBuildSysoAndLinkWindowsPE(t *testing.T) {
	meta := DefaultMetadata("1.0.3")
	syso, err := BuildSyso(meta)
	if err != nil {
		t.Fatalf("BuildSyso failed: %v", err)
	}
	if len(syso) < 1024 {
		t.Fatalf("syso unexpectedly small: %d bytes", len(syso))
	}

	// Verify deterministic output.
	syso2, err := BuildSyso(meta)
	if err != nil {
		t.Fatalf("second BuildSyso failed: %v", err)
	}
	if string(syso) != string(syso2) {
		t.Fatal("BuildSyso output is not deterministic")
	}

	// Compile a real Windows amd64 PE linking the generated .syso and parse it via debug/pe.
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module example.com/winrestest\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "rsrc_windows_amd64.syso"), syso, 0o644); err != nil {
		t.Fatal(err)
	}

	outExe := filepath.Join(tmp, "test.exe")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags=-H=windowsgui", "-o", outExe, ".")
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=windows", "GOARCH=amd64")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build windows PE failed: %v\n%s", err, string(out))
	}

	rep, err := VerifyPE(outExe, "proprietary-vendor-sentinel")
	if err != nil {
		t.Fatalf("VerifyPE failed: %v", err)
	}
	if rep.FixedFileVersion != "1.0.3.0" {
		t.Fatalf("expected FixedFileVersion 1.0.3.0, got %q", rep.FixedFileVersion)
	}
	if rep.VersionStrings["FileVersion"] != "1.0.3.0" {
		t.Fatalf("expected FileVersion 1.0.3.0, got %q", rep.VersionStrings["FileVersion"])
	}
	if rep.VersionStrings["ProductName"] != "OpenTally Bridge" {
		t.Fatalf("expected ProductName OpenTally Bridge, got %q", rep.VersionStrings["ProductName"])
	}
	if rep.VersionStrings["OriginalFilename"] != "opentally-bridge.exe" {
		t.Fatalf("expected OriginalFilename opentally-bridge.exe, got %q", rep.VersionStrings["OriginalFilename"])
	}
	if rep.ExecutionLevel != "asInvoker" {
		t.Fatalf("expected asInvoker, got %q", rep.ExecutionLevel)
	}
	if rep.ManifestAssembly != "OpenTally.Bridge" {
		t.Fatalf("expected OpenTally.Bridge, got %q", rep.ManifestAssembly)
	}
	if rep.ActiveCodePage != "UTF-8" {
		t.Fatalf("expected ActiveCodePage UTF-8, got %q", rep.ActiveCodePage)
	}
	if len(rep.IconSizes) != 4 || rep.IconSizes[0] != 16 || rep.IconSizes[1] != 32 || rep.IconSizes[2] != 48 || rep.IconSizes[3] != 256 {
		t.Fatalf("expected icon sizes [16 32 48 256], got %v", rep.IconSizes)
	}
	if rep.GroupIconEntries != 4 {
		t.Fatalf("expected 4 RT_GROUP_ICON entries, got %d", rep.GroupIconEntries)
	}
}

func TestVerifyDistWindowsBinaryIfPresent(t *testing.T) {
	exePath := filepath.Join("..", "..", "dist", "opentally-bridge.exe")
	if _, err := os.Stat(exePath); err != nil {
		t.Skipf("dist/opentally-bridge.exe not present (%v); skipping dist PE check", err)
	}
	rep, err := VerifyPE(exePath)
	if err != nil {
		t.Fatalf("VerifyPE(%s) failed: %v", exePath, err)
	}
	if rep.ExecutionLevel != "asInvoker" || rep.VersionStrings["ProductName"] != "OpenTally Bridge" {
		t.Fatalf("unexpected dist PE report: %+v", rep)
	}
}
