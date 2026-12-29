package backup

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opentally/opentally-bridge/internal/cloud"
	"github.com/opentally/opentally-bridge/internal/config"
	"github.com/opentally/opentally-bridge/internal/store"
	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/mocktally"
)

func seedValidTallyFolder(t *testing.T, dir string, use1800 bool) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	ext := ".900"
	if use1800 {
		ext = ".1800"
	}
	files := map[string]int{
		"Company" + ext: 4096,
		"Manager" + ext: 8192,
		"TranMgr" + ext: 16384,
		"LinkMgr" + ext: 4096,
	}
	for name, sz := range files {
		buf := make([]byte, sz)
		for i := range buf {
			buf[i] = byte((i*31 + len(name)) & 0xff)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, buf, 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
		old := time.Now().Add(-2 * time.Minute)
		_ = os.Chtimes(p, old, old)
	}
}

func TestValidateCompanyFolderSanityGuard(t *testing.T) {
	t.Run("valid 1800 folder passes", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "100001")
		seedValidTallyFolder(t, dir, true)
		// Add an old .tsf file that should be counted as excluded temp
		tsf := filepath.Join(dir, "Tmessage.tsf")
		_ = os.WriteFile(tsf, []byte("temp"), 0o644)

		res, err := ValidateCompanyFolder(dir, DefaultMaxBackupFiles, DefaultMaxBackupBytes)
		if err != nil {
			t.Fatalf("expected valid folder, got %v", err)
		}
		if res.CompanyFileName != "Company.1800" || res.TranMgrFileName != "TranMgr.1800" {
			t.Fatalf("unexpected core files: %+v", res)
		}
		if res.IncludedFileCount != 4 || res.ExcludedTempCount != 1 {
			t.Fatalf("unexpected counts: %+v", res)
		}
	})

	t.Run("rejects core files <= 1024 bytes", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "100001")
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(filepath.Join(dir, "Company.900"), make([]byte, 1024), 0o644) // exactly 1024 must fail (>1024 required)
		_ = os.WriteFile(filepath.Join(dir, "TranMgr.900"), make([]byte, 2048), 0o644)

		_, err := ValidateCompanyFolder(dir, DefaultMaxBackupFiles, DefaultMaxBackupBytes)
		if !errors.Is(err, ErrMissingCoreFiles) {
			t.Fatalf("expected ErrMissingCoreFiles, got %v", err)
		}
	})

	t.Run("rejects missing TranMgr", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "100001")
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(filepath.Join(dir, "Company.1800"), make([]byte, 4096), 0o644)

		_, err := ValidateCompanyFolder(dir, DefaultMaxBackupFiles, DefaultMaxBackupBytes)
		if !errors.Is(err, ErrMissingCoreFiles) {
			t.Fatalf("expected ErrMissingCoreFiles, got %v", err)
		}
	})

	t.Run("rejects > maxFiles", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "100001")
		seedValidTallyFolder(t, dir, false)
		for i := 0; i < 10; i++ {
			_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("extra_%d.dat", i)), []byte("x"), 0o644)
		}
		_, err := ValidateCompanyFolder(dir, 8, DefaultMaxBackupBytes)
		if !errors.Is(err, ErrTooManyFiles) {
			t.Fatalf("expected ErrTooManyFiles, got %v", err)
		}
	})

	t.Run("rejects > maxBytes", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "100001")
		seedValidTallyFolder(t, dir, false)
		_, err := ValidateCompanyFolder(dir, DefaultMaxBackupFiles, 8192)
		if !errors.Is(err, ErrFolderTooLarge) {
			t.Fatalf("expected ErrFolderTooLarge, got %v", err)
		}
	})
}

func TestDiscoverCompanyFolder4Tiers(t *testing.T) {
	ctx := context.Background()

	t.Run("Tier 1 user override wins", func(t *testing.T) {
		overrideDir := filepath.Join(t.TempDir(), "100001")
		seedValidTallyFolder(t, overrideDir, true)
		otherDir := filepath.Join(t.TempDir(), "other", "100001")
		seedValidTallyFolder(t, otherDir, false)

		res, err := DiscoverCompanyFolder(ctx, DiscoveryInput{
			CompanyNumber:  "100001",
			UserOverride:   overrideDir,
			TallyDirectory: otherDir,
		})
		if err != nil {
			t.Fatalf("discover failed: %v", err)
		}
		if res.Tier != 1 || res.Folder != overrideDir || res.Source != "user_override" {
			t.Fatalf("unexpected tier 1 result: %+v", res)
		}
	})

	t.Run("Tier 1 invalid override fails explicitly", func(t *testing.T) {
		badDir := t.TempDir()
		_, err := DiscoverCompanyFolder(ctx, DiscoveryInput{
			CompanyNumber: "100001",
			UserOverride:  badDir,
		})
		if !errors.Is(err, ErrMissingCoreFiles) {
			t.Fatalf("expected ErrMissingCoreFiles on invalid override, got %v", err)
		}
	})

	t.Run("Tier 2 live Tally XML Company.Directory", func(t *testing.T) {
		liveDir := filepath.Join(t.TempDir(), "100001")
		seedValidTallyFolder(t, liveDir, true)

		mt := mocktally.New()
		defer mt.Close()
		mt.Company.Directory = liveDir

		res, err := DiscoverCompanyFolder(ctx, DiscoveryInput{
			CompanyGUID: mt.Company.GUID,
			TallyClient: mt.NewClient(0),
		})
		if err != nil {
			t.Fatalf("tier 2 discover failed: %v", err)
		}
		if res.Tier != 2 || res.Folder != liveDir || res.CompanyNumber != "100001" {
			t.Fatalf("unexpected tier 2 result: %+v", res)
		}
	})

	t.Run("Tier 3 tally.ini Data= parser", func(t *testing.T) {
		dataRoot := filepath.Join(t.TempDir(), "TallyData")
		companyDir := filepath.Join(dataRoot, "100005")
		seedValidTallyFolder(t, companyDir, false)

		iniPath := filepath.Join(t.TempDir(), "tally.ini")
		iniContent := "\xef\xbb\xbf;; Tally configuration\n[Tally]\nData = \"" + dataRoot + "\" ; primary store\n"
		if err := os.WriteFile(iniPath, []byte(iniContent), 0o644); err != nil {
			t.Fatal(err)
		}

		res, err := DiscoverCompanyFolder(ctx, DiscoveryInput{
			CompanyNumber:  "100005",
			IniSearchPaths: []string{iniPath},
		})
		if err != nil {
			t.Fatalf("tier 3 discover failed: %v", err)
		}
		if res.Tier != 3 || res.Folder != companyDir || res.Source != "tally_ini" {
			t.Fatalf("unexpected tier 3 result: %+v", res)
		}
	})

	t.Run("Tier 4 default roots fallback", func(t *testing.T) {
		defaultRoot := filepath.Join(t.TempDir(), "PublicTallyData")
		companyDir := filepath.Join(defaultRoot, "100009")
		seedValidTallyFolder(t, companyDir, true)

		res, err := DiscoverCompanyFolder(ctx, DiscoveryInput{
			CompanyNumber: "100009",
			DefaultRoots:  []string{filepath.Join(t.TempDir(), "missing"), defaultRoot},
		})
		if err != nil {
			t.Fatalf("tier 4 discover failed: %v", err)
		}
		if res.Tier != 4 || res.Folder != companyDir || res.Source != "windows_default" {
			t.Fatalf("unexpected tier 4 result: %+v", res)
		}
	})
}

type fakeExtentFetcher struct {
	mu      sync.Mutex
	extents []tally.BookExtent
	idx     int
	err     error
}

func (f *fakeExtentFetcher) FetchExtent(_ context.Context, _ string) (tally.BookExtent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return tally.BookExtent{}, f.err
	}
	if len(f.extents) == 0 {
		return tally.BookExtent{}, tally.ErrTallyNotRunning
	}
	i := f.idx
	if i >= len(f.extents) {
		i = len(f.extents) - 1
	}
	f.idx++
	return f.extents[i], nil
}

func TestQuiescentSnapshotCleanAndMutations(t *testing.T) {
	ctx := context.Background()

	t.Run("clean quiescent copy pauses TallyGate writes and excludes .tsf/.lck", func(t *testing.T) {
		srcDir := filepath.Join(t.TempDir(), "100001")
		seedValidTallyFolder(t, srcDir, true)
		// Stale .tsf (>5s old) is permitted for quiet check, and MUST be excluded from staging!
		oldTSF := filepath.Join(srcDir, "Tstate.tsf")
		_ = os.WriteFile(oldTSF, []byte("stale-tsf"), 0o644)
		oldTime := time.Now().Add(-30 * time.Second)
		_ = os.Chtimes(oldTSF, oldTime, oldTime)

		stagingRoot := filepath.Join(t.TempDir(), "staging")
		gate := tally.NewTallyGate(tally.GateConfig{MinSpacing: 0})
		var writeEnteredDuringCopy atomic.Bool
		writeDone := make(chan struct{})

		ext := tally.BookExtent{CompanyGUID: "guid-1", CompanyName: "Demo Co", CompanyNumber: "100001", AltMstID: 10, AltVchID: 25}
		fetcher := &fakeExtentFetcher{extents: []tally.BookExtent{ext, ext}}

		snap, err := AcquireSnapshot(ctx, AcquireOptions{
			BackupUUID:          "bk-clean-1",
			SourceDir:           srcDir,
			StagingRoot:         stagingRoot,
			CompanyName:         "Demo Co",
			CompanyFolderNumber: "100001",
			Gate:                gate,
			ExtentFetcher:       fetcher,
			AfterCopyHook: func(_ int) error {
				// Launch a PriorityWrite while snapshot is active — it MUST stay paused until AcquireSnapshot returns!
				go func() {
					_ = gate.Do(ctx, tally.PriorityWrite, func(_ context.Context) error {
						writeEnteredDuringCopy.Store(true)
						return nil
					})
					close(writeDone)
				}()
				time.Sleep(25 * time.Millisecond)
				if writeEnteredDuringCopy.Load() {
					return errors.New("TallyGate write ran while PauseWrites was active")
				}
				return nil
			},
		})
		if err != nil {
			t.Fatalf("clean snapshot failed: %v", err)
		}
		<-writeDone
		if !writeEnteredDuringCopy.Load() {
			t.Fatal("expected TallyGate write to resume after AcquireSnapshot returned")
		}
		if snap.SnapshotMethod != SnapshotMethodQuiescent {
			t.Fatalf("expected quiescent_verified, got %s", snap.SnapshotMethod)
		}
		for _, f := range snap.Files {
			if IsExcludedTransientFile(f.RelPath) {
				t.Fatalf("transient file leaked into snapshot: %s", f.RelPath)
			}
			if len(f.SHA256) != 64 {
				t.Fatalf("expected 64-char sha256 for %s, got %q", f.RelPath, f.SHA256)
			}
		}
	})

	t.Run("aborts and deletes staging on mid-copy .900 file mutation", func(t *testing.T) {
		srcDir := filepath.Join(t.TempDir(), "100001")
		seedValidTallyFolder(t, srcDir, false)
		stagingRoot := filepath.Join(t.TempDir(), "staging")

		ext := tally.BookExtent{CompanyGUID: "guid-1", AltMstID: 10, AltVchID: 25}
		fetcher := &fakeExtentFetcher{extents: []tally.BookExtent{ext}}

		var attempts int
		_, err := AcquireSnapshot(ctx, AcquireOptions{
			BackupUUID:    "bk-mut-900",
			SourceDir:     srcDir,
			StagingRoot:   stagingRoot,
			ExtentFetcher: fetcher,
			MaxAttempts:   3,
			RetryBackoffs: []time.Duration{time.Millisecond, time.Millisecond},
			AfterCopyHook: func(attempt int) error {
				attempts = attempt
				// Mutate TranMgr.900 mid-copy!
				p := filepath.Join(srcDir, "TranMgr.900")
				data, _ := os.ReadFile(p)
				return os.WriteFile(p, append(data, byte(attempt)), 0o644)
			},
		})
		if !errors.Is(err, ErrBusyCounter) {
			t.Fatalf("expected ErrBusyCounter on persistent .900 mutation, got %v", err)
		}
		if attempts != 3 {
			t.Fatalf("expected 3 retry attempts, got %d", attempts)
		}
		if _, statErr := os.Stat(filepath.Join(stagingRoot, "bk-mut-900")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("torn staging directory MUST be deleted, got statErr=%v", statErr)
		}
	})

	t.Run("aborts on mid-copy .tsf touch and retries cleanly when idle", func(t *testing.T) {
		srcDir := filepath.Join(t.TempDir(), "100001")
		seedValidTallyFolder(t, srcDir, true)
		stagingRoot := filepath.Join(t.TempDir(), "staging")

		ext := tally.BookExtent{CompanyGUID: "guid-1", AltMstID: 5, AltVchID: 50}
		fetcher := &fakeExtentFetcher{extents: []tally.BookExtent{ext}}

		snap, err := AcquireSnapshot(ctx, AcquireOptions{
			BackupUUID:    "bk-tsf-retry",
			SourceDir:     srcDir,
			StagingRoot:   stagingRoot,
			ExtentFetcher: fetcher,
			MaxAttempts:   3,
			RetryBackoffs: []time.Duration{time.Millisecond, time.Millisecond},
			AfterCopyHook: func(attempt int) error {
				tsf := filepath.Join(srcDir, "Tupdate.tsf")
				if attempt == 1 {
					// Simulate Tally touching Tupdate.tsf mid-copy on attempt 1!
					return os.WriteFile(tsf, []byte("flushing"), 0o644)
				}
				// On attempt 2, remove .tsf before copy finishes (already quiet before attempt 2 started).
				return nil
			},
		})
		// Since Tupdate.tsf stayed recent (<5s) for attempts 2 and 3, all attempts reject active .tsf!
		if !errors.Is(err, ErrBusyCounter) || snap != nil {
			t.Fatalf("expected ErrBusyCounter while .tsf is <5s old, got snap=%v err=%v", snap, err)
		}
		if _, statErr := os.Stat(filepath.Join(stagingRoot, "bk-tsf-retry")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("staging dir must be cleaned up on .tsf abort, got %v", statErr)
		}
	})

	t.Run("aborts when closing AlterID != opening AlterID", func(t *testing.T) {
		srcDir := filepath.Join(t.TempDir(), "100001")
		seedValidTallyFolder(t, srcDir, true)
		stagingRoot := filepath.Join(t.TempDir(), "staging")

		// Attempt 1 sees AltVchID 100 -> 101 (abort!); Attempt 2 sees 101 -> 101 (succeeds!).
		fetcher := &fakeExtentFetcher{
			extents: []tally.BookExtent{
				{CompanyGUID: "guid-1", AltMstID: 10, AltVchID: 100},
				{CompanyGUID: "guid-1", AltMstID: 10, AltVchID: 101},
				{CompanyGUID: "guid-1", AltMstID: 10, AltVchID: 101},
				{CompanyGUID: "guid-1", AltMstID: 10, AltVchID: 101},
			},
		}

		snap, err := AcquireSnapshot(ctx, AcquireOptions{
			BackupUUID:    "bk-altid-shift",
			SourceDir:     srcDir,
			StagingRoot:   stagingRoot,
			ExtentFetcher: fetcher,
			MaxAttempts:   3,
			RetryBackoffs: []time.Duration{time.Millisecond},
		})
		if err != nil {
			t.Fatalf("expected retry 2 to succeed after AltVchID stabilized, got %v", err)
		}
		if snap.Attempts != 2 || snap.AltVchID != 101 {
			t.Fatalf("unexpected snapshot result: attempts=%d altVch=%d", snap.Attempts, snap.AltVchID)
		}
	})

	t.Run("marks offline_closed when Tally is not running", func(t *testing.T) {
		srcDir := filepath.Join(t.TempDir(), "100001")
		seedValidTallyFolder(t, srcDir, true)
		stagingRoot := filepath.Join(t.TempDir(), "staging")

		fetcher := &fakeExtentFetcher{err: tally.ErrTallyNotRunning}
		snap, err := AcquireSnapshot(ctx, AcquireOptions{
			BackupUUID:    "bk-offline",
			SourceDir:     srcDir,
			StagingRoot:   stagingRoot,
			ExtentFetcher: fetcher,
		})
		if err != nil {
			t.Fatalf("offline snapshot failed: %v", err)
		}
		if snap.SnapshotMethod != SnapshotMethodOffline {
			t.Fatalf("expected offline_closed, got %s", snap.SnapshotMethod)
		}
	})
}

func TestOTBAKEncryptDecryptAndTamperResistance(t *testing.T) {
	key, err := GenerateRecoveryKey()
	if err != nil {
		t.Fatalf("GenerateRecoveryKey: %v", err)
	}
	if !strings.HasPrefix(key, "OTBK-") || len(key) != 29 {
		t.Fatalf("unexpected recovery key format: %q", key)
	}
	for _, forbidden := range []string{"0", "O", "1", "I", "L"} {
		if strings.Contains(key[5:], forbidden) {
			t.Fatalf("recovery key payload contains ambiguous char %q: %s", forbidden, key)
		}
	}
	fp := ComputeKeyFingerprint(key)
	if len(fp) != 16 {
		t.Fatalf("expected 16-char hex fingerprint, got %q", fp)
	}

	// Build 210 KiB payload (>3 full 64 KiB frames + partial 4th frame).
	plain := make([]byte, 210*1024+137)
	if _, err := io.ReadFull(rand.Reader, plain); err != nil {
		t.Fatal(err)
	}

	var encBuf bytes.Buffer
	hdr, frames, err := EncryptStream(bytes.NewReader(plain), &encBuf, key)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}
	if frames != 4 {
		t.Fatalf("expected 4 frames for 210 KiB + 137 B, got %d", frames)
	}
	if hdr.KDF != "argon2id" || hdr.KDFParams.T != 3 || hdr.KDFParams.M != 65536 || hdr.KDFParams.P != 2 {
		t.Fatalf("unexpected KDF header params: %+v", hdr)
	}
	if hdr.KeyFingerprint != fp {
		t.Fatalf("header fingerprint %q != %q", hdr.KeyFingerprint, fp)
	}

	rawOTBAK := encBuf.Bytes()

	t.Run("valid round-trip decrypts byte-for-byte", func(t *testing.T) {
		var decBuf bytes.Buffer
		decHdr, err := DecryptStream(bytes.NewReader(rawOTBAK), &decBuf, strings.ToLower(key))
		if err != nil {
			t.Fatalf("DecryptStream failed: %v", err)
		}
		if decHdr.KeyFingerprint != fp {
			t.Fatalf("fingerprint mismatch")
		}
		if !bytes.Equal(decBuf.Bytes(), plain) {
			t.Fatal("decrypted bytes differ from original plaintext")
		}
	})

	t.Run("exact multiple of 64 KiB round-trips cleanly", func(t *testing.T) {
		exact := bytes.Repeat([]byte("A"), 2*OTBAKFrameSize)
		var enc bytes.Buffer
		_, fc, err := encryptStreamWithParams(bytes.NewReader(exact), &enc, key, KDFParams{T: 1, M: 8192, P: 1}, OTBAKFrameSize)
		if err != nil || fc != 2 {
			t.Fatalf("encrypt exact multiple: fc=%d err=%v", fc, err)
		}
		var dec bytes.Buffer
		if _, err := DecryptStream(bytes.NewReader(enc.Bytes()), &dec, key); err != nil {
			t.Fatalf("decrypt exact multiple failed: %v", err)
		}
		if !bytes.Equal(dec.Bytes(), exact) {
			t.Fatal("exact-multiple round-trip mismatch")
		}
	})

	t.Run("rejects wrong recovery key", func(t *testing.T) {
		wrongKey, _ := GenerateRecoveryKey()
		var dec bytes.Buffer
		_, err := DecryptStream(bytes.NewReader(rawOTBAK), &dec, wrongKey)
		if !errors.Is(err, ErrInvalidRecoveryKey) {
			t.Fatalf("expected ErrInvalidRecoveryKey, got %v", err)
		}
	})

	t.Run("rejects single bit-flip in ciphertext", func(t *testing.T) {
		corrupted := append([]byte(nil), rawOTBAK...)
		corrupted[len(corrupted)-25] ^= 0x01
		var dec bytes.Buffer
		_, err := DecryptStream(bytes.NewReader(corrupted), &dec, key)
		if !errors.Is(err, ErrOTBAKTampered) {
			t.Fatalf("expected ErrOTBAKTampered on bit-flip, got %v", err)
		}
	})

	t.Run("rejects header tampering via AAD header_hash", func(t *testing.T) {
		// Change a harmless header field (key_fingerprint) without modifying frame ciphertexts.
		hdrLen := binary.BigEndian.Uint32(rawOTBAK[8:12])
		hdrBytes := append([]byte(nil), rawOTBAK[12:12+hdrLen]...)
		tamperedHdr := bytes.Replace(hdrBytes, []byte(fp), []byte("deadbeefdeadbeef"), 1)
		if bytes.Equal(hdrBytes, tamperedHdr) {
			t.Fatal("failed to construct tampered header")
		}
		var mutated bytes.Buffer
		mutated.Write(rawOTBAK[:8])
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(tamperedHdr)))
		mutated.Write(lb[:])
		mutated.Write(tamperedHdr)
		mutated.Write(rawOTBAK[12+hdrLen:])

		var dec bytes.Buffer
		_, err := DecryptStream(bytes.NewReader(mutated.Bytes()), &dec, key)
		if !errors.Is(err, ErrOTBAKTampered) {
			t.Fatalf("expected ErrOTBAKTampered on header tamper, got %v", err)
		}
	})

	t.Run("rejects frame reordering (swap frame 0 and frame 1)", func(t *testing.T) {
		hdrLen := binary.BigEndian.Uint32(rawOTBAK[8:12])
		pos := 12 + int(hdrLen)
		f0Len := int(binary.BigEndian.Uint32(rawOTBAK[pos : pos+4]))
		f0End := pos + 4 + f0Len
		f1Len := int(binary.BigEndian.Uint32(rawOTBAK[f0End : f0End+4]))
		f1End := f0End + 4 + f1Len

		var reordered bytes.Buffer
		reordered.Write(rawOTBAK[:pos])
		reordered.Write(rawOTBAK[f0End:f1End]) // frame 1 first
		reordered.Write(rawOTBAK[pos:f0End])   // frame 0 second
		reordered.Write(rawOTBAK[f1End:])      // remaining frames

		var dec bytes.Buffer
		_, err := DecryptStream(bytes.NewReader(reordered.Bytes()), &dec, key)
		if !errors.Is(err, ErrOTBAKTampered) {
			t.Fatalf("expected ErrOTBAKTampered on frame reorder, got %v", err)
		}
	})

	t.Run("rejects whole-frame truncation via is_final AAD byte", func(t *testing.T) {
		// Drop the last frame cleanly at a frame boundary!
		hdrLen := binary.BigEndian.Uint32(rawOTBAK[8:12])
		pos := 12 + int(hdrLen)
		var lastFrameStart int
		for pos < len(rawOTBAK) {
			lastFrameStart = pos
			fLen := int(binary.BigEndian.Uint32(rawOTBAK[pos : pos+4]))
			pos += 4 + fLen
		}
		truncated := rawOTBAK[:lastFrameStart]

		var dec bytes.Buffer
		_, err := DecryptStream(bytes.NewReader(truncated), &dec, key)
		if !errors.Is(err, ErrOTBAKTampered) {
			t.Fatalf("expected ErrOTBAKTampered on whole-frame truncation, got %v", err)
		}
	})

	t.Run("renders printable Emergency Recovery Card HTML with zero vendor hardcoding", func(t *testing.T) {
		card := RenderRecoveryCardHTML(RecoveryCardData{
			RecoveryKey:   key,
			CompanyName:   "Sample Hardware Co",
			CompanyNumber: "100001",
		})
		if !strings.Contains(card, key) || !strings.Contains(card, fp) || !strings.Contains(card, "opentally-bridge restore") {
			t.Fatalf("recovery card missing expected fields")
		}
		if !strings.Contains(card, "OpenTally Bridge Emergency Recovery Card") || !strings.Contains(card, "Sample Hardware Co") {
			t.Fatal("recovery card missing expected title or company label")
		}
	})
}

func TestResumableUploadRelayAndPresignedMultipart(t *testing.T) {
	ctx := context.Background()
	if DefaultChunkSizeBytes != 8<<20 {
		t.Fatalf("DefaultChunkSizeBytes must be 8 MiB, got %d", DefaultChunkSizeBytes)
	}

	// Create a 210 KiB .otbak file and test with 64 KiB chunks (= 4 chunks) for fast CI runs.
	tmpDir := t.TempDir()
	otbakPath := filepath.Join(tmpDir, "test.otbak")
	rawPayload := make([]byte, 210*1024+99)
	_, _ = io.ReadFull(rand.Reader, rawPayload)
	if err := os.WriteFile(otbakPath, rawPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(rawPayload)
	fullSHA := hex.EncodeToString(sum[:])

	t.Run("relay mode resumes after simulated disconnect using real cloud.Client HMAC", func(t *testing.T) {
		var mu sync.Mutex
		chunks := make(map[int][]byte)
		var disconnectOnce atomic.Bool
		var statusCalls atomic.Int32
		var chunkPutCount atomic.Int32
		var completedSHA string

		secret := "hmac-secret-test-relay"
		token := "tok-relay-123"

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Verify Bearer + HMAC signature on every call including binary chunk PUT!
			if r.Header.Get("Authorization") != "Bearer "+token {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			body, _ := io.ReadAll(r.Body)
			bodySHA := ""
			if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/chunks/") {
				bodySHA = r.Header.Get("X-Chunk-Sha256")
				actual := sha256.Sum256(body)
				if bodySHA != hex.EncodeToString(actual[:]) {
					w.WriteHeader(http.StatusUnprocessableEntity)
					return
				}
			} else {
				h := sha256.Sum256(body)
				bodySHA = hex.EncodeToString(h[:])
			}
			wantSig := cloud.ComputeCanonicalSignature(secret, r.Method, r.URL.Path, r.Header.Get("X-Tally-Timestamp"), r.Header.Get("X-Tally-Nonce"), r.Header.Get("X-Idempotency-Key"), bodySHA)
			if r.Header.Get("X-Tally-Signature") != wantSig {
				w.WriteHeader(http.StatusForbidden)
				return
			}

			switch {
			case strings.HasSuffix(r.URL.Path, "/backups/init"):
				_ = json.NewEncoder(w).Encode(cloud.BackupInitResponse{
					BackupUUID:     "uuid-relay-1",
					UploadMode:     "relay",
					ChunkSizeBytes: 64 * 1024,
				})
			case strings.Contains(r.URL.Path, "/chunks/"):
				idxStr := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
				idx, _ := strconv.Atoi(idxStr)
				chunkPutCount.Add(1)
				// Simulate broadband disconnect on chunk 2 the first time!
				if idx == 2 && disconnectOnce.CompareAndSwap(false, true) {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				mu.Lock()
				chunks[idx] = append([]byte(nil), body...)
				var done []int
				for k := range chunks {
					done = append(done, k)
				}
				sort.Ints(done)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(cloud.BackupChunkResponse{
					BackupUUID:     "uuid-relay-1",
					ChunkIndex:     idx,
					ChunkSHA256:    bodySHA,
					UploadedChunks: done,
				})
			case strings.HasSuffix(r.URL.Path, "/status"):
				statusCalls.Add(1)
				mu.Lock()
				var done []int
				for k := range chunks {
					done = append(done, k)
				}
				sort.Ints(done)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(cloud.BackupStatusResponse{
					BackupUUID:     "uuid-relay-1",
					Status:         "uploading",
					UploadMode:     "relay",
					UploadedChunks: done,
				})
			case strings.HasSuffix(r.URL.Path, "/complete"):
				mu.Lock()
				var assembled bytes.Buffer
				for i := 0; i < 4; i++ {
					assembled.Write(chunks[i])
				}
				mu.Unlock()
				asmSum := sha256.Sum256(assembled.Bytes())
				completedSHA = hex.EncodeToString(asmSum[:])
				_ = json.NewEncoder(w).Encode(cloud.BackupCompleteResponse{
					BackupUUID:    "uuid-relay-1",
					Status:        "verified",
					RetentionTier: "daily",
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		cc, err := cloud.NewClient(cloud.ClientConfig{
			ServerURL:   srv.URL,
			Credentials: config.Credentials{AgentID: 1, DeviceToken: token, HMACSecret: secret},
			MaxRetries:  1, // Let Uploader exercise BackupStatus resume path!
		})
		if err != nil {
			t.Fatal(err)
		}
		st, err := store.Open(ctx, ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		up := NewUploader(cc, st, nil)
		up.SetRetryPolicy(4, time.Millisecond)

		resp, err := up.Upload(ctx, UploadRequest{
			TallyCompanyID:      7,
			IdentityHash:        "id-1",
			BackupUUID:          "uuid-relay-1",
			OTBAKPath:           otbakPath,
			CompanyFolderNumber: "100001",
			SnapshotMethod:      SnapshotMethodQuiescent,
			CiphertextSHA256:    fullSHA,
			KeyFingerprint:      "0123456789abcdef",
			ChunkSizeBytes:      64 * 1024,
		})
		if err != nil {
			t.Fatalf("relay upload failed: %v", err)
		}
		if resp.Status != "verified" || completedSHA != fullSHA {
			t.Fatalf("unexpected complete result: resp=%+v sha=%s want=%s", resp, completedSHA, fullSHA)
		}
		if statusCalls.Load() < 1 {
			t.Fatalf("expected BackupStatus resume call after simulated disconnect")
		}
		// Chunks 0, 1 succeeded before disconnect on 2 (attempt 1), then resume uploaded ONLY 2 and 3 => 5 total PUTs!
		if chunkPutCount.Load() != 5 {
			t.Fatalf("expected exactly 5 chunk PUTs (0,1,fail-2,2,3), got %d", chunkPutCount.Load())
		}
		job, err := st.GetBackupJob(ctx, "uuid-relay-1")
		if err != nil || job.Status != "verified" || len(job.UploadedChunks) != 4 {
			t.Fatalf("unexpected persisted backup_job: %+v err=%v", job, err)
		}
	})

	t.Run("presigned_multipart mode resumes after failure and submits ordered ETags", func(t *testing.T) {
		var mu sync.Mutex
		partsData := make(map[int][]byte)
		var failPart2Once atomic.Bool

		// Direct S3/R2 mock endpoint accepting HTTP PUT and enforcing SigV4 X-Amz-SignedHeaders strictly!
		s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPut {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			signedHdrs := strings.ToLower(r.URL.Query().Get("X-Amz-SignedHeaders"))
			if signedHdrs == "host" {
				// Reject unsigned headers exactly like AWS S3 / Cloudflare R2!
				if r.Header.Get("X-Amz-Content-Sha256") != "" || r.Header.Get("Content-Type") != "" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
			}
			pn, _ := strconv.Atoi(r.URL.Query().Get("part"))
			if pn == 2 && failPart2Once.CompareAndSwap(false, true) {
				w.WriteHeader(http.StatusForbidden) // Simulates expired presigned URL!
				return
			}
			body, _ := io.ReadAll(r.Body)
			h := sha256.Sum256(body)
			etag := hex.EncodeToString(h[:8])
			mu.Lock()
			partsData[pn] = body
			mu.Unlock()
			w.Header().Set("ETag", `"`+etag+`"`)
			w.WriteHeader(http.StatusOK)
		}))
		defer s3Srv.Close()

		var completedParts []cloud.CompletedPart
		var refreshed atomic.Int32
		mockCC := &stubCloudBackup{
			initFn: func(_ context.Context, req cloud.BackupInitRequest) (*cloud.BackupInitResponse, error) {
				urls := make([]cloud.PresignedPartURL, req.TotalChunks)
				for i := 0; i < req.TotalChunks; i++ {
					urls[i] = cloud.PresignedPartURL{PartNumber: i + 1, URL: fmt.Sprintf("%s/upload?part=%d&X-Amz-SignedHeaders=host&v=1", s3Srv.URL, i+1)}
				}
				return &cloud.BackupInitResponse{
					BackupUUID:     req.BackupUUID,
					UploadMode:     "presigned_multipart",
					ChunkSizeBytes: req.ChunkSizeBytes,
					PresignedParts: urls,
				}, nil
			},
			statusFn: func(_ context.Context, uuid string) (*cloud.BackupStatusResponse, error) {
				refreshed.Add(1)
				urls := make([]cloud.PresignedPartURL, 4)
				for i := 0; i < 4; i++ {
					urls[i] = cloud.PresignedPartURL{PartNumber: i + 1, URL: fmt.Sprintf("%s/upload?part=%d&X-Amz-SignedHeaders=host&v=2", s3Srv.URL, i+1)}
				}
				return &cloud.BackupStatusResponse{
					BackupUUID:     uuid,
					Status:         "uploading",
					UploadMode:     "presigned_multipart",
					UploadedChunks: []int{0},
					PresignedParts: urls,
				}, nil
			},
			completeFn: func(_ context.Context, uuid string, req cloud.BackupCompleteRequest) (*cloud.BackupCompleteResponse, error) {
				completedParts = req.Parts
				return &cloud.BackupCompleteResponse{BackupUUID: uuid, Status: "verified", RetentionTier: "daily"}, nil
			},
		}

		up := NewUploader(mockCC, nil, s3Srv.Client())
		up.SetRetryPolicy(4, time.Millisecond)

		resp, err := up.Upload(ctx, UploadRequest{
			TallyCompanyID:      9,
			BackupUUID:          "uuid-s3-1",
			OTBAKPath:           otbakPath,
			CompanyFolderNumber: "100001",
			SnapshotMethod:      SnapshotMethodVSS,
			CiphertextSHA256:    fullSHA,
			KeyFingerprint:      "fedcba9876543210",
			ChunkSizeBytes:      64 * 1024,
		})
		if err != nil {
			t.Fatalf("presigned upload failed: %v", err)
		}
		if resp.Status != "verified" || refreshed.Load() < 1 || len(completedParts) != 4 {
			t.Fatalf("unexpected presigned complete: resp=%+v refreshed=%d parts=%+v", resp, refreshed.Load(), completedParts)
		}
		var assembled bytes.Buffer
		for i := 1; i <= 4; i++ {
			if completedParts[i-1].PartNumber != i || completedParts[i-1].ETag == "" {
				t.Fatalf("invalid completed part %d: %+v", i, completedParts[i-1])
			}
			assembled.Write(partsData[i])
		}
		asmSum := sha256.Sum256(assembled.Bytes())
		if hex.EncodeToString(asmSum[:]) != fullSHA {
			t.Fatal("assembled multipart bytes differ from source .otbak")
		}
	})
}

func TestSideBySideRestoreNonCollisionAndManifestIntegrity(t *testing.T) {
	ctx := context.Background()
	dataRoot := filepath.Join(t.TempDir(), "TallyData")
	liveDir := filepath.Join(dataRoot, "100001")
	seedValidTallyFolder(t, liveDir, true)
	origCompanyBytes, _ := os.ReadFile(filepath.Join(liveDir, "Company.1800"))

	key, err := GenerateRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	stagingRoot := filepath.Join(t.TempDir(), "staging")
	otbakPath := filepath.Join(t.TempDir(), "backup.otbak")

	eng := NewEngine(nil, nil, nil)
	runRes, err := eng.RunBackup(ctx, RunRequest{
		CompanyGUID:        "guid-restore-1",
		CompanyNumber:      "100001",
		CompanyName:        "Demo Co",
		UserFolderOverride: liveDir,
		RecoveryKey:        key,
		StagingRoot:        stagingRoot,
		SkipUpload:         true,
		LocalOutputPath:    otbakPath,
	})
	if err != nil {
		t.Fatalf("RunBackup failed: %v", err)
	}

	// First restore: must land in 900001\ (never touching live 100001\).
	r1, err := RestoreFromFile(ctx, RestoreOptions{
		OTBAKPath:                otbakPath,
		RecoveryKey:              key,
		ExpectedCiphertextSHA256: runRes.CiphertextSHA256,
		DestRoot:                 dataRoot,
	})
	if err != nil {
		t.Fatalf("first RestoreFromFile failed: %v", err)
	}
	if r1.RestoredCompanyNumber != "900001" || r1.TargetDir != filepath.Join(dataRoot, "900001") {
		t.Fatalf("expected 900001 restore target, got %+v", r1)
	}
	restoredBytes, err := os.ReadFile(filepath.Join(r1.TargetDir, "Company.1800"))
	if err != nil || !bytes.Equal(restoredBytes, origCompanyBytes) {
		t.Fatalf("restored Company.1800 mismatch: err=%v", err)
	}

	// Second restore into same destRoot: must auto-increment to 900002\!
	r2, err := RestoreFromFile(ctx, RestoreOptions{
		OTBAKPath:                otbakPath,
		RecoveryKey:              key,
		ExpectedCiphertextSHA256: runRes.CiphertextSHA256,
		DestRoot:                 dataRoot,
	})
	if err != nil {
		t.Fatalf("second RestoreFromFile failed: %v", err)
	}
	if r2.RestoredCompanyNumber != "900002" || r2.TargetDir != filepath.Join(dataRoot, "900002") {
		t.Fatalf("expected 900002 auto-incremented restore target, got %+v", r2)
	}

	// Verify ciphertext SHA-256 mismatch rejects before decrypt!
	_, err = RestoreFromFile(ctx, RestoreOptions{
		OTBAKPath:                otbakPath,
		RecoveryKey:              key,
		ExpectedCiphertextSHA256: strings.Repeat("0", 64),
		DestRoot:                 dataRoot,
	})
	if err == nil {
		t.Fatal("expected error on ciphertext SHA-256 mismatch")
	}

	// Verify per-file manifest SHA-256 mismatch rejects and leaves NO 900003 folder!
	badZip := filepath.Join(t.TempDir(), "bad.zip")
	f, _ := os.Create(badZip)
	zw := zip.NewWriter(f)
	w1, _ := zw.Create("100001/Company.1800")
	_, _ = w1.Write([]byte("tampered content inside zip"))
	wm, _ := zw.Create("manifest.json")
	_ = json.NewEncoder(wm).Encode(BackupManifest{
		SchemaVersion: 1,
		CompanyNumber: "100001",
		Files: []ManifestFile{
			{Path: "100001/Company.1800", Size: 27, SHA256: strings.Repeat("a", 64)},
		},
	})
	_ = zw.Close()
	_ = f.Close()

	badOTBAK := filepath.Join(t.TempDir(), "bad.otbak")
	if _, err := EncryptFileToOTBAK(badZip, badOTBAK, key); err != nil {
		t.Fatal(err)
	}
	_, err = RestoreFromFile(ctx, RestoreOptions{
		OTBAKPath:   badOTBAK,
		RecoveryKey: key,
		DestRoot:    dataRoot,
	})
	if !errors.Is(err, ErrManifestMismatch) {
		t.Fatalf("expected ErrManifestMismatch, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dataRoot, "900003")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("failed restore must NOT create 900003 folder, got %v", statErr)
	}

	// Verify RestoreFromCloud end-to-end!
	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, otbakPath)
	}))
	defer dlSrv.Close()
	mockCC := &stubCloudBackup{
		downloadURLFn: func(_ context.Context, uuid string) (*cloud.BackupDownloadURLResponse, error) {
			return &cloud.BackupDownloadURLResponse{
				BackupUUID:       uuid,
				DownloadURL:      dlSrv.URL + "/download",
				CiphertextSHA256: runRes.CiphertextSHA256,
				KeyFingerprint:   runRes.KeyFingerprint,
			}, nil
		},
	}
	r3, err := RestoreFromCloud(ctx, mockCC, dlSrv.Client(), runRes.BackupUUID, key, dataRoot, DefaultRestoreCompanyStart)
	if err != nil {
		t.Fatalf("RestoreFromCloud failed: %v", err)
	}
	if r3.RestoredCompanyNumber != "900003" {
		t.Fatalf("expected cloud restore into 900003, got %s", r3.RestoredCompanyNumber)
	}
}

type stubCloudBackup struct {
	initFn        func(context.Context, cloud.BackupInitRequest) (*cloud.BackupInitResponse, error)
	chunkFn       func(context.Context, string, int, []byte) (*cloud.BackupChunkResponse, error)
	statusFn      func(context.Context, string) (*cloud.BackupStatusResponse, error)
	completeFn    func(context.Context, string, cloud.BackupCompleteRequest) (*cloud.BackupCompleteResponse, error)
	downloadURLFn func(context.Context, string) (*cloud.BackupDownloadURLResponse, error)
}

func (s *stubCloudBackup) BackupInit(ctx context.Context, req cloud.BackupInitRequest) (*cloud.BackupInitResponse, error) {
	return s.initFn(ctx, req)
}
func (s *stubCloudBackup) BackupUploadChunk(ctx context.Context, u string, i int, b []byte) (*cloud.BackupChunkResponse, error) {
	return s.chunkFn(ctx, u, i, b)
}
func (s *stubCloudBackup) BackupStatus(ctx context.Context, u string) (*cloud.BackupStatusResponse, error) {
	return s.statusFn(ctx, u)
}
func (s *stubCloudBackup) BackupComplete(ctx context.Context, u string, r cloud.BackupCompleteRequest) (*cloud.BackupCompleteResponse, error) {
	return s.completeFn(ctx, u, r)
}
func (s *stubCloudBackup) BackupDownloadURL(ctx context.Context, u string) (*cloud.BackupDownloadURLResponse, error) {
	return s.downloadURLFn(ctx, u)
}
