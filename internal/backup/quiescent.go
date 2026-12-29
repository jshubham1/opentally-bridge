package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
	"github.com/opentally/opentally-bridge/internal/tally/parsers"
)

const (
	SnapshotMethodVSS       = "vss"
	SnapshotMethodQuiescent = "quiescent_verified"
	SnapshotMethodOffline   = "offline_closed"

	DefaultTSFQuietWindow       = 5 * time.Second
	DefaultMaxQuiescentAttempts = 5
)

var (
	// DefaultQuiescentBackoffs defines retry delays (30s -> 2m -> 5m -> 5m) across up to 5 attempts.
	DefaultQuiescentBackoffs = []time.Duration{
		30 * time.Second,
		2 * time.Minute,
		5 * time.Minute,
		5 * time.Minute,
	}

	// ErrBusyCounter is returned when all quiescent snapshot attempts detect active mutations.
	ErrBusyCounter = errors.New("backup: skipped_busy_counter (source folder or Tally AlterID changed during copy)")
	// ErrTSFActive indicates a *.tsf or *.lck file was touched within the quiet window (<5s).
	ErrTSFActive = errors.New("backup: active transient *.tsf/*.lck file detected")
	// ErrMidCopyMutation indicates files, *.tsf/*.lck, or BookExtent mutated mid-copy.
	ErrMidCopyMutation = errors.New("backup: mid-copy mutation detected; staging discarded")
)

// ExtentFetcher queries Tally's live BookExtent (CompanyGUID, AltMstID, AltVchID).
type ExtentFetcher interface {
	FetchExtent(ctx context.Context, companyName string) (tally.BookExtent, error)
}

type tallyExtentFetcher struct {
	client *tally.Client
}

// NewTallyExtentFetcher wraps tally.Client to query CompanyBookExtent for backup bracketing.
func NewTallyExtentFetcher(client *tally.Client) ExtentFetcher {
	if client == nil {
		return nil
	}
	return &tallyExtentFetcher{client: client}
}

func (f *tallyExtentFetcher) FetchExtent(ctx context.Context, companyName string) (tally.BookExtent, error) {
	if strings.TrimSpace(companyName) == "" {
		raw, err := f.client.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyDiscovery())
		if err != nil {
			return tally.BookExtent{}, err
		}
		cos, err := parsers.ParseCompanies(raw)
		if err != nil {
			return tally.BookExtent{}, err
		}
		if len(cos) == 0 {
			return tally.BookExtent{}, tally.ErrNoCompanyOpen
		}
		return cos[0].BookExtent(), nil
	}
	raw, err := f.client.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyExtent(companyName))
	if err != nil {
		return tally.BookExtent{}, err
	}
	cos, err := parsers.ParseCompanies(raw)
	if err != nil {
		return tally.BookExtent{}, err
	}
	if len(cos) == 0 {
		return tally.BookExtent{}, tally.ErrNoCompanyOpen
	}
	return cos[0].BookExtent(), nil
}

// FileEntry captures metadata and streaming SHA-256 of one staged company file.
type FileEntry struct {
	RelPath     string `json:"rel_path"`
	Size        int64  `json:"size"`
	ModTimeNano int64  `json:"mtime_nano"`
	SHA256      string `json:"sha256,omitempty"`
}

// AcquiredSnapshot represents a verified, consistent staged copy of a Tally company folder.
type AcquiredSnapshot struct {
	BackupUUID          string
	CompanyFolderNumber string
	CompanyGUID         string
	CompanyName         string
	TallyVersion        string
	SourceDir           string
	StagingDir          string
	SnapshotMethod      string
	AltMstID            int64
	AltVchID            int64
	Files               []FileEntry
	UncompressedBytes   int64
	Attempts            int
}

// AcquireOptions configures Dual-Mode (VSS + Mode B Quiescent) snapshot acquisition.
type AcquireOptions struct {
	BackupUUID          string
	SourceDir           string
	StagingRoot         string
	CompanyName         string
	CompanyGUID         string
	CompanyFolderNumber string
	TallyVersion        string
	Gate                *tally.TallyGate
	ExtentFetcher       ExtentFetcher
	AllowVSS            bool
	TSFQuietWindow      time.Duration
	MaxAttempts         int
	RetryBackoffs       []time.Duration
	MaxFiles            int
	MaxBytes            int64
	Now                 func() time.Time
	// AfterCopyHook is an optional test hook invoked after staging copy and before post-verification.
	AfterCopyHook func(attempt int) error
}

type dirSnapshotState struct {
	included map[string]FileEntry
	temp     map[string]FileEntry
}

// AcquireSnapshot obtains a guaranteed zero-torn staged copy of SourceDir.
// Mode A uses pure-Go Windows VSS when AllowVSS is true and elevated on local NTFS.
// Mode B (default zero-UAC) pauses TallyGate writes, checks *.tsf/*.lck quiet window (<5s),
// records opening_extent + PreManifest, performs share-safe read copy, and verifies
// PostManifest + closing_extent == opening_extent 100% identical — deleting staging and
// retrying with backoff up to MaxAttempts on ANY mutation.
func AcquireSnapshot(ctx context.Context, opts AcquireOptions) (*AcquiredSnapshot, error) {
	if strings.TrimSpace(opts.BackupUUID) == "" {
		return nil, errors.New("backup: backup_uuid is required")
	}
	if strings.TrimSpace(opts.StagingRoot) == "" {
		return nil, errors.New("backup: staging_root is required")
	}

	sanity, err := ValidateCompanyFolder(opts.SourceDir, opts.MaxFiles, opts.MaxBytes)
	if err != nil {
		return nil, err
	}

	folderNum := resolveCompanyNumber(opts.CompanyFolderNumber, sanity.Dir)
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	tsfWindow := opts.TSFQuietWindow
	if tsfWindow <= 0 {
		tsfWindow = DefaultTSFQuietWindow
	}
	maxAttempts := opts.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxQuiescentAttempts
	}
	backoffs := opts.RetryBackoffs
	if len(backoffs) == 0 {
		backoffs = DefaultQuiescentBackoffs
	}

	// Pause outbound Tally writes for the short snapshot window so agent writes cannot race copy.
	if opts.Gate != nil {
		opts.Gate.PauseWrites()
		defer opts.Gate.ResumeWrites()
	}

	stagingDir := filepath.Join(opts.StagingRoot, opts.BackupUUID)

	// Mode A: Pure-Go Windows VSS (elevated / service mode on local NTFS).
	if opts.AllowVSS && IsVSSSupported(sanity.Dir) {
		snap, vssErr := acquireViaVSS(ctx, opts, sanity.Dir, stagingDir, folderNum)
		if vssErr == nil {
			return snap, nil
		}
		_ = os.RemoveAll(stagingDir)
		// Cleanly fall back to Mode B if VSS failed transiently or is denied.
	}

	// Mode B: Zero-UAC Quiescent Pre/Post Verification Copy.
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if attempt > 1 {
			delay := backoffs[len(backoffs)-1]
			if attempt-2 < len(backoffs) {
				delay = backoffs[attempt-2]
			}
			if delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					_ = os.RemoveAll(stagingDir)
					return nil, ctx.Err()
				}
			}
		}

		// Always start each attempt from a clean staging directory.
		_ = os.RemoveAll(stagingDir)

		snap, err := runQuiescentAttempt(ctx, opts, sanity.Dir, stagingDir, folderNum, tsfWindow, nowFn, attempt)
		if err == nil {
			return snap, nil
		}

		// Mandatory anti-torn rule: NEVER leave partial/torn staging files on disk!
		_ = os.RemoveAll(stagingDir)
		lastErr = err

		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		if !errors.Is(err, ErrTSFActive) && !errors.Is(err, ErrMidCopyMutation) {
			return nil, err
		}
	}

	return nil, fmt.Errorf("%w: %v", ErrBusyCounter, lastErr)
}

func acquireViaVSS(
	ctx context.Context,
	opts AcquireOptions,
	sourceDir, stagingDir, folderNum string,
) (*AcquiredSnapshot, error) {
	var openingExtent tally.BookExtent
	if opts.ExtentFetcher != nil {
		if ext, err := opts.ExtentFetcher.FetchExtent(ctx, opts.CompanyName); err == nil {
			openingExtent = ext
		}
	}

	vssSnap, err := CreateVSSSnapshot(ctx, sourceDir)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = vssSnap.Close()
	}()

	shadowDir, err := vssSnap.MapPath(sourceDir)
	if err != nil {
		return nil, err
	}

	state, err := scanDirectoryState(shadowDir)
	if err != nil {
		return nil, err
	}
	files, totalBytes, err := copyManifestFilesToStaging(ctx, shadowDir, stagingDir, folderNum, state.included)
	if err != nil {
		return nil, err
	}

	guid := opts.CompanyGUID
	if guid == "" {
		guid = openingExtent.CompanyGUID
	}
	name := opts.CompanyName
	if name == "" {
		name = openingExtent.CompanyName
	}

	return &AcquiredSnapshot{
		BackupUUID:          opts.BackupUUID,
		CompanyFolderNumber: folderNum,
		CompanyGUID:         guid,
		CompanyName:         name,
		TallyVersion:        opts.TallyVersion,
		SourceDir:           sourceDir,
		StagingDir:          stagingDir,
		SnapshotMethod:      SnapshotMethodVSS,
		AltMstID:            openingExtent.AltMstID,
		AltVchID:            openingExtent.AltVchID,
		Files:               files,
		UncompressedBytes:   totalBytes,
		Attempts:            1,
	}, nil
}

func runQuiescentAttempt(
	ctx context.Context,
	opts AcquireOptions,
	sourceDir, stagingDir, folderNum string,
	tsfWindow time.Duration,
	nowFn func() time.Time,
	attempt int,
) (*AcquiredSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Step 1: Opening BookExtent fence (detects offline_closed cleanly if Tally isn't listening).
	var openingExtent tally.BookExtent
	isOffline := false
	if opts.ExtentFetcher != nil {
		ext, err := opts.ExtentFetcher.FetchExtent(ctx, opts.CompanyName)
		if err != nil {
			if errors.Is(err, tally.ErrTallyNotRunning) || errors.Is(err, tally.ErrNoCompanyOpen) {
				isOffline = true
			} else {
				return nil, fmt.Errorf("%w: opening extent fetch failed: %v", ErrMidCopyMutation, err)
			}
		} else {
			openingExtent = ext
		}
	} else {
		isOffline = true
	}

	// Step 2: Record PreManifest + verify no *.tsf/*.lck touched within quiet window (<5s).
	preState, err := scanDirectoryState(sourceDir)
	if err != nil {
		return nil, err
	}
	if err := checkTSFQuiet(preState.temp, nowFn(), tsfWindow); err != nil {
		return nil, err
	}

	// Step 3: Sequential share-safe read copy to staging while computing streaming SHA-256.
	files, totalBytes, err := copyManifestFilesToStaging(ctx, sourceDir, stagingDir, folderNum, preState.included)
	if err != nil {
		return nil, err
	}

	// Optional deterministic test hook to simulate mid-copy Tally writes.
	if opts.AfterCopyHook != nil {
		if err := opts.AfterCopyHook(attempt); err != nil {
			return nil, err
		}
	}

	// Step 4: Post-Snapshot Quiescence Gate (ALL must match 100%!).
	postState, err := scanDirectoryState(sourceDir)
	if err != nil {
		return nil, fmt.Errorf("%w: post-scan failed: %v", ErrMidCopyMutation, err)
	}
	if err := checkTSFQuiet(postState.temp, nowFn(), tsfWindow); err != nil {
		return nil, err
	}
	if !manifestsEqual(preState.temp, postState.temp) {
		return nil, fmt.Errorf("%w: transient .tsf/.lck state changed during copy", ErrMidCopyMutation)
	}
	if !manifestsEqual(preState.included, postState.included) {
		return nil, fmt.Errorf("%w: company data file size/mtime/count changed during copy", ErrMidCopyMutation)
	}

	if !isOffline && opts.ExtentFetcher != nil {
		closingExtent, err := opts.ExtentFetcher.FetchExtent(ctx, opts.CompanyName)
		if err != nil {
			return nil, fmt.Errorf("%w: closing extent fetch failed: %v", ErrMidCopyMutation, err)
		}
		if !openingExtent.EqualSnapshot(closingExtent) {
			return nil, fmt.Errorf(
				"%w: BookExtent shifted (AltMst %d->%d, AltVch %d->%d)",
				ErrMidCopyMutation,
				openingExtent.AltMstID, closingExtent.AltMstID,
				openingExtent.AltVchID, closingExtent.AltVchID,
			)
		}
	}

	method := SnapshotMethodQuiescent
	if isOffline {
		method = SnapshotMethodOffline
	}
	guid := opts.CompanyGUID
	if guid == "" {
		guid = openingExtent.CompanyGUID
	}
	name := opts.CompanyName
	if name == "" {
		name = openingExtent.CompanyName
	}

	return &AcquiredSnapshot{
		BackupUUID:          opts.BackupUUID,
		CompanyFolderNumber: folderNum,
		CompanyGUID:         guid,
		CompanyName:         name,
		TallyVersion:        opts.TallyVersion,
		SourceDir:           sourceDir,
		StagingDir:          stagingDir,
		SnapshotMethod:      method,
		AltMstID:            openingExtent.AltMstID,
		AltVchID:            openingExtent.AltVchID,
		Files:               files,
		UncompressedBytes:   totalBytes,
		Attempts:            attempt,
	}, nil
}

func scanDirectoryState(root string) (*dirSnapshotState, error) {
	st := &dirSnapshotState{
		included: make(map[string]FileEntry),
		temp:     make(map[string]FileEntry),
	}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		entry := FileEntry{
			RelPath:     rel,
			Size:        fi.Size(),
			ModTimeNano: fi.ModTime().UTC().UnixNano(),
		}
		if IsExcludedTransientFile(d.Name()) {
			st.temp[rel] = entry
		} else {
			st.included[rel] = entry
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return st, nil
}

func checkTSFQuiet(tempFiles map[string]FileEntry, now time.Time, window time.Duration) error {
	for rel, entry := range tempFiles {
		mtime := time.Unix(0, entry.ModTimeNano).UTC()
		age := now.UTC().Sub(mtime)
		if age < window {
			return fmt.Errorf("%w: %s modified %s ago (< %s)", ErrTSFActive, rel, age.Round(time.Millisecond), window)
		}
	}
	return nil
}

func manifestsEqual(a, b map[string]FileEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok {
			return false
		}
		if va.Size != vb.Size || va.ModTimeNano != vb.ModTimeNano {
			return false
		}
	}
	return true
}

func copyManifestFilesToStaging(
	ctx context.Context,
	sourceDir, stagingDir, folderNum string,
	included map[string]FileEntry,
) ([]FileEntry, int64, error) {
	keys := make([]string, 0, len(included))
	for k := range included {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	targetRoot := filepath.Join(stagingDir, folderNum)
	if err := os.MkdirAll(targetRoot, 0o700); err != nil {
		return nil, 0, fmt.Errorf("backup: create staging dir: %w", err)
	}

	out := make([]FileEntry, 0, len(keys))
	var totalBytes int64
	buf := make([]byte, 64*1024)

	for _, rel := range keys {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		expected := included[rel]
		srcPath := filepath.Join(sourceDir, filepath.FromSlash(rel))
		dstPath := filepath.Join(targetRoot, filepath.FromSlash(rel))

		if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
			return nil, 0, err
		}

		copied, sumHex, err := copyFileShareSafeAndHash(srcPath, dstPath, buf)
		if err != nil {
			return nil, 0, err
		}
		if copied != expected.Size {
			return nil, 0, fmt.Errorf("%w: file %s changed size mid-read (%d != %d)", ErrMidCopyMutation, rel, copied, expected.Size)
		}

		expected.SHA256 = sumHex
		out = append(out, expected)
		totalBytes += copied
	}
	return out, totalBytes, nil
}

func copyFileShareSafeAndHash(srcPath, dstPath string, buf []byte) (int64, string, error) {
	src, err := openShareSafeRead(srcPath)
	if err != nil {
		return 0, "", err
	}
	defer src.Close()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	mw := io.MultiWriter(dst, h)
	n, copyErr := io.CopyBuffer(mw, src, buf)
	closeErr := dst.Close()
	if copyErr != nil {
		return n, "", fmt.Errorf("backup: copy %s: %w", srcPath, copyErr)
	}
	if closeErr != nil {
		return n, "", fmt.Errorf("backup: close staging %s: %w", dstPath, closeErr)
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}
