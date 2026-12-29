package backup

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultRestoreCompanyStart starts side-by-side restored company numbers at 900001
	// so live company folders (e.g. 100001) are NEVER overwritten.
	DefaultRestoreCompanyStart = 900001
	maxRestoreCompanyNumber    = 999999
)

var (
	ErrManifestMissing  = errors.New("backup: decrypted archive missing manifest.json")
	ErrManifestMismatch = errors.New("backup: restored file failed manifest SHA-256 or size verification")
	ErrZipSlipRejected  = errors.New("backup: unsafe relative path detected in archive")
	ErrNoRestoreSlot    = errors.New("backup: no available non-colliding company folder number in destination")
)

// RestoreOptions configures 1-click Side-by-Side Restore from a local .otbak file.
type RestoreOptions struct {
	OTBAKPath                string
	RecoveryKey              string
	ExpectedCiphertextSHA256 string
	DestRoot                 string
	StartCompanyNumber       int
}

// RestoreResult reports the exact verified side-by-side restore location and manifest metadata.
type RestoreResult struct {
	RestoredCompanyNumber string         `json:"restored_company_number"`
	TargetDir             string         `json:"target_dir"`
	SourceCompanyNumber   string         `json:"source_company_number"`
	SourceCompanyName     string         `json:"source_company_name"`
	FileCount             int            `json:"file_count"`
	TotalBytes            int64          `json:"total_bytes"`
	KeyFingerprint        string         `json:"key_fingerprint"`
	Manifest              BackupManifest `json:"manifest"`
}

// ChooseNonCollidingCompanyNumber finds the first unused 6-digit company number folder
// starting at startNum (default 900001) inside destRoot. Never returns an occupied folder!
func ChooseNonCollidingCompanyNumber(destRoot string, startNum int) (string, string, error) {
	if strings.TrimSpace(destRoot) == "" {
		return "", "", errors.New("backup: destination root directory is required")
	}
	if startNum <= 0 {
		startNum = DefaultRestoreCompanyStart
	}
	for num := startNum; num <= maxRestoreCompanyNumber; num++ {
		folderNum := fmt.Sprintf("%06d", num)
		cand := filepath.Join(destRoot, folderNum)
		_, err := os.Stat(cand)
		if errors.Is(err, os.ErrNotExist) {
			return folderNum, cand, nil
		}
		if err != nil {
			return "", "", fmt.Errorf("backup: stat restore candidate %s: %w", cand, err)
		}
	}
	return "", "", ErrNoRestoreSlot
}

// RestoreFromFile verifies ciphertext_sha256 (when provided), decrypts all 64 KiB AES-256-GCM
// frames, validates EVERY file's SHA-256 and byte length against manifest.json, and extracts
// into a fresh non-colliding company folder (e.g. 900001\) inside DestRoot.
func RestoreFromFile(ctx context.Context, opts RestoreOptions) (*RestoreResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.OTBAKPath) == "" {
		return nil, errors.New("backup: otbak file path is required")
	}
	if strings.TrimSpace(opts.DestRoot) == "" {
		return nil, errors.New("backup: destination root directory is required")
	}
	if err := os.MkdirAll(opts.DestRoot, 0o755); err != nil {
		return nil, fmt.Errorf("backup: mkdir dest root: %w", err)
	}

	tmpDir, err := os.MkdirTemp(opts.DestRoot, ".ot-restore-tmp-*")
	if err != nil {
		return nil, fmt.Errorf("backup: create restore temp dir: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(tmpDir)
	}()

	decryptedZip := filepath.Join(tmpDir, "decrypted.zip")
	hdr, err := DecryptFileToZip(opts.OTBAKPath, decryptedZip, opts.RecoveryKey, opts.ExpectedCiphertextSHA256)
	if err != nil {
		return nil, err
	}

	zr, err := zip.OpenReader(decryptedZip)
	if err != nil {
		return nil, fmt.Errorf("backup: open decrypted zip: %w", err)
	}
	defer zr.Close()

	// Locate and parse manifest.json + index all archive entries.
	entries := make(map[string]*zip.File, len(zr.File))
	var manifestFile *zip.File
	for _, f := range zr.File {
		cleanName := filepath.ToSlash(strings.TrimPrefix(f.Name, "./"))
		entries[cleanName] = f
		if cleanName == "manifest.json" {
			manifestFile = f
		}
	}
	if manifestFile == nil {
		return nil, ErrManifestMissing
	}

	manifest, err := readZipManifest(manifestFile)
	if err != nil {
		return nil, err
	}
	if len(manifest.Files) == 0 {
		return nil, fmt.Errorf("%w: manifest contains zero files", ErrManifestMismatch)
	}

	// Stage extraction inside tmpDir first so a failed checksum never leaves a half-restored company folder!
	stagedExtract := filepath.Join(tmpDir, "extracted")
	if err := os.MkdirAll(stagedExtract, 0o755); err != nil {
		return nil, err
	}

	var totalBytes int64
	copyBuf := make([]byte, 64*1024)
	srcPrefix := strings.Trim(manifest.CompanyNumber, "/") + "/"

	for _, mf := range manifest.Files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		zf, ok := entries[mf.Path]
		if !ok {
			return nil, fmt.Errorf("%w: file %q listed in manifest is absent from archive", ErrManifestMismatch, mf.Path)
		}

		// Strip original company number prefix so files land cleanly inside the new non-colliding folder.
		relInsideCompany := mf.Path
		if srcPrefix != "/" && strings.HasPrefix(relInsideCompany, srcPrefix) {
			relInsideCompany = strings.TrimPrefix(relInsideCompany, srcPrefix)
		}
		relClean, err := safeRelativePath(relInsideCompany)
		if err != nil {
			return nil, err
		}

		dstPath := filepath.Join(stagedExtract, relClean)
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			return nil, err
		}

		written, digest, err := extractAndHashZipFile(zf, dstPath, copyBuf)
		if err != nil {
			return nil, err
		}
		if written != mf.Size || !strings.EqualFold(digest, mf.SHA256) {
			return nil, fmt.Errorf(
				"%w: %s (got size=%d sha256=%s, want size=%d sha256=%s)",
				ErrManifestMismatch, mf.Path, written, digest, mf.Size, mf.SHA256,
			)
		}
		totalBytes += written
	}

	// Allocate a guaranteed non-colliding company number folder (900001, 900002, ...) and atomically move into place.
	folderNum, targetDir, err := ChooseNonCollidingCompanyNumber(opts.DestRoot, opts.StartCompanyNumber)
	if err != nil {
		return nil, err
	}
	if err := os.Rename(stagedExtract, targetDir); err != nil {
		return nil, fmt.Errorf("backup: finalize restored folder %s: %w", targetDir, err)
	}

	return &RestoreResult{
		RestoredCompanyNumber: folderNum,
		TargetDir:             targetDir,
		SourceCompanyNumber:   manifest.CompanyNumber,
		SourceCompanyName:     manifest.CompanyName,
		FileCount:             len(manifest.Files),
		TotalBytes:            totalBytes,
		KeyFingerprint:        hdr.KeyFingerprint,
		Manifest:              manifest,
	}, nil
}

// RestoreFromCloud fetches a short-lived signed download URL from the cloud backend, downloads
// the encrypted .otbak verifying ciphertext_sha256, and executes side-by-side RestoreFromFile.
func RestoreFromCloud(
	ctx context.Context,
	cc CloudBackupClient,
	httpClient *http.Client,
	backupUUID, recoveryKey, destRoot string,
	startCompanyNumber int,
) (*RestoreResult, error) {
	if cc == nil {
		return nil, errors.New("backup: cloud client required for cloud restore")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Minute}
	}
	dlInfo, err := cc.BackupDownloadURL(ctx, backupUUID)
	if err != nil {
		return nil, fmt.Errorf("backup: fetch download url: %w", err)
	}
	if strings.TrimSpace(dlInfo.DownloadURL) == "" {
		return nil, errors.New("backup: cloud returned empty download_url")
	}

	if err := os.MkdirAll(destRoot, 0o755); err != nil {
		return nil, err
	}
	tmpFile, err := os.CreateTemp(destRoot, ".ot-download-*.otbak")
	if err != nil {
		return nil, err
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlInfo.DownloadURL, nil)
	if err != nil {
		_ = tmpFile.Close()
		return nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("backup: download otbak: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("backup: download otbak HTTP %d", resp.StatusCode)
	}

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmpFile, h), resp.Body); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("backup: stream download: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, err
	}

	gotSHA := hex.EncodeToString(h.Sum(nil))
	if dlInfo.CiphertextSHA256 != "" && !strings.EqualFold(gotSHA, strings.TrimSpace(dlInfo.CiphertextSHA256)) {
		return nil, fmt.Errorf("backup: downloaded ciphertext sha256 mismatch (got %s, want %s)", gotSHA, dlInfo.CiphertextSHA256)
	}

	return RestoreFromFile(ctx, RestoreOptions{
		OTBAKPath:                tmpPath,
		RecoveryKey:              recoveryKey,
		ExpectedCiphertextSHA256: dlInfo.CiphertextSHA256,
		DestRoot:                 destRoot,
		StartCompanyNumber:       startCompanyNumber,
	})
}

func readZipManifest(f *zip.File) (BackupManifest, error) {
	rc, err := f.Open()
	if err != nil {
		return BackupManifest{}, err
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, 4<<20))
	if err != nil {
		return BackupManifest{}, err
	}
	var m BackupManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return BackupManifest{}, fmt.Errorf("backup: parse manifest.json: %w", err)
	}
	return m, nil
}

func extractAndHashZipFile(zf *zip.File, dstPath string, buf []byte) (int64, string, error) {
	rc, err := zf.Open()
	if err != nil {
		return 0, "", err
	}
	defer rc.Close()

	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	n, copyErr := io.CopyBuffer(io.MultiWriter(out, h), rc, buf)
	closeErr := out.Close()
	if copyErr != nil {
		return n, "", copyErr
	}
	if closeErr != nil {
		return n, "", closeErr
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func safeRelativePath(rel string) (string, error) {
	slash := filepath.ToSlash(strings.TrimSpace(rel))
	if slash == "" || strings.HasPrefix(slash, "/") || strings.Contains(slash, ":") {
		return "", fmt.Errorf("%w: %q", ErrZipSlipRejected, rel)
	}
	cleaned := filepath.Clean(filepath.FromSlash(slash))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) || filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("%w: %q", ErrZipSlipRejected, rel)
	}
	return cleaned, nil
}
