package backup

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/opentally/opentally-bridge/internal/cloud"
	"github.com/opentally/opentally-bridge/internal/store"
	"github.com/opentally/opentally-bridge/internal/tally"
)

// RunRequest configures one end-to-end backup execution (discover -> snapshot -> zip -> encrypt -> upload).
type RunRequest struct {
	CompanyGUID         string
	CompanyNumber       string
	CompanyName         string
	IdentityHash        string
	TallyCompanyID      int64
	TallyVersion        string
	UserFolderOverride  string
	TallyDirectory      string
	RecoveryKey         string
	StagingRoot         string
	AllowVSS            bool
	MaxFiles            int
	MaxBytes            int64
	ChunkSizeBytes      int
	SkipUpload          bool
	LocalOutputPath     string
}

// RunResult summarizes a completed zero-torn encrypted backup run.
type RunResult struct {
	BackupUUID          string                        `json:"backup_uuid"`
	CompanyFolder       string                        `json:"company_folder"`
	CompanyFolderNumber string                        `json:"company_folder_number"`
	DiscoveryTier       int                           `json:"discovery_tier"`
	SnapshotMethod      string                        `json:"snapshot_method"`
	AltMstID            int64                         `json:"alt_mst_id"`
	AltVchID            int64                         `json:"alt_vch_id"`
	FileCount           int                           `json:"file_count"`
	UncompressedBytes   int64                         `json:"uncompressed_bytes"`
	EncryptedBytes      int64                         `json:"encrypted_bytes"`
	CiphertextSHA256    string                        `json:"ciphertext_sha256"`
	KeyFingerprint      string                        `json:"key_fingerprint"`
	LocalOTBAKPath      string                        `json:"local_otbak_path,omitempty"`
	Complete            *cloud.BackupCompleteResponse `json:"complete,omitempty"`
}

// Engine orchestrates 4-tier discovery, VSS/Mode-B snapshot acquisition, ZIP+manifest packaging,
// 64 KiB framed AES-256-GCM encryption, and resumable 8 MiB cloud upload.
type Engine struct {
	tallyClient *tally.Client
	cloudClient CloudBackupClient
	store       *store.Store
	uploader    *Uploader
}

// NewEngine creates a full backup engine.
func NewEngine(tc *tally.Client, cc CloudBackupClient, st *store.Store) *Engine {
	var up *Uploader
	if cc != nil {
		up = NewUploader(cc, st, nil)
	}
	return &Engine{
		tallyClient: tc,
		cloudClient: cc,
		store:       st,
		uploader:    up,
	}
}

// RunBackup executes a complete zero-torn encrypted backup pipeline and cleans up temporary staging.
func (e *Engine) RunBackup(ctx context.Context, req RunRequest) (*RunResult, error) {
	if err := ValidateRecoveryKey(req.RecoveryKey); err != nil {
		return nil, err
	}
	if req.StagingRoot == "" {
		req.StagingRoot = filepath.Join(os.TempDir(), "opentally-backup-staging")
	}

	disc, err := DiscoverCompanyFolder(ctx, DiscoveryInput{
		CompanyGUID:    req.CompanyGUID,
		CompanyNumber:  req.CompanyNumber,
		UserOverride:   req.UserFolderOverride,
		TallyDirectory: req.TallyDirectory,
		TallyClient:    e.tallyClient,
		MaxFiles:       req.MaxFiles,
		MaxBytes:       req.MaxBytes,
	})
	if err != nil {
		return nil, err
	}

	backupUUID, err := newUUIDv4()
	if err != nil {
		return nil, err
	}

	var gate *tally.TallyGate
	var fetcher ExtentFetcher
	if e.tallyClient != nil {
		gate = e.tallyClient.Gate()
		fetcher = NewTallyExtentFetcher(e.tallyClient)
	}

	snap, err := AcquireSnapshot(ctx, AcquireOptions{
		BackupUUID:          backupUUID,
		SourceDir:           disc.Folder,
		StagingRoot:         req.StagingRoot,
		CompanyName:         req.CompanyName,
		CompanyGUID:         req.CompanyGUID,
		CompanyFolderNumber: disc.CompanyNumber,
		TallyVersion:        req.TallyVersion,
		Gate:                gate,
		ExtentFetcher:       fetcher,
		AllowVSS:            req.AllowVSS,
		MaxFiles:            req.MaxFiles,
		MaxBytes:            req.MaxBytes,
	})
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = os.RemoveAll(snap.StagingDir)
	}()

	zipPath := filepath.Join(req.StagingRoot, backupUUID+".zip")
	defer func() {
		_ = os.Remove(zipPath)
	}()

	manifest, err := BuildBackupZip(snap, zipPath, time.Now().UTC())
	if err != nil {
		return nil, err
	}

	otbakPath := req.LocalOutputPath
	keepLocal := otbakPath != ""
	if otbakPath == "" {
		otbakPath = filepath.Join(req.StagingRoot, backupUUID+".otbak")
	}
	if !keepLocal {
		defer func() {
			_ = os.Remove(otbakPath)
		}()
	}

	encInfo, err := EncryptFileToOTBAK(zipPath, otbakPath, req.RecoveryKey)
	if err != nil {
		return nil, err
	}

	res := &RunResult{
		BackupUUID:          backupUUID,
		CompanyFolder:       disc.Folder,
		CompanyFolderNumber: snap.CompanyFolderNumber,
		DiscoveryTier:       disc.Tier,
		SnapshotMethod:      snap.SnapshotMethod,
		AltMstID:            snap.AltMstID,
		AltVchID:            snap.AltVchID,
		FileCount:           len(manifest.Files),
		UncompressedBytes:   snap.UncompressedBytes,
		EncryptedBytes:      encInfo.EncryptedBytes,
		CiphertextSHA256:    encInfo.CiphertextSHA256,
		KeyFingerprint:      encInfo.KeyFingerprint,
	}
	if keepLocal {
		res.LocalOTBAKPath = otbakPath
	}

	if !req.SkipUpload {
		if e.uploader == nil {
			return res, errors.New("backup: cloud client not configured for upload")
		}
		completeResp, err := e.uploader.Upload(ctx, UploadRequest{
			TallyCompanyID:      req.TallyCompanyID,
			IdentityHash:        req.IdentityHash,
			BackupUUID:          backupUUID,
			OTBAKPath:           otbakPath,
			CompanyFolderNumber: snap.CompanyFolderNumber,
			SnapshotMethod:      snap.SnapshotMethod,
			AltMstID:            snap.AltMstID,
			AltVchID:            snap.AltVchID,
			TallyVersion:        req.TallyVersion,
			UncompressedBytes:   snap.UncompressedBytes,
			EncryptedBytes:      encInfo.EncryptedBytes,
			FileCount:           len(manifest.Files),
			KeyFingerprint:      encInfo.KeyFingerprint,
			CiphertextSHA256:    encInfo.CiphertextSHA256,
			Manifest:            manifest.ToMap(),
			ChunkSizeBytes:      req.ChunkSizeBytes,
		})
		if err != nil {
			return res, err
		}
		res.Complete = completeResp
	}

	if e.store != nil {
		_ = e.store.AppendDiagnostic(ctx, "info", "backup", "BACKUP_VERIFIED",
			fmt.Sprintf("backup_uuid=%s method=%s files=%d encrypted_bytes=%d", backupUUID, snap.SnapshotMethod, res.FileCount, res.EncryptedBytes),
			map[string]string{"key_fingerprint": res.KeyFingerprint})
	}
	return res, nil
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
