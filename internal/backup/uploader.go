package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/opentally/opentally-bridge/internal/cloud"
	"github.com/opentally/opentally-bridge/internal/store"
)

const (
	// DefaultChunkSizeBytes is 8 MiB — safe for S3/R2 (>=5 MiB min), Nginx 64 MiB, and Cloudflare 100 MB caps.
	DefaultChunkSizeBytes = 8 << 20
	// DefaultMaxResumeRounds bounds how many resume passes the uploader attempts after disconnects.
	DefaultMaxResumeRounds = 5
)

// CloudBackupClient abstracts the 5 OpenTally Wire Protocol v1.1 backup endpoints.
type CloudBackupClient interface {
	BackupInit(ctx context.Context, req cloud.BackupInitRequest) (*cloud.BackupInitResponse, error)
	BackupUploadChunk(ctx context.Context, backupUUID string, chunkIndex int, chunk []byte) (*cloud.BackupChunkResponse, error)
	BackupStatus(ctx context.Context, backupUUID string) (*cloud.BackupStatusResponse, error)
	BackupComplete(ctx context.Context, backupUUID string, req cloud.BackupCompleteRequest) (*cloud.BackupCompleteResponse, error)
	BackupDownloadURL(ctx context.Context, backupUUID string) (*cloud.BackupDownloadURLResponse, error)
}

// UploadRequest carries metadata and the encrypted .otbak path for resumable chunked upload.
type UploadRequest struct {
	TallyCompanyID      int64
	IdentityHash        string
	BackupUUID          string
	OTBAKPath           string
	CompanyFolderNumber string
	SnapshotMethod      string
	AltMstID            int64
	AltVchID            int64
	TallyVersion        string
	UncompressedBytes   int64
	EncryptedBytes      int64
	FileCount           int
	KeyFingerprint      string
	CiphertextSHA256    string
	Manifest            map[string]any
	ChunkSizeBytes      int
	Resume              bool
	// PresignedETags optionally supplies already-uploaded part ETags when resuming a multipart session.
	PresignedETags map[int]string
}

// Uploader executes resumable 8 MiB chunked uploads over either direct presigned_multipart
// (S3/R2 HTTP PUT returning ETag) or Bagisto relay (cloud.Client signing X-Chunk-Sha256).
type Uploader struct {
	cloudClient     CloudBackupClient
	store           *store.Store
	directHTTP      *http.Client
	maxResumeRounds int
	retryBackoff    time.Duration
}

// NewUploader creates a resumable backup uploader.
func NewUploader(cc CloudBackupClient, st *store.Store, directHTTP *http.Client) *Uploader {
	if directHTTP == nil {
		directHTTP = &http.Client{Timeout: 90 * time.Second}
	}
	return &Uploader{
		cloudClient:     cc,
		store:           st,
		directHTTP:      directHTTP,
		maxResumeRounds: DefaultMaxResumeRounds,
		retryBackoff:    500 * time.Millisecond,
	}
}

// SetRetryPolicy adjusts resume attempts and delay (primarily for fast deterministic unit tests).
func (u *Uploader) SetRetryPolicy(maxRounds int, backoff time.Duration) {
	if maxRounds > 0 {
		u.maxResumeRounds = maxRounds
	}
	if backoff >= 0 {
		u.retryBackoff = backoff
	}
}

// Upload transmits an encrypted .otbak archive in resumable chunks and finalizes server verification.
func (u *Uploader) Upload(ctx context.Context, req UploadRequest) (*cloud.BackupCompleteResponse, error) {
	if u.cloudClient == nil {
		return nil, errors.New("backup: cloud client is required for upload")
	}
	fi, err := os.Stat(req.OTBAKPath)
	if err != nil {
		return nil, fmt.Errorf("backup: stat otbak: %w", err)
	}
	encBytes := fi.Size()
	if req.EncryptedBytes <= 0 {
		req.EncryptedBytes = encBytes
	}
	chunkSize := req.ChunkSizeBytes
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSizeBytes
	}

	totalChunks := int((encBytes + int64(chunkSize) - 1) / int64(chunkSize))
	if totalChunks <= 0 {
		totalChunks = 1
	}

	var uploadMode string
	uploadedSet := make(map[int]bool)
	presignedURLs := make(map[int]string)
	completedETags := make(map[int]string)
	for pn, etag := range req.PresignedETags {
		completedETags[pn] = etag
	}

	if req.Resume {
		statusResp, err := u.cloudClient.BackupStatus(ctx, req.BackupUUID)
		if err != nil {
			return nil, fmt.Errorf("backup: resume status: %w", err)
		}
		uploadMode = statusResp.UploadMode
		for _, idx := range statusResp.UploadedChunks {
			uploadedSet[idx] = true
		}
		for _, p := range statusResp.PresignedParts {
			presignedURLs[p.PartNumber] = p.URL
		}
	} else {
		initResp, err := u.cloudClient.BackupInit(ctx, cloud.BackupInitRequest{
			TallyCompanyID:      req.TallyCompanyID,
			BackupUUID:          req.BackupUUID,
			CompanyFolderNumber: req.CompanyFolderNumber,
			SnapshotMethod:      req.SnapshotMethod,
			AltMstID:            req.AltMstID,
			AltVchID:            req.AltVchID,
			TallyVersion:        req.TallyVersion,
			UncompressedBytes:   req.UncompressedBytes,
			EncryptedBytes:      encBytes,
			FileCount:           req.FileCount,
			ChunkSizeBytes:      chunkSize,
			TotalChunks:         totalChunks,
			EncryptionAlg:       OTBAKCipherName,
			KDFAlg:              OTBAKKDFName,
			KeyFingerprint:      req.KeyFingerprint,
			Manifest:            req.Manifest,
		})
		if err != nil {
			return nil, fmt.Errorf("backup: init upload: %w", err)
		}
		uploadMode = initResp.UploadMode
		if initResp.ChunkSizeBytes > 0 && initResp.ChunkSizeBytes != chunkSize {
			chunkSize = initResp.ChunkSizeBytes
			totalChunks = int((encBytes + int64(chunkSize) - 1) / int64(chunkSize))
			if totalChunks <= 0 {
				totalChunks = 1
			}
		}
		for _, idx := range initResp.UploadedChunks {
			uploadedSet[idx] = true
		}
		for _, p := range initResp.PresignedParts {
			presignedURLs[p.PartNumber] = p.URL
		}
	}
	if uploadMode == "" {
		uploadMode = "relay"
	}

	u.persistProgress(ctx, req, uploadMode, "uploading", totalChunks, uploadedSet, "")

	f, err := os.Open(req.OTBAKPath)
	if err != nil {
		return nil, fmt.Errorf("backup: open otbak: %w", err)
	}
	defer f.Close()

	var lastErr error
	for round := 0; round < u.maxResumeRounds; round++ {
		if round > 0 {
			if u.retryBackoff > 0 {
				timer := time.NewTimer(u.retryBackoff)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					return nil, ctx.Err()
				}
			}
			// Resume via BackupStatus: discover already-committed chunks and refresh expired presigned URLs.
			stResp, stErr := u.cloudClient.BackupStatus(ctx, req.BackupUUID)
			if stErr != nil {
				lastErr = stErr
				continue
			}
			if stResp.UploadMode != "" {
				uploadMode = stResp.UploadMode
			}
			for _, idx := range stResp.UploadedChunks {
				uploadedSet[idx] = true
			}
			for _, p := range stResp.PresignedParts {
				presignedURLs[p.PartNumber] = p.URL
			}
		}

		roundFailed := false
		for idx := 0; idx < totalChunks; idx++ {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if uploadedSet[idx] {
				if uploadMode != "presigned_multipart" || completedETags[idx+1] != "" {
					continue
				}
			}

			offset := int64(idx) * int64(chunkSize)
			length := int64(chunkSize)
			if offset+length > encBytes {
				length = encBytes - offset
			}
			chunkBuf := make([]byte, length)
			if _, err := io.ReadFull(io.NewSectionReader(f, offset, length), chunkBuf); err != nil {
				return nil, fmt.Errorf("backup: read chunk %d: %w", idx, err)
			}

			if uploadMode == "presigned_multipart" {
				partNum := idx + 1
				partURL, ok := presignedURLs[partNum]
				if !ok || strings.TrimSpace(partURL) == "" {
					// Refresh presigned URLs via BackupStatus.
					stResp, stErr := u.cloudClient.BackupStatus(ctx, req.BackupUUID)
					if stErr != nil {
						lastErr = stErr
						roundFailed = true
						break
					}
					for _, p := range stResp.PresignedParts {
						presignedURLs[p.PartNumber] = p.URL
					}
					partURL = presignedURLs[partNum]
					if partURL == "" {
						return nil, fmt.Errorf("backup: missing presigned URL for part %d", partNum)
					}
				}
				etag, putErr := u.uploadPresignedPart(ctx, partURL, chunkBuf)
				if putErr != nil {
					lastErr = fmt.Errorf("backup: presigned part %d upload: %w", partNum, putErr)
					roundFailed = true
					break
				}
				completedETags[partNum] = etag
				uploadedSet[idx] = true
				u.persistProgress(ctx, req, uploadMode, "uploading", totalChunks, uploadedSet, "")
			} else {
				chunkResp, putErr := u.cloudClient.BackupUploadChunk(ctx, req.BackupUUID, idx, chunkBuf)
				if putErr != nil {
					lastErr = fmt.Errorf("backup: relay chunk %d upload: %w", idx, putErr)
					roundFailed = true
					break
				}
				uploadedSet[idx] = true
				if chunkResp != nil {
					for _, doneIdx := range chunkResp.UploadedChunks {
						uploadedSet[doneIdx] = true
					}
				}
				u.persistProgress(ctx, req, uploadMode, "uploading", totalChunks, uploadedSet, "")
			}
		}

		if !roundFailed {
			lastErr = nil
			break
		}
	}

	if lastErr != nil {
		u.persistProgress(ctx, req, uploadMode, "failed", totalChunks, uploadedSet, lastErr.Error())
		return nil, lastErr
	}

	var parts []cloud.CompletedPart
	if uploadMode == "presigned_multipart" {
		parts = make([]cloud.CompletedPart, 0, totalChunks)
		for partNum := 1; partNum <= totalChunks; partNum++ {
			etag := completedETags[partNum]
			if etag == "" {
				return nil, fmt.Errorf("backup: missing ETag for multipart part %d", partNum)
			}
			parts = append(parts, cloud.CompletedPart{
				PartNumber: partNum,
				ETag:       etag,
			})
		}
	}

	completeResp, err := u.cloudClient.BackupComplete(ctx, req.BackupUUID, cloud.BackupCompleteRequest{
		CiphertextSHA256: req.CiphertextSHA256,
		EncryptedBytes:   encBytes,
		Parts:            parts,
	})
	if err != nil {
		u.persistProgress(ctx, req, uploadMode, "failed", totalChunks, uploadedSet, err.Error())
		return nil, fmt.Errorf("backup: complete upload: %w", err)
	}

	u.persistProgress(ctx, req, uploadMode, "verified", totalChunks, uploadedSet, "")
	return completeResp, nil
}

func (u *Uploader) uploadPresignedPart(ctx context.Context, targetURL string, chunk []byte) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, bytes.NewReader(chunk))
	if err != nil {
		return "", err
	}
	// AWS S3 & Cloudflare R2 SigV4 presigned URLs reject unsigned headers (403 SignatureDoesNotMatch).
	// Only attach X-Amz-Content-Sha256 or Content-Type when explicitly listed in X-Amz-SignedHeaders.
	signed := parsePresignedSignedHeaders(targetURL)
	if signed["content-type"] {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	if signed["x-amz-content-sha256"] {
		sum := sha256.Sum256(chunk)
		req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
	}
	req.ContentLength = int64(len(chunk))

	resp, err := u.directHTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d from presigned upload URL", resp.StatusCode)
	}
	etag := strings.TrimSpace(resp.Header.Get("ETag"))
	if etag == "" {
		return "", errors.New("presigned upload response missing ETag header")
	}
	return strings.Trim(etag, `"`), nil
}

func parsePresignedSignedHeaders(rawURL string) map[string]bool {
	out := make(map[string]bool)
	u, err := url.Parse(rawURL)
	if err != nil {
		return out
	}
	for k, vals := range u.Query() {
		if !strings.EqualFold(k, "X-Amz-SignedHeaders") {
			continue
		}
		for _, v := range vals {
			for _, part := range strings.Split(v, ";") {
				h := strings.ToLower(strings.TrimSpace(part))
				if h != "" {
					out[h] = true
				}
			}
		}
	}
	return out
}

func (u *Uploader) persistProgress(
	ctx context.Context,
	req UploadRequest,
	uploadMode, status string,
	totalChunks int,
	uploadedSet map[int]bool,
	errMsg string,
) {
	if u.store == nil {
		return
	}
	indices := make([]int, 0, len(uploadedSet))
	for idx := range uploadedSet {
		indices = append(indices, idx)
	}
	sort.Ints(indices)
	_ = u.store.UpsertBackupJob(ctx, store.BackupJob{
		BackupUUID:          req.BackupUUID,
		IdentityHash:        req.IdentityHash,
		TallyCompanyID:      req.TallyCompanyID,
		CompanyFolderNumber: req.CompanyFolderNumber,
		SnapshotMethod:      req.SnapshotMethod,
		UploadMode:          uploadMode,
		Status:              status,
		TotalChunks:         totalChunks,
		UploadedChunks:      indices,
		UncompressedBytes:   req.UncompressedBytes,
		EncryptedBytes:      req.EncryptedBytes,
		FileCount:           req.FileCount,
		AltMstID:            req.AltMstID,
		AltVchID:            req.AltVchID,
		KeyFingerprint:      req.KeyFingerprint,
		CiphertextSHA256:    req.CiphertextSHA256,
		StagingPath:         req.OTBAKPath,
		ErrorMessage:        errMsg,
	})
}
