package cloud

import (
	"encoding/json"

	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
	"github.com/opentally/opentally-bridge/internal/tally/parsers"
)

// PairRequest exchanges a one-time XXXX-XXXX Crockford Base32 code for per-device credentials.
type PairRequest struct {
	PairingCode  string `json:"pairing_code"`
	Name         string `json:"name,omitempty"`
	MachineName  string `json:"machine_name"`
	OSVersion    string `json:"os_version"`
	AgentVersion string `json:"agent_version"`
}

// PairResponse returns issued device credentials after successful pairing.
type PairResponse struct {
	AgentID     int64  `json:"agent_id"`
	DeviceToken string `json:"device_token"`
	HMACSecret  string `json:"hmac_secret"`
}

// TokenRotateResponse returns newly rotated credentials while keeping prior keys valid during grace window.
type TokenRotateResponse struct {
	AgentID                      int64  `json:"agent_id"`
	DeviceToken                  string `json:"device_token"`
	HMACSecret                   string `json:"hmac_secret"`
	PreviousCredentialsExpiresAt string `json:"previous_credentials_expires_at"`
}

// HeartbeatCompanySummary reports loaded Tally company AlterIDs in heartbeat telemetry.
type HeartbeatCompanySummary struct {
	CompanyGUID   string `json:"company_guid"`
	CompanyNumber string `json:"company_number"`
	BooksFrom     string `json:"books_from"`
	AltMstID      int64  `json:"alt_mst_id"`
	AltVchID      int64  `json:"alt_vch_id"`
	SourcePort    int    `json:"source_port,omitempty"`
	SourceLabel   string `json:"source_label,omitempty"`
}

// HeartbeatRequest reports agent liveness, Tally environment, and 4-point diagnostics.
type HeartbeatRequest struct {
	MachineName       string                    `json:"machine_name,omitempty"`
	OSVersion         string                    `json:"os_version,omitempty"`
	AgentVersion      string                    `json:"agent_version,omitempty"`
	TallyAppName      string                    `json:"tally_app_name,omitempty"`
	TallyVersion      string                    `json:"tally_version,omitempty"`
	TallyEdition      string                    `json:"tally_edition,omitempty"`
	IsEducationalMode bool                      `json:"is_educational_mode"`
	Diagnostics       map[string]any            `json:"diagnostics,omitempty"`
	LoadedCompanies   []HeartbeatCompanySummary `json:"loaded_companies,omitempty"`
}

// CloudCompanyState mirrors linked company cursors and flags returned by Heartbeat / CompanyRegister.
type CloudCompanyState struct {
	TallyCompanyID         int64  `json:"tally_company_id"`
	IdentityHash           string `json:"identity_hash"`
	CompanyGUID            string `json:"company_guid"`
	CompanyNumber          string `json:"company_number"`
	Name                   string `json:"name"`
	BooksFrom              string `json:"books_from,omitempty"`
	SyncEnabled            bool   `json:"sync_enabled"`
	IsSandbox              bool   `json:"is_sandbox"`
	LastMasterAlterID      int64  `json:"last_master_alter_id"`
	LastVoucherAlterID     int64  `json:"last_voucher_alter_id"`
	MinWritableDate        string `json:"min_writable_date,omitempty"`
	BackupRequested        bool   `json:"backup_requested,omitempty"`
	ReportRefreshRequested bool   `json:"report_refresh_requested,omitempty"`
	HasPendingOutbox       bool   `json:"has_pending_outbox,omitempty"`
}

// HeartbeatResponse carries wake hints and linked company cursors from the cloud backend.
type HeartbeatResponse struct {
	ServerTime             string              `json:"server_time"`
	AgentID                int64               `json:"agent_id"`
	ForceSync              bool                `json:"force_sync"`
	RotateCredentials      bool                `json:"rotate_credentials"`
	HasPendingOutbox       bool                `json:"has_pending_outbox"`
	BackupRequested        bool                `json:"backup_requested"`
	ReportRefreshRequested bool                `json:"report_refresh_requested"`
	Companies              []CloudCompanyState `json:"companies"`
}

// CompanyRegisterRequest registers or updates a Tally company identity with the cloud backend.
type CompanyRegisterRequest struct {
	CompanyGUID      string `json:"company_guid"`
	CompanyNumber    string `json:"company_number"`
	Name             string `json:"name"`
	FormalName       string `json:"formal_name,omitempty"`
	GSTIN            string `json:"gstin,omitempty"`
	StateName        string `json:"state_name,omitempty"`
	BooksFrom        string `json:"books_from"` // YYYY-MM-DD
	StartingFrom     string `json:"starting_from,omitempty"`
	EndingAt         string `json:"ending_at,omitempty"`
	LastVoucherDate  string `json:"last_voucher_date,omitempty"`
	IsEditLogEnabled bool   `json:"is_edit_log_enabled"`
	SourcePort       int    `json:"source_port,omitempty"`
	SourceLabel      string `json:"source_label,omitempty"`
}

// CompanyRegisterResponse returns the assigned tally_company_id and committed cursors.
type CompanyRegisterResponse struct {
	TallyCompanyID     int64          `json:"tally_company_id"`
	IdentityHash       string         `json:"identity_hash"`
	CompanyGUID        string         `json:"company_guid"`
	CompanyNumber      string         `json:"company_number"`
	Name               string         `json:"name"`
	BooksFrom          string         `json:"books_from"`
	SyncEnabled        bool           `json:"sync_enabled"`
	IsSandbox          bool           `json:"is_sandbox"`
	LastMasterAlterID  int64          `json:"last_master_alter_id"`
	LastVoucherAlterID int64          `json:"last_voucher_alter_id"`
	MinWritableDate    string         `json:"min_writable_date,omitempty"`
	WritePolicy        map[string]any `json:"write_policy,omitempty"`
	BackupPolicy       map[string]any `json:"backup_policy,omitempty"`
}

// IngestMastersRequest uploads a <=500-row master chunk synchronously.
type IngestMastersRequest struct {
	TallyCompanyID int64                 `json:"tally_company_id"`
	SyncBatchID    string                `json:"sync_batch_id"`
	ChunkIndex     int                   `json:"chunk_index"`
	TotalChunks    int                   `json:"total_chunks"`
	AlterIDFrom    int64                 `json:"alter_id_from"`
	AlterIDTo      int64                 `json:"alter_id_to"`
	ResetCursor    bool                  `json:"reset_cursor,omitempty"`
	Units          []parsers.Unit        `json:"units,omitempty"`
	VoucherTypes   []parsers.VoucherType `json:"voucher_types,omitempty"`
	StockGroups    []parsers.StockGroup  `json:"stock_groups,omitempty"`
	Godowns        []parsers.Godown      `json:"godowns,omitempty"`
	StockItems     []parsers.StockItem   `json:"stock_items,omitempty"`
	Ledgers        []parsers.Ledger      `json:"ledgers,omitempty"`
}

// IngestVouchersRequest uploads a <=500-voucher chunk synchronously.
type IngestVouchersRequest struct {
	TallyCompanyID int64             `json:"tally_company_id"`
	SyncBatchID    string            `json:"sync_batch_id"`
	ChunkIndex     int               `json:"chunk_index"`
	TotalChunks    int               `json:"total_chunks"`
	AlterIDFrom    int64             `json:"alter_id_from"`
	AlterIDTo      int64             `json:"alter_id_to"`
	ResetCursor    bool              `json:"reset_cursor,omitempty"`
	Vouchers       []parsers.Voucher `json:"vouchers"`
}

// IngestBalancesRequest uploads stock balances, ledger balances, and chunked pending bills.
type IngestBalancesRequest struct {
	TallyCompanyID  int64                   `json:"tally_company_id"`
	SyncBatchID     string                  `json:"sync_batch_id"`
	SnapshotBatchID string                  `json:"snapshot_batch_id"`
	ChunkIndex      int                     `json:"chunk_index"`
	TotalChunks     int                     `json:"total_chunks"`
	IsFinalChunk    bool                    `json:"is_final_chunk"`
	StockBalances   []parsers.StockBalance  `json:"stock_balances,omitempty"`
	LedgerBalances  []parsers.LedgerBalance `json:"ledger_balances,omitempty"`
	Bills           []parsers.PendingBill   `json:"bills,omitempty"`
}

// VoucherNumberPatch updates a voucher's number when Tally's Automatic numbering shifts.
type VoucherNumberPatch struct {
	TallyGUID     string `json:"tally_guid"`
	VoucherNumber string `json:"voucher_number"`
	AlterID       int64  `json:"alter_id,omitempty"`
}

// IngestReconcileRequest submits Tier-2 Alt+D tombstones and _vchnumber shift patches.
type IngestReconcileRequest struct {
	TallyCompanyID         int64                `json:"tally_company_id"`
	SyncBatchID            string               `json:"sync_batch_id"`
	ChunkIndex             int                  `json:"chunk_index"`
	TotalChunks            int                  `json:"total_chunks"`
	ResetCursors           bool                 `json:"reset_cursors,omitempty"`
	DeletedVoucherGUIDs    []string             `json:"deleted_voucher_guids,omitempty"`
	DeletedStockItemGUIDs  []string             `json:"deleted_stock_item_guids,omitempty"`
	DeletedLedgerGUIDs     []string             `json:"deleted_ledger_guids,omitempty"`
	DeletedStockGroupGUIDs []string             `json:"deleted_stock_group_guids,omitempty"`
	DeletedGodownGUIDs     []string             `json:"deleted_godown_guids,omitempty"`
	VoucherNumberPatches   []VoucherNumberPatch `json:"voucher_number_patches,omitempty"`
}

// ReportSnapshotPayload carries one paired-extent verified authoritative Tally report snapshot.
type ReportSnapshotPayload struct {
	ReportType     envelopes.ReportType `json:"report_type"`
	PeriodFrom     string               `json:"period_from"` // YYYY-MM-DD
	PeriodTo       string               `json:"period_to"`   // YYYY-MM-DD
	AltMstID       int64                `json:"alt_mst_id"`
	AltVchID       int64                `json:"alt_vch_id"`
	Payload        any                  `json:"payload,omitempty"`
	PayloadJSON    string               `json:"payload_json,omitempty"`
	IsBalanced     *bool                `json:"is_balanced,omitempty"`
	ChecksumSHA256 string               `json:"checksum_sha256"`
	FetchedAt      string               `json:"fetched_at"`
}

// IngestReportsRequest commits one or more authoritative report snapshots.
type IngestReportsRequest struct {
	TallyCompanyID int64                   `json:"tally_company_id"`
	SyncBatchID    string                  `json:"sync_batch_id"`
	ChunkIndex     int                     `json:"chunk_index"`
	TotalChunks    int                     `json:"total_chunks"`
	Reports        []ReportSnapshotPayload `json:"reports"`
}

// IngestResponse is the durable post-commit ACK returned by all 5 ingest endpoints.
type IngestResponse struct {
	Status             string `json:"status"`
	RowsUpserted       int    `json:"rows_upserted,omitempty"`
	RowsDeleted        int    `json:"rows_deleted,omitempty"`
	CursorAdvanced     bool   `json:"cursor_advanced,omitempty"`
	LastMasterAlterID  int64  `json:"last_master_alter_id,omitempty"`
	LastVoucherAlterID int64  `json:"last_voucher_alter_id,omitempty"`
	Replayed           bool   `json:"idempotent_replay,omitempty"`
}

// OutboxLeaseRequest requests up to limit eligible outbox jobs via POST /outbox/lease.
type OutboxLeaseRequest struct {
	TallyCompanyID int64 `json:"tally_company_id,omitempty"`
	Limit          int   `json:"limit,omitempty"`
}

// LeasedOutboxJob describes a single leased bi-directional write/cancel job.
type LeasedOutboxJob struct {
	JobID          int64           `json:"job_id"`
	TallyCompanyID int64           `json:"tally_company_id"`
	IdentityHash   string          `json:"identity_hash,omitempty"`
	IdempotencyKey string          `json:"idempotency_key"`
	RemoteID       string          `json:"remote_id"`
	EntityType     string          `json:"entity_type"`  // 14 voucher types + voucher_cancel + ledger + stock_item
	PostingMode    string          `json:"posting_mode"` // optional | regular | cancel
	VoucherDate    string          `json:"voucher_date,omitempty"`
	LeaseToken     string          `json:"lease_token"`
	LeasedUntil    string          `json:"leased_until,omitempty"`
	MustVerify     bool            `json:"must_verify"`
	Payload        json.RawMessage `json:"payload"`
}

// OutboxLeaseResponse contains leased outbox jobs ready for safe Tally execution.
type OutboxLeaseResponse struct {
	Jobs []LeasedOutboxJob `json:"jobs"`
}

// OutboxAckRequest reports the final verified execution verdict and encrypted-at-rest XML audit payload.
type OutboxAckRequest struct {
	LeaseToken         string                `json:"lease_token"`
	Status             string                `json:"status"` // confirmed | mismatch | posted_unverified | waiting_dependency | failed | dead_letter
	TallyGUID          string                `json:"tally_guid,omitempty"`
	TallyMasterID      string                `json:"tally_master_id,omitempty"`
	TallyVoucherNumber string                `json:"tally_voucher_number,omitempty"`
	Counters           *parsers.ImportResult `json:"counters,omitempty"`
	ReadbackVerdict    string                `json:"readback_verdict,omitempty"` // confirmed | cancelled_verified | mismatch | not_found | failed
	RequestSHA256      string                `json:"request_sha256,omitempty"`
	RequestXML         string                `json:"request_xml,omitempty"`
	ResponseXML        string                `json:"response_xml,omitempty"`
	ErrorCode          string                `json:"error_code,omitempty"`
	ErrorMessage       string                `json:"error_message,omitempty"`
	DurationMs         int64                 `json:"duration_ms,omitempty"`
}

// OutboxAckResponse confirms cloud persistence of the outbox job verdict and audit log.
type OutboxAckResponse struct {
	JobID  int64  `json:"job_id"`
	Status string `json:"status"`
}

// BackupInitRequest initiates an encrypted .otbak cloud backup upload session.
type BackupInitRequest struct {
	TallyCompanyID      int64          `json:"tally_company_id"`
	BackupUUID          string         `json:"backup_uuid"`
	CompanyFolderNumber string         `json:"company_folder_number"`
	SnapshotMethod      string         `json:"snapshot_method"` // vss | quiescent_verified | offline_closed
	AltMstID            int64          `json:"alt_mst_id"`
	AltVchID            int64          `json:"alt_vch_id"`
	TallyVersion        string         `json:"tally_version,omitempty"`
	UncompressedBytes   int64          `json:"uncompressed_bytes"`
	EncryptedBytes      int64          `json:"encrypted_bytes"`
	FileCount           int            `json:"file_count"`
	ChunkSizeBytes      int            `json:"chunk_size_bytes"`
	TotalChunks         int            `json:"total_chunks"`
	EncryptionAlg       string         `json:"encryption_alg"`
	KDFAlg              string         `json:"kdf_alg"`
	KeyFingerprint      string         `json:"key_fingerprint"`
	Manifest            map[string]any `json:"manifest_json,omitempty"`
}

// PresignedPartURL describes one presigned S3/R2 UploadPart URL.
type PresignedPartURL struct {
	PartNumber int    `json:"part_number"`
	URL        string `json:"url"`
}

// BackupInitResponse returns upload transport mode (presigned_multipart or relay) and part URLs.
type BackupInitResponse struct {
	BackupUUID      string             `json:"backup_uuid"`
	UploadMode      string             `json:"upload_mode"`
	ChunkSizeBytes  int                `json:"chunk_size_bytes"`
	PresignedParts  []PresignedPartURL `json:"presigned_parts,omitempty"`
	UploadedChunks  []int              `json:"uploaded_chunks,omitempty"`
}

// BackupChunkResponse acknowledges a single 8 MiB relay chunk upload.
type BackupChunkResponse struct {
	BackupUUID     string `json:"backup_uuid"`
	ChunkIndex     int    `json:"chunk_index"`
	ChunkSHA256    string `json:"chunk_sha256"`
	UploadedChunks []int  `json:"uploaded_chunks"`
}

// BackupStatusResponse returns uploaded chunks and refreshed presigned URLs for seamless resume.
type BackupStatusResponse struct {
	BackupUUID     string             `json:"backup_uuid"`
	Status         string             `json:"status"`
	UploadMode     string             `json:"upload_mode"`
	UploadedChunks []int              `json:"uploaded_chunks"`
	PresignedParts []PresignedPartURL `json:"presigned_parts,omitempty"`
}

// CompletedPart pairs a multipart part_number with its S3/R2 ETag.
type CompletedPart struct {
	PartNumber int    `json:"part_number"`
	ETag       string `json:"etag"`
}

// BackupCompleteRequest finalizes an uploaded .otbak archive and triggers server verification.
type BackupCompleteRequest struct {
	CiphertextSHA256 string          `json:"ciphertext_sha256"`
	EncryptedBytes   int64           `json:"encrypted_bytes"`
	Parts            []CompletedPart `json:"parts,omitempty"`
}

// BackupCompleteResponse confirms server verification and assigned GFS tier.
type BackupCompleteResponse struct {
	BackupUUID    string `json:"backup_uuid"`
	Status        string `json:"status"`
	RetentionTier string `json:"retention_tier"`
}

// BackupDownloadURLResponse returns a short-lived download URL for 1-click Side-by-Side Restore.
type BackupDownloadURLResponse struct {
	BackupUUID       string `json:"backup_uuid"`
	DownloadURL      string `json:"download_url"`
	ExpiresAt        string `json:"expires_at"`
	CiphertextSHA256 string `json:"ciphertext_sha256"`
	KeyFingerprint   string `json:"key_fingerprint"`
}
