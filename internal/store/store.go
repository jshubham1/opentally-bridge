package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

const (
	DefaultDiagRingCapacity = 500

	OutboxStateLeased     = "LEASED"
	OutboxStatePosting    = "POSTING"
	OutboxStateVerifying  = "VERIFYING"
	OutboxStateAckPending = "ACK_PENDING"
	OutboxStateDone       = "DONE"
)

// ErrNotFound indicates a requested record does not exist in SQLite.
var ErrNotFound = errors.New("store: record not found")

// CompanyState persists per-company AlterID watermarks and write-guard metadata.
type CompanyState struct {
	IdentityHash         string
	TallyCompanyID       int64
	CompanyGUID          string
	CompanyNumber        string
	CompanyName          string
	FormalName           string
	GSTIN                string
	StateName            string
	BooksFrom            string
	StartingFrom         string
	EndingAt             string
	LastVoucherDate      string
	MinWritableDate      string
	IsSandbox            bool
	IsEditLogEnabled     bool
	LastMasterAlterID    int64
	LastVoucherAlterID   int64
	LastSyncedAt         string
	LastReconciledAt     string
	LastReportSyncAt     string
	VoucherNumberingJSON string
	FolderOverride       string
	SourcePort           int
	SourceLabel          string
	UpdatedAt            string
}

// BucketEntry represents one GUID item tracked inside a monthly or master SHA-256 bucket.
type BucketEntry struct {
	GUID          string `json:"guid"`
	MasterID      int64  `json:"master_id,omitempty"`
	AlterID       int64  `json:"alter_id,omitempty"`
	VoucherNumber string `json:"voucher_number,omitempty"`
	Date          string `json:"date,omitempty"`
}

// GUIDHashBucket persists monthly voucher (or full master) GUID SHA-256 digests for Tier-2 reconciliation.
type GUIDHashBucket struct {
	IdentityHash string
	EntityKind   string
	BucketKey    string
	SHA256Hash   string
	ItemCount    int
	Entries      []BucketEntry
	UpdatedAt    string
}

// LocalOutboxJob tracks a lease-fenced write/cancel job across crashes (POSTING -> VERIFYING).
type LocalOutboxJob struct {
	JobID              int64
	IdentityHash       string
	TallyCompanyID     int64
	IdempotencyKey     string
	RemoteID           string
	EntityType         string
	PostingMode        string
	VoucherDate        string
	LeaseToken         string
	State              string
	MustVerify         bool
	RequestSHA256      string
	RequestXML         string
	ResponseXML        string
	PayloadJSON        string
	TallyGUID          string
	TallyMasterID      string
	TallyVoucherNumber string
	FinalStatus        string
	ErrorCode          string
	ErrorMessage       string
	CountersJSON       string
	ReadbackVerdict    string
	CreatedAt          string
	UpdatedAt          string
}

// BackupJob tracks local state of an encrypted .otbak cloud backup session.
type BackupJob struct {
	BackupUUID          string
	IdentityHash        string
	TallyCompanyID      int64
	CompanyFolderNumber string
	SnapshotMethod      string
	UploadMode          string
	Status              string
	TotalChunks         int
	UploadedChunks      []int
	UncompressedBytes   int64
	EncryptedBytes      int64
	FileCount           int
	AltMstID            int64
	AltVchID            int64
	KeyFingerprint      string
	CiphertextSHA256    string
	StagingPath         string
	ErrorMessage        string
	CreatedAt           string
	UpdatedAt           string
}

// DiagnosticEntry represents one PII-redacted ring-buffer log record.
type DiagnosticEntry struct {
	ID        int64             `json:"id"`
	Level     string            `json:"level"`
	Component string            `json:"component"`
	EventCode string            `json:"event_code"`
	Message   string            `json:"message"`
	Meta      map[string]string `json:"meta,omitempty"`
	CreatedAt string            `json:"created_at"`
}

// Store wraps pure-Go SQLite (modernc.org/sqlite) with WAL mode and migrations.
type Store struct {
	db               *sql.DB
	diagRingCapacity int
}

// Open initializes (or opens) the SQLite database in WAL mode and applies migrations.
func Open(ctx context.Context, path string) (*Store, error) {
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("store: mkdir db dir: %w", err)
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("store: open sqlite: %w", err)
	}
	// SQLite WAL works best with a single writer pool in-process to avoid SQLITE_BUSY races.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		`PRAGMA journal_mode=WAL;`,
		`PRAGMA synchronous=NORMAL;`,
		`PRAGMA foreign_keys=ON;`,
		`PRAGMA busy_timeout=5000;`,
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: pragma %q: %w", p, err)
		}
	}

	if err := runMigrations(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}

	return &Store{
		db:               db,
		diagRingCapacity: DefaultDiagRingCapacity,
	}, nil
}

// SetDiagRingCapacity overrides the diagnostic log ring buffer cap (useful in tests).
func (s *Store) SetDiagRingCapacity(n int) {
	if n > 0 {
		s.diagRingCapacity = n
	}
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// JournalMode returns the active SQLite journal mode (e.g., "wal" or "memory").
func (s *Store) JournalMode(ctx context.Context) (string, error) {
	var mode string
	if err := s.db.QueryRowContext(ctx, `PRAGMA journal_mode;`).Scan(&mode); err != nil {
		return "", err
	}
	return mode, nil
}

// UpsertCompanyState inserts or updates company metadata and watermarks.
func (s *Store) UpsertCompanyState(ctx context.Context, st CompanyState) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if st.VoucherNumberingJSON == "" {
		st.VoucherNumberingJSON = "[]"
	}
	const q = `
INSERT INTO company_states (
	identity_hash, tally_company_id, company_guid, company_number, company_name,
	formal_name, gstin, state_name, books_from, starting_from, ending_at,
	last_voucher_date, min_writable_date, is_sandbox, is_edit_log_enabled,
	last_master_alter_id, last_voucher_alter_id, last_synced_at, last_reconciled_at,
	last_report_sync_at, voucher_numbering_json, folder_override, source_port, source_label, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(identity_hash) DO UPDATE SET
	tally_company_id      = CASE WHEN excluded.tally_company_id > 0 THEN excluded.tally_company_id ELSE company_states.tally_company_id END,
	company_guid          = excluded.company_guid,
	company_number        = excluded.company_number,
	company_name          = excluded.company_name,
	formal_name           = excluded.formal_name,
	gstin                 = CASE WHEN excluded.gstin <> '' THEN excluded.gstin ELSE company_states.gstin END,
	state_name            = CASE WHEN excluded.state_name <> '' THEN excluded.state_name ELSE company_states.state_name END,
	books_from            = excluded.books_from,
	starting_from         = excluded.starting_from,
	ending_at             = excluded.ending_at,
	last_voucher_date     = excluded.last_voucher_date,
	min_writable_date     = CASE WHEN excluded.min_writable_date <> '' THEN excluded.min_writable_date ELSE company_states.min_writable_date END,
	is_sandbox            = excluded.is_sandbox,
	is_edit_log_enabled   = excluded.is_edit_log_enabled,
	last_master_alter_id  = excluded.last_master_alter_id,
	last_voucher_alter_id = excluded.last_voucher_alter_id,
	last_synced_at        = CASE WHEN excluded.last_synced_at <> '' THEN excluded.last_synced_at ELSE company_states.last_synced_at END,
	last_reconciled_at    = CASE WHEN excluded.last_reconciled_at <> '' THEN excluded.last_reconciled_at ELSE company_states.last_reconciled_at END,
	last_report_sync_at   = CASE WHEN excluded.last_report_sync_at <> '' THEN excluded.last_report_sync_at ELSE company_states.last_report_sync_at END,
	voucher_numbering_json= CASE WHEN excluded.voucher_numbering_json <> '[]' THEN excluded.voucher_numbering_json ELSE company_states.voucher_numbering_json END,
	folder_override       = CASE WHEN excluded.folder_override <> '' THEN excluded.folder_override ELSE company_states.folder_override END,
	source_port           = CASE WHEN excluded.source_port > 0 THEN excluded.source_port ELSE company_states.source_port END,
	source_label          = CASE WHEN excluded.source_label <> '' THEN excluded.source_label ELSE company_states.source_label END,
	updated_at            = excluded.updated_at;`

	_, err := s.db.ExecContext(ctx, q,
		st.IdentityHash, st.TallyCompanyID, st.CompanyGUID, st.CompanyNumber, st.CompanyName,
		st.FormalName, st.GSTIN, st.StateName, st.BooksFrom, st.StartingFrom, st.EndingAt,
		st.LastVoucherDate, st.MinWritableDate, boolToInt(st.IsSandbox), boolToInt(st.IsEditLogEnabled),
		st.LastMasterAlterID, st.LastVoucherAlterID, st.LastSyncedAt, st.LastReconciledAt,
		st.LastReportSyncAt, st.VoucherNumberingJSON, st.FolderOverride, st.SourcePort, st.SourceLabel, now,
	)
	if err != nil {
		return fmt.Errorf("store: upsert company_state: %w", err)
	}
	return nil
}

// GetCompanyState retrieves a company's persisted state by identity_hash.
func (s *Store) GetCompanyState(ctx context.Context, identityHash string) (CompanyState, error) {
	const q = `
SELECT
	identity_hash, tally_company_id, company_guid, company_number, company_name,
	formal_name, gstin, state_name, books_from, starting_from, ending_at,
	last_voucher_date, min_writable_date, is_sandbox, is_edit_log_enabled,
	last_master_alter_id, last_voucher_alter_id, last_synced_at, last_reconciled_at,
	last_report_sync_at, voucher_numbering_json, folder_override, source_port, source_label, updated_at
FROM company_states WHERE identity_hash = ?;`

	var st CompanyState
	var isSandbox, isEditLog int
	err := s.db.QueryRowContext(ctx, q, identityHash).Scan(
		&st.IdentityHash, &st.TallyCompanyID, &st.CompanyGUID, &st.CompanyNumber, &st.CompanyName,
		&st.FormalName, &st.GSTIN, &st.StateName, &st.BooksFrom, &st.StartingFrom, &st.EndingAt,
		&st.LastVoucherDate, &st.MinWritableDate, &isSandbox, &isEditLog,
		&st.LastMasterAlterID, &st.LastVoucherAlterID, &st.LastSyncedAt, &st.LastReconciledAt,
		&st.LastReportSyncAt, &st.VoucherNumberingJSON, &st.FolderOverride, &st.SourcePort, &st.SourceLabel, &st.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return st, ErrNotFound
	}
	if err != nil {
		return st, fmt.Errorf("store: get company_state: %w", err)
	}
	st.IsSandbox = isSandbox != 0
	st.IsEditLogEnabled = isEditLog != 0
	return st, nil
}

// UpdateCompanyWatermarks atomically advances watermarks after a cloud HTTP 200 ACK.
func (s *Store) UpdateCompanyWatermarks(ctx context.Context, identityHash string, masterAlterID, voucherAlterID int64) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx,
		`UPDATE company_states SET last_master_alter_id = ?, last_voucher_alter_id = ?, last_synced_at = ?, updated_at = ? WHERE identity_hash = ?`,
		masterAlterID, voucherAlterID, now, now, identityHash,
	)
	if err != nil {
		return fmt.Errorf("store: update watermarks: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// ResetCompanyWatermarks resets cursors to 0 on backup-rollback detection.
func (s *Store) ResetCompanyWatermarks(ctx context.Context, identityHash string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx,
		`UPDATE company_states SET last_master_alter_id = 0, last_voucher_alter_id = 0, updated_at = ? WHERE identity_hash = ?`,
		now, identityHash,
	)
	return err
}

// UpdateVoucherNumberingJSON persists synced VOUCHERNUMBERSERIES metadata for outbox preflight.
func (s *Store) UpdateVoucherNumberingJSON(ctx context.Context, identityHash, numberingJSON string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx,
		`UPDATE company_states SET voucher_numbering_json = ?, updated_at = ? WHERE identity_hash = ?`,
		numberingJSON, now, identityHash,
	)
	return err
}

// UpdateCompanyFolderOverride sets or clears the user-configured local Tally data folder override.
func (s *Store) UpdateCompanyFolderOverride(ctx context.Context, identityHash, folderOverride string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx,
		`UPDATE company_states SET folder_override = ?, updated_at = ? WHERE identity_hash = ?`,
		folderOverride, now, identityHash,
	)
	if err != nil {
		return fmt.Errorf("store: update folder_override: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// GetCompanyStateByGUID returns the most recently updated company state matching a Tally company GUID.
func (s *Store) GetCompanyStateByGUID(ctx context.Context, companyGUID string) (CompanyState, error) {
	const q = `
SELECT
	identity_hash, tally_company_id, company_guid, company_number, company_name,
	formal_name, gstin, state_name, books_from, starting_from, ending_at,
	last_voucher_date, min_writable_date, is_sandbox, is_edit_log_enabled,
	last_master_alter_id, last_voucher_alter_id, last_synced_at, last_reconciled_at,
	last_report_sync_at, voucher_numbering_json, folder_override, source_port, source_label, updated_at
FROM company_states WHERE company_guid = ? ORDER BY updated_at DESC LIMIT 1;`

	var st CompanyState
	var isSandbox, isEditLog int
	err := s.db.QueryRowContext(ctx, q, companyGUID).Scan(
		&st.IdentityHash, &st.TallyCompanyID, &st.CompanyGUID, &st.CompanyNumber, &st.CompanyName,
		&st.FormalName, &st.GSTIN, &st.StateName, &st.BooksFrom, &st.StartingFrom, &st.EndingAt,
		&st.LastVoucherDate, &st.MinWritableDate, &isSandbox, &isEditLog,
		&st.LastMasterAlterID, &st.LastVoucherAlterID, &st.LastSyncedAt, &st.LastReconciledAt,
		&st.LastReportSyncAt, &st.VoucherNumberingJSON, &st.FolderOverride, &st.SourcePort, &st.SourceLabel, &st.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return st, ErrNotFound
	}
	if err != nil {
		return st, fmt.Errorf("store: get company_state by guid: %w", err)
	}
	st.IsSandbox = isSandbox != 0
	st.IsEditLogEnabled = isEditLog != 0
	return st, nil
}

// ListCompanyStates returns all persisted company states ordered by updated_at DESC.
func (s *Store) ListCompanyStates(ctx context.Context) ([]CompanyState, error) {
	const q = `
SELECT
	identity_hash, tally_company_id, company_guid, company_number, company_name,
	formal_name, gstin, state_name, books_from, starting_from, ending_at,
	last_voucher_date, min_writable_date, is_sandbox, is_edit_log_enabled,
	last_master_alter_id, last_voucher_alter_id, last_synced_at, last_reconciled_at,
	last_report_sync_at, voucher_numbering_json, folder_override, source_port, source_label, updated_at
FROM company_states ORDER BY updated_at DESC;`

	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("store: list company_states: %w", err)
	}
	defer rows.Close()

	var out []CompanyState
	for rows.Next() {
		var st CompanyState
		var isSandbox, isEditLog int
		if err := rows.Scan(
			&st.IdentityHash, &st.TallyCompanyID, &st.CompanyGUID, &st.CompanyNumber, &st.CompanyName,
			&st.FormalName, &st.GSTIN, &st.StateName, &st.BooksFrom, &st.StartingFrom, &st.EndingAt,
			&st.LastVoucherDate, &st.MinWritableDate, &isSandbox, &isEditLog,
			&st.LastMasterAlterID, &st.LastVoucherAlterID, &st.LastSyncedAt, &st.LastReconciledAt,
			&st.LastReportSyncAt, &st.VoucherNumberingJSON, &st.FolderOverride, &st.SourcePort, &st.SourceLabel, &st.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("store: scan company_state: %w", err)
		}
		st.IsSandbox = isSandbox != 0
		st.IsEditLogEnabled = isEditLog != 0
		out = append(out, st)
	}
	return out, rows.Err()
}

// UpsertGUIDHashBucket stores a monthly voucher or master SHA-256 GUID bucket.
func (s *Store) UpsertGUIDHashBucket(ctx context.Context, b GUIDHashBucket) error {
	raw, err := json.Marshal(b.Entries)
	if err != nil {
		return fmt.Errorf("store: marshal bucket entries: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	const q = `
INSERT INTO guid_hash_buckets (
	identity_hash, entity_kind, bucket_key, sha256_hash, item_count, entries_json, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(identity_hash, entity_kind, bucket_key) DO UPDATE SET
	sha256_hash  = excluded.sha256_hash,
	item_count   = excluded.item_count,
	entries_json = excluded.entries_json,
	updated_at   = excluded.updated_at;`

	_, err = s.db.ExecContext(ctx, q, b.IdentityHash, b.EntityKind, b.BucketKey, b.SHA256Hash, b.ItemCount, string(raw), now)
	if err != nil {
		return fmt.Errorf("store: upsert bucket: %w", err)
	}
	return nil
}

// ListGUIDHashBuckets returns all stored buckets for a company and entity kind.
func (s *Store) ListGUIDHashBuckets(ctx context.Context, identityHash, entityKind string) (map[string]GUIDHashBucket, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT bucket_key, sha256_hash, item_count, entries_json, updated_at FROM guid_hash_buckets WHERE identity_hash = ? AND entity_kind = ?`,
		identityHash, entityKind,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list buckets: %w", err)
	}
	defer rows.Close()

	out := make(map[string]GUIDHashBucket)
	for rows.Next() {
		var b GUIDHashBucket
		var raw string
		b.IdentityHash = identityHash
		b.EntityKind = entityKind
		if err := rows.Scan(&b.BucketKey, &b.SHA256Hash, &b.ItemCount, &raw, &b.UpdatedAt); err != nil {
			return nil, fmt.Errorf("store: scan bucket: %w", err)
		}
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &b.Entries); err != nil {
				return nil, fmt.Errorf("store: unmarshal bucket entries: %w", err)
			}
		}
		out[b.BucketKey] = b
	}
	return out, rows.Err()
}

// UpsertOutboxJob records or updates a local lease-fenced outbox job.
func (s *Store) UpsertOutboxJob(ctx context.Context, job LocalOutboxJob) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if job.CreatedAt == "" {
		job.CreatedAt = now
	}
	if job.PayloadJSON == "" {
		job.PayloadJSON = "{}"
	}
	if job.CountersJSON == "" {
		job.CountersJSON = "{}"
	}
	const q = `
INSERT INTO local_outbox (
	job_id, identity_hash, tally_company_id, idempotency_key, remote_id,
	entity_type, posting_mode, voucher_date, lease_token, state, must_verify,
	request_sha256, request_xml, response_xml, payload_json,
	tally_guid, tally_master_id, tally_voucher_number, final_status,
	error_code, error_message, counters_json, readback_verdict, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(job_id) DO UPDATE SET
	lease_token          = excluded.lease_token,
	state                = excluded.state,
	must_verify          = excluded.must_verify,
	request_sha256       = excluded.request_sha256,
	request_xml          = excluded.request_xml,
	response_xml         = excluded.response_xml,
	payload_json         = excluded.payload_json,
	tally_guid           = excluded.tally_guid,
	tally_master_id      = excluded.tally_master_id,
	tally_voucher_number = excluded.tally_voucher_number,
	final_status         = excluded.final_status,
	error_code           = excluded.error_code,
	error_message        = excluded.error_message,
	counters_json        = excluded.counters_json,
	readback_verdict     = excluded.readback_verdict,
	updated_at           = excluded.updated_at;`

	_, err := s.db.ExecContext(ctx, q,
		job.JobID, job.IdentityHash, job.TallyCompanyID, job.IdempotencyKey, job.RemoteID,
		job.EntityType, job.PostingMode, job.VoucherDate, job.LeaseToken, job.State, boolToInt(job.MustVerify),
		job.RequestSHA256, job.RequestXML, job.ResponseXML, job.PayloadJSON,
		job.TallyGUID, job.TallyMasterID, job.TallyVoucherNumber, job.FinalStatus,
		job.ErrorCode, job.ErrorMessage, job.CountersJSON, job.ReadbackVerdict, job.CreatedAt, now,
	)
	if err != nil {
		return fmt.Errorf("store: upsert local_outbox: %w", err)
	}
	return nil
}

// MarkOutboxPosting atomically fences a job in POSTING with must_verify=1 BEFORE sending bytes to Tally.
func (s *Store) MarkOutboxPosting(ctx context.Context, jobID int64, requestSHA256, requestXML string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx,
		`UPDATE local_outbox SET state = ?, must_verify = 1, request_sha256 = ?, request_xml = ?, updated_at = ? WHERE job_id = ?`,
		OutboxStatePosting, requestSHA256, requestXML, now, jobID,
	)
	if err != nil {
		return fmt.Errorf("store: mark outbox posting: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkOutboxVerifying transitions a POSTING/LEASED job into VERIFYING (keeps must_verify=1).
func (s *Store) MarkOutboxVerifying(ctx context.Context, jobID int64, responseXML, countersJSON string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx,
		`UPDATE local_outbox SET state = ?, must_verify = 1, response_xml = ?, counters_json = ?, updated_at = ? WHERE job_id = ?`,
		OutboxStateVerifying, responseXML, countersJSON, now, jobID,
	)
	if err != nil {
		return fmt.Errorf("store: mark outbox verifying: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// GetOutboxJob retrieves a single local outbox job by job_id.
func (s *Store) GetOutboxJob(ctx context.Context, jobID int64) (LocalOutboxJob, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT job_id, identity_hash, tally_company_id, idempotency_key, remote_id,
			entity_type, posting_mode, voucher_date, lease_token, state, must_verify,
			request_sha256, request_xml, response_xml, payload_json,
			tally_guid, tally_master_id, tally_voucher_number, final_status,
			error_code, error_message, counters_json, readback_verdict, created_at, updated_at
		FROM local_outbox WHERE job_id = ?`, jobID)
	if err != nil {
		return LocalOutboxJob{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		return LocalOutboxJob{}, ErrNotFound
	}
	return scanOutboxRow(rows)
}

// ListOutboxMustVerify returns all unfinished jobs requiring crash-recovery verification (POSTING/VERIFYING/must_verify=1).
func (s *Store) ListOutboxMustVerify(ctx context.Context) ([]LocalOutboxJob, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT job_id, identity_hash, tally_company_id, idempotency_key, remote_id,
			entity_type, posting_mode, voucher_date, lease_token, state, must_verify,
			request_sha256, request_xml, response_xml, payload_json,
			tally_guid, tally_master_id, tally_voucher_number, final_status,
			error_code, error_message, counters_json, readback_verdict, created_at, updated_at
		FROM local_outbox
		WHERE state <> ? AND (must_verify = 1 OR state IN (?, ?, ?))
		ORDER BY job_id ASC`,
		OutboxStateDone, OutboxStatePosting, OutboxStateVerifying, OutboxStateAckPending,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list outbox must_verify: %w", err)
	}
	defer rows.Close()

	var out []LocalOutboxJob
	for rows.Next() {
		j, err := scanOutboxRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func scanOutboxRow(rows *sql.Rows) (LocalOutboxJob, error) {
	var j LocalOutboxJob
	var mustVerify int
	if err := rows.Scan(
		&j.JobID, &j.IdentityHash, &j.TallyCompanyID, &j.IdempotencyKey, &j.RemoteID,
		&j.EntityType, &j.PostingMode, &j.VoucherDate, &j.LeaseToken, &j.State, &mustVerify,
		&j.RequestSHA256, &j.RequestXML, &j.ResponseXML, &j.PayloadJSON,
		&j.TallyGUID, &j.TallyMasterID, &j.TallyVoucherNumber, &j.FinalStatus,
		&j.ErrorCode, &j.ErrorMessage, &j.CountersJSON, &j.ReadbackVerdict, &j.CreatedAt, &j.UpdatedAt,
	); err != nil {
		return j, fmt.Errorf("store: scan local_outbox: %w", err)
	}
	j.MustVerify = mustVerify != 0
	return j, nil
}

// UpsertBackupJob creates or updates a local encrypted backup job record.
func (s *Store) UpsertBackupJob(ctx context.Context, bj BackupJob) error {
	chunksJSON, err := json.Marshal(bj.UploadedChunks)
	if err != nil {
		return fmt.Errorf("store: marshal uploaded chunks: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if bj.CreatedAt == "" {
		bj.CreatedAt = now
	}
	const q = `
INSERT INTO backup_jobs (
	backup_uuid, identity_hash, tally_company_id, company_folder_number, snapshot_method,
	upload_mode, status, total_chunks, uploaded_chunks_json, uncompressed_bytes,
	encrypted_bytes, file_count, alt_mst_id, alt_vch_id, key_fingerprint,
	ciphertext_sha256, staging_path, error_message, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(backup_uuid) DO UPDATE SET
	status               = excluded.status,
	upload_mode          = excluded.upload_mode,
	total_chunks         = excluded.total_chunks,
	uploaded_chunks_json = excluded.uploaded_chunks_json,
	uncompressed_bytes   = excluded.uncompressed_bytes,
	encrypted_bytes      = excluded.encrypted_bytes,
	file_count           = excluded.file_count,
	alt_mst_id           = excluded.alt_mst_id,
	alt_vch_id           = excluded.alt_vch_id,
	key_fingerprint      = excluded.key_fingerprint,
	ciphertext_sha256    = excluded.ciphertext_sha256,
	staging_path         = excluded.staging_path,
	error_message        = excluded.error_message,
	updated_at           = excluded.updated_at;`

	_, err = s.db.ExecContext(ctx, q,
		bj.BackupUUID, bj.IdentityHash, bj.TallyCompanyID, bj.CompanyFolderNumber, bj.SnapshotMethod,
		bj.UploadMode, bj.Status, bj.TotalChunks, string(chunksJSON), bj.UncompressedBytes,
		bj.EncryptedBytes, bj.FileCount, bj.AltMstID, bj.AltVchID, bj.KeyFingerprint,
		bj.CiphertextSHA256, bj.StagingPath, bj.ErrorMessage, bj.CreatedAt, now,
	)
	if err != nil {
		return fmt.Errorf("store: upsert backup_job: %w", err)
	}
	return nil
}

// GetBackupJob fetches a backup job by UUID.
func (s *Store) GetBackupJob(ctx context.Context, uuid string) (BackupJob, error) {
	const q = `
SELECT
	backup_uuid, identity_hash, tally_company_id, company_folder_number, snapshot_method,
	upload_mode, status, total_chunks, uploaded_chunks_json, uncompressed_bytes,
	encrypted_bytes, file_count, alt_mst_id, alt_vch_id, key_fingerprint,
	ciphertext_sha256, staging_path, error_message, created_at, updated_at
FROM backup_jobs WHERE backup_uuid = ?;`

	var bj BackupJob
	var chunksRaw string
	err := s.db.QueryRowContext(ctx, q, uuid).Scan(
		&bj.BackupUUID, &bj.IdentityHash, &bj.TallyCompanyID, &bj.CompanyFolderNumber, &bj.SnapshotMethod,
		&bj.UploadMode, &bj.Status, &bj.TotalChunks, &chunksRaw, &bj.UncompressedBytes,
		&bj.EncryptedBytes, &bj.FileCount, &bj.AltMstID, &bj.AltVchID, &bj.KeyFingerprint,
		&bj.CiphertextSHA256, &bj.StagingPath, &bj.ErrorMessage, &bj.CreatedAt, &bj.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return bj, ErrNotFound
	}
	if err != nil {
		return bj, fmt.Errorf("store: get backup_job: %w", err)
	}
	if chunksRaw != "" {
		_ = json.Unmarshal([]byte(chunksRaw), &bj.UploadedChunks)
	}
	return bj, nil
}

// ListBackupJobs returns the most recent local backup job records.
func (s *Store) ListBackupJobs(ctx context.Context, limit int) ([]BackupJob, error) {
	if limit <= 0 {
		limit = 20
	}
	const q = `
SELECT
	backup_uuid, identity_hash, tally_company_id, company_folder_number, snapshot_method,
	upload_mode, status, total_chunks, uploaded_chunks_json, uncompressed_bytes,
	encrypted_bytes, file_count, alt_mst_id, alt_vch_id, key_fingerprint,
	ciphertext_sha256, staging_path, error_message, created_at, updated_at
FROM backup_jobs ORDER BY created_at DESC LIMIT ?;`

	rows, err := s.db.QueryContext(ctx, q, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list backup_jobs: %w", err)
	}
	defer rows.Close()

	var out []BackupJob
	for rows.Next() {
		var bj BackupJob
		var chunksRaw string
		if err := rows.Scan(
			&bj.BackupUUID, &bj.IdentityHash, &bj.TallyCompanyID, &bj.CompanyFolderNumber, &bj.SnapshotMethod,
			&bj.UploadMode, &bj.Status, &bj.TotalChunks, &chunksRaw, &bj.UncompressedBytes,
			&bj.EncryptedBytes, &bj.FileCount, &bj.AltMstID, &bj.AltVchID, &bj.KeyFingerprint,
			&bj.CiphertextSHA256, &bj.StagingPath, &bj.ErrorMessage, &bj.CreatedAt, &bj.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("store: scan backup_job: %w", err)
		}
		if chunksRaw != "" {
			_ = json.Unmarshal([]byte(chunksRaw), &bj.UploadedChunks)
		}
		out = append(out, bj)
	}
	return out, rows.Err()
}

// AppendDiagnostic writes a PII-redacted log entry and prunes oldest rows beyond ring capacity.
func (s *Store) AppendDiagnostic(ctx context.Context, level, component, eventCode, message string, meta map[string]string) error {
	cleanMsg := RedactPII(message)
	cleanMeta := RedactMeta(meta)
	metaJSON := "{}"
	if len(cleanMeta) > 0 {
		if raw, err := json.Marshal(cleanMeta); err == nil {
			metaJSON = string(raw)
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin diag tx: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO diagnostic_logs(level, component, event_code, message, meta_json, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		level, component, eventCode, cleanMsg, metaJSON, now,
	); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("store: insert diagnostic: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM diagnostic_logs WHERE id NOT IN (SELECT id FROM diagnostic_logs ORDER BY id DESC LIMIT ?)`,
		s.diagRingCapacity,
	); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("store: prune diagnostics: %w", err)
	}
	return tx.Commit()
}

// RecentDiagnostics returns up to limit newest PII-redacted diagnostic entries.
func (s *Store) RecentDiagnostics(ctx context.Context, limit int) ([]DiagnosticEntry, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, level, component, event_code, message, meta_json, created_at FROM diagnostic_logs ORDER BY id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list diagnostics: %w", err)
	}
	defer rows.Close()

	var out []DiagnosticEntry
	for rows.Next() {
		var e DiagnosticEntry
		var metaRaw string
		if err := rows.Scan(&e.ID, &e.Level, &e.Component, &e.EventCode, &e.Message, &metaRaw, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("store: scan diagnostic: %w", err)
		}
		if metaRaw != "" && metaRaw != "{}" {
			_ = json.Unmarshal([]byte(metaRaw), &e.Meta)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
