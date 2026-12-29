package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreWALAndCompanyWatermarks(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "bridge.db")

	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer st.Close()

	mode, err := st.JournalMode(ctx)
	if err != nil {
		t.Fatalf("JournalMode failed: %v", err)
	}
	if strings.ToLower(mode) != "wal" {
		t.Fatalf("expected WAL journal mode, got %q", mode)
	}

	co := CompanyState{
		IdentityHash:       "hash-co-1",
		TallyCompanyID:     11,
		CompanyGUID:        "b710994d-3517-4bd2-b235-df5b84310556",
		CompanyNumber:      "100001",
		CompanyName:        "Acme Traders",
		BooksFrom:          "20260401",
		StartingFrom:       "20260401",
		EndingAt:           "20270331",
		MinWritableDate:    "20260601",
		LastMasterAlterID:  100,
		LastVoucherAlterID: 250,
	}
	if err := st.UpsertCompanyState(ctx, co); err != nil {
		t.Fatalf("UpsertCompanyState failed: %v", err)
	}

	got, err := st.GetCompanyState(ctx, co.IdentityHash)
	if err != nil {
		t.Fatalf("GetCompanyState failed: %v", err)
	}
	if got.LastMasterAlterID != 100 || got.LastVoucherAlterID != 250 || got.MinWritableDate != "20260601" {
		t.Fatalf("unexpected company state: %+v", got)
	}

	if err := st.UpdateCompanyWatermarks(ctx, co.IdentityHash, 140, 320); err != nil {
		t.Fatalf("UpdateCompanyWatermarks failed: %v", err)
	}
	got, _ = st.GetCompanyState(ctx, co.IdentityHash)
	if got.LastMasterAlterID != 140 || got.LastVoucherAlterID != 320 {
		t.Fatalf("watermarks not updated: %+v", got)
	}

	if err := st.ResetCompanyWatermarks(ctx, co.IdentityHash); err != nil {
		t.Fatalf("ResetCompanyWatermarks failed: %v", err)
	}
	got, _ = st.GetCompanyState(ctx, co.IdentityHash)
	if got.LastMasterAlterID != 0 || got.LastVoucherAlterID != 0 {
		t.Fatalf("watermarks not reset: %+v", got)
	}
}

func TestStoreOutboxCrashRecoveryAndBucketsAndBackups(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "bridge.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer st.Close()

	// Monthly GUID SHA-256 bucket roundtrip.
	bucket := GUIDHashBucket{
		IdentityHash: "hash-co-1",
		EntityKind:   "voucher",
		BucketKey:    "2026-06",
		SHA256Hash:   "deadbeef",
		ItemCount:    2,
		Entries: []BucketEntry{
			{GUID: "g-1", MasterID: 1, AlterID: 10, VoucherNumber: "INV/001", Date: "20260601"},
			{GUID: "g-2", MasterID: 2, AlterID: 12, VoucherNumber: "INV/002", Date: "20260605"},
		},
	}
	if err := st.UpsertGUIDHashBucket(ctx, bucket); err != nil {
		t.Fatalf("UpsertGUIDHashBucket failed: %v", err)
	}
	buckets, err := st.ListGUIDHashBuckets(ctx, "hash-co-1", "voucher")
	if err != nil {
		t.Fatalf("ListGUIDHashBuckets failed: %v", err)
	}
	if len(buckets["2026-06"].Entries) != 2 || buckets["2026-06"].Entries[1].VoucherNumber != "INV/002" {
		t.Fatalf("unexpected bucket entries: %+v", buckets)
	}

	// Outbox lease -> POSTING -> crash recovery list -> VERIFYING -> DONE.
	job := LocalOutboxJob{
		JobID:          99,
		IdentityHash:   "hash-co-1",
		TallyCompanyID: 11,
		IdempotencyKey: "idemp-99",
		RemoteID:       "ot-11-sinv-01",
		EntityType:     "sales_invoice",
		PostingMode:    "optional",
		VoucherDate:    "20260615",
		LeaseToken:     "lease-abc",
		State:          OutboxStateLeased,
	}
	if err := st.UpsertOutboxJob(ctx, job); err != nil {
		t.Fatalf("UpsertOutboxJob failed: %v", err)
	}
	if err := st.MarkOutboxPosting(ctx, 99, "sha256-req", "<ENVELOPE/>"); err != nil {
		t.Fatalf("MarkOutboxPosting failed: %v", err)
	}

	mustVerify, err := st.ListOutboxMustVerify(ctx)
	if err != nil {
		t.Fatalf("ListOutboxMustVerify failed: %v", err)
	}
	if len(mustVerify) != 1 || mustVerify[0].State != OutboxStatePosting || !mustVerify[0].MustVerify {
		t.Fatalf("expected 1 POSTING must_verify job, got %+v", mustVerify)
	}

	if err := st.MarkOutboxVerifying(ctx, 99, "<IMPORTRESULT/>", `{"created":1}`); err != nil {
		t.Fatalf("MarkOutboxVerifying failed: %v", err)
	}
	gotJob, err := st.GetOutboxJob(ctx, 99)
	if err != nil {
		t.Fatalf("GetOutboxJob failed: %v", err)
	}
	if gotJob.State != OutboxStateVerifying || !gotJob.MustVerify {
		t.Fatalf("expected VERIFYING state, got %+v", gotJob)
	}

	// Backup job roundtrip.
	bj := BackupJob{
		BackupUUID:          "01JH9ZBACKUP",
		IdentityHash:        "hash-co-1",
		TallyCompanyID:      11,
		CompanyFolderNumber: "100001",
		SnapshotMethod:      "quiescent_verified",
		UploadMode:          "relay",
		Status:              "uploading",
		TotalChunks:         3,
		UploadedChunks:      []int{0, 1},
		KeyFingerprint:      "0123456789abcdef",
	}
	if err := st.UpsertBackupJob(ctx, bj); err != nil {
		t.Fatalf("UpsertBackupJob failed: %v", err)
	}
	gotBJ, err := st.GetBackupJob(ctx, "01JH9ZBACKUP")
	if err != nil {
		t.Fatalf("GetBackupJob failed: %v", err)
	}
	if len(gotBJ.UploadedChunks) != 2 || gotBJ.Status != "uploading" {
		t.Fatalf("unexpected backup job: %+v", gotBJ)
	}
}

func TestDiagnosticRingBufferAndPIIRedaction(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "diag.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer st.Close()
	st.SetDiagRingCapacity(3)

	rawMsg := "Failed for GSTIN 08AABCS1429B1ZB email buyer@example.com phone +91 9829012345 Bearer supersecrettoken123 code V7KM-4Q9P <ENVELOPE><VOUCHER>secret</VOUCHER></ENVELOPE>"
	meta := map[string]string{
		"party_name": "Secret Party",
		"token":      "abc123456789",
		"company_id": "11",
	}
	for i := 0; i < 5; i++ {
		if err := st.AppendDiagnostic(ctx, "error", "outbox", "WRITE_ERR", rawMsg, meta); err != nil {
			t.Fatalf("AppendDiagnostic failed: %v", err)
		}
	}

	logs, err := st.RecentDiagnostics(ctx, 10)
	if err != nil {
		t.Fatalf("RecentDiagnostics failed: %v", err)
	}
	if len(logs) != 3 {
		t.Fatalf("expected ring buffer capped at 3, got %d", len(logs))
	}
	msg := logs[0].Message
	for _, leaked := range []string{"08AABCS1429B1ZB", "buyer@example.com", "9829012345", "supersecrettoken123", "V7KM-4Q9P", "<ENVELOPE>"} {
		if strings.Contains(msg, leaked) {
			t.Fatalf("PII leaked in diagnostic log (%s): %s", leaked, msg)
		}
	}
	if logs[0].Meta["party_name"] != "[REDACTED]" || logs[0].Meta["token"] != "[REDACTED]" || logs[0].Meta["company_id"] != "11" {
		t.Fatalf("unexpected redacted meta: %+v", logs[0].Meta)
	}
}
