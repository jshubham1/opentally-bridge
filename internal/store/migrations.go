package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type migration struct {
	version int
	name    string
	sql     string
	fn      func(ctx context.Context, tx *sql.Tx) error
}

var migrations = []migration{
	{
		version: 1,
		name:    "initial_opentally_bridge_schema",
		sql: `
CREATE TABLE IF NOT EXISTS company_states (
	identity_hash          TEXT PRIMARY KEY,
	tally_company_id       INTEGER NOT NULL DEFAULT 0,
	company_guid           TEXT NOT NULL,
	company_number         TEXT NOT NULL DEFAULT '',
	company_name           TEXT NOT NULL,
	formal_name            TEXT NOT NULL DEFAULT '',
	gstin                  TEXT NOT NULL DEFAULT '',
	state_name             TEXT NOT NULL DEFAULT '',
	books_from             TEXT NOT NULL,
	starting_from          TEXT NOT NULL DEFAULT '',
	ending_at              TEXT NOT NULL DEFAULT '',
	last_voucher_date      TEXT NOT NULL DEFAULT '',
	min_writable_date      TEXT NOT NULL DEFAULT '',
	is_sandbox             INTEGER NOT NULL DEFAULT 0,
	is_edit_log_enabled    INTEGER NOT NULL DEFAULT 0,
	last_master_alter_id   INTEGER NOT NULL DEFAULT 0,
	last_voucher_alter_id  INTEGER NOT NULL DEFAULT 0,
	last_synced_at         TEXT NOT NULL DEFAULT '',
	last_reconciled_at     TEXT NOT NULL DEFAULT '',
	last_report_sync_at    TEXT NOT NULL DEFAULT '',
	voucher_numbering_json TEXT NOT NULL DEFAULT '[]',
	folder_override        TEXT NOT NULL DEFAULT '',
	updated_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS guid_hash_buckets (
	identity_hash TEXT NOT NULL,
	entity_kind   TEXT NOT NULL,
	bucket_key    TEXT NOT NULL,
	sha256_hash   TEXT NOT NULL,
	item_count    INTEGER NOT NULL DEFAULT 0,
	entries_json  TEXT NOT NULL DEFAULT '[]',
	updated_at    TEXT NOT NULL,
	PRIMARY KEY (identity_hash, entity_kind, bucket_key)
);

CREATE TABLE IF NOT EXISTS local_outbox (
	job_id               INTEGER PRIMARY KEY,
	identity_hash        TEXT NOT NULL,
	tally_company_id     INTEGER NOT NULL DEFAULT 0,
	idempotency_key      TEXT NOT NULL UNIQUE,
	remote_id            TEXT NOT NULL,
	entity_type          TEXT NOT NULL,
	posting_mode         TEXT NOT NULL,
	voucher_date         TEXT NOT NULL DEFAULT '',
	lease_token          TEXT NOT NULL,
	state                TEXT NOT NULL,
	must_verify          INTEGER NOT NULL DEFAULT 0,
	request_sha256       TEXT NOT NULL DEFAULT '',
	request_xml          TEXT NOT NULL DEFAULT '',
	response_xml         TEXT NOT NULL DEFAULT '',
	payload_json         TEXT NOT NULL DEFAULT '{}',
	tally_guid           TEXT NOT NULL DEFAULT '',
	tally_master_id      TEXT NOT NULL DEFAULT '',
	tally_voucher_number TEXT NOT NULL DEFAULT '',
	final_status         TEXT NOT NULL DEFAULT '',
	error_code           TEXT NOT NULL DEFAULT '',
	error_message        TEXT NOT NULL DEFAULT '',
	counters_json        TEXT NOT NULL DEFAULT '{}',
	readback_verdict     TEXT NOT NULL DEFAULT '',
	created_at           TEXT NOT NULL,
	updated_at           TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_local_outbox_state ON local_outbox(state, must_verify);
CREATE INDEX IF NOT EXISTS idx_local_outbox_remote ON local_outbox(identity_hash, remote_id);

CREATE TABLE IF NOT EXISTS backup_jobs (
	backup_uuid           TEXT PRIMARY KEY,
	identity_hash         TEXT NOT NULL,
	tally_company_id      INTEGER NOT NULL DEFAULT 0,
	company_folder_number TEXT NOT NULL,
	snapshot_method       TEXT NOT NULL,
	upload_mode           TEXT NOT NULL DEFAULT 'relay',
	status                TEXT NOT NULL,
	total_chunks          INTEGER NOT NULL DEFAULT 0,
	uploaded_chunks_json  TEXT NOT NULL DEFAULT '[]',
	uncompressed_bytes    INTEGER NOT NULL DEFAULT 0,
	encrypted_bytes       INTEGER NOT NULL DEFAULT 0,
	file_count            INTEGER NOT NULL DEFAULT 0,
	alt_mst_id            INTEGER NOT NULL DEFAULT 0,
	alt_vch_id            INTEGER NOT NULL DEFAULT 0,
	key_fingerprint       TEXT NOT NULL DEFAULT '',
	ciphertext_sha256     TEXT NOT NULL DEFAULT '',
	staging_path          TEXT NOT NULL DEFAULT '',
	error_message         TEXT NOT NULL DEFAULT '',
	created_at            TEXT NOT NULL,
	updated_at            TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_backup_jobs_company ON backup_jobs(identity_hash, created_at);

CREATE TABLE IF NOT EXISTS diagnostic_logs (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	level      TEXT NOT NULL,
	component  TEXT NOT NULL,
	event_code TEXT NOT NULL,
	message    TEXT NOT NULL,
	meta_json  TEXT NOT NULL DEFAULT '{}',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_diag_logs_created ON diagnostic_logs(id DESC);
`,
	},
	{
		version: 2,
		name:    "add_company_source_port_and_label",
		fn: func(ctx context.Context, tx *sql.Tx) error {
			if err := ensureColumn(ctx, tx, "company_states", "source_port", "INTEGER NOT NULL DEFAULT 0"); err != nil {
				return err
			}
			if err := ensureColumn(ctx, tx, "company_states", "source_label", "TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
			return nil
		},
	},
}

func ensureColumn(ctx context.Context, tx *sql.Tx, table, column, columnDef string) error {
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s);`, table))
	if err != nil {
		return fmt.Errorf("store: inspect table %s: %w", table, err)
	}
	exists := false
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: scan table_info(%s): %w", table, err)
		}
		if strings.EqualFold(name, column) {
			exists = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	if exists {
		return nil
	}
	stmt := fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s;`, table, column, columnDef)
	if _, err := tx.ExecContext(ctx, stmt); err != nil {
		return fmt.Errorf("store: alter %s add %s: %w", table, column, err)
	}
	return nil
}

func runMigrations(ctx context.Context, db *sql.DB) error {
	const createTable = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version    INTEGER PRIMARY KEY,
	name       TEXT NOT NULL,
	applied_at TEXT NOT NULL
);`
	if _, err := db.ExecContext(ctx, createTable); err != nil {
		return fmt.Errorf("store: create schema_migrations: %w", err)
	}

	for _, m := range migrations {
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, m.version).Scan(&count); err != nil {
			return fmt.Errorf("store: check migration %d: %w", m.version, err)
		}
		if count > 0 {
			continue
		}

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("store: begin migration %d: %w", m.version, err)
		}
		if m.sql != "" {
			if _, err := tx.ExecContext(ctx, m.sql); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("store: exec migration %d (%s): %w", m.version, m.name, err)
			}
		}
		if m.fn != nil {
			if err := m.fn(ctx, tx); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("store: run migration %d (%s): %w", m.version, m.name, err)
			}
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO schema_migrations(version, name, applied_at) VALUES (?, ?, ?)`,
			m.version,
			m.name,
			time.Now().UTC().Format(time.RFC3339Nano),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: record migration %d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit migration %d: %w", m.version, err)
		}
	}
	return nil
}
