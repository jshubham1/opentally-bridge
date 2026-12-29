package cloud_test

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/opentally/opentally-bridge/internal/cloud"
	"github.com/opentally/opentally-bridge/internal/config"
)

func TestCloudWireProtocolHMACGzipFreshNonceRetryRotationAndBinaryChunkPUT(t *testing.T) {
	ctx := context.Background()

	var mu sync.Mutex
	activeToken := "initial-device-token"
	activeSecret := "initial-hmac-secret-256-bit"
	seenNonces := make(map[string]bool)
	var retryNonces []string
	var retryIdempKeys []string
	ingestAttempts := 0
	rotated := false

	verifySigned := func(r *http.Request, body []byte, isBinaryChunk bool) {
		mu.Lock()
		tok := activeToken
		sec := activeSecret
		mu.Unlock()

		if got := r.Header.Get("Authorization"); got != "Bearer "+tok {
			t.Errorf("Authorization mismatch on %s: got %q, want Bearer %q", r.URL.Path, got, tok)
		}
		ts := r.Header.Get("X-Tally-Timestamp")
		nonce := r.Header.Get("X-Tally-Nonce")
		sig := r.Header.Get("X-Tally-Signature")
		idemp := r.Header.Get("X-Idempotency-Key")
		if ts == "" || nonce == "" || sig == "" {
			t.Errorf("missing required HMAC headers on %s", r.URL.Path)
			return
		}
		mu.Lock()
		if seenNonces[nonce] {
			t.Errorf("replayed nonce %q on %s", nonce, r.URL.Path)
		}
		seenNonces[nonce] = true
		mu.Unlock()

		var bodySHA string
		if isBinaryChunk {
			if r.Header.Get("Content-Encoding") != "" {
				t.Errorf("binary chunk PUT must NOT be gzip encoded")
			}
			bodySHA = r.Header.Get("X-Chunk-Sha256")
			sum := sha256.Sum256(body)
			if bodySHA != hex.EncodeToString(sum[:]) {
				t.Errorf("X-Chunk-Sha256 mismatch")
			}
		} else {
			sum := sha256.Sum256(body)
			bodySHA = hex.EncodeToString(sum[:])
		}

		// Canonical string MUST use raw URL Path (no query string).
		wantSig := cloud.ComputeCanonicalSignature(sec, r.Method, r.URL.Path, ts, nonce, idemp, bodySHA)
		if sig != wantSig {
			t.Errorf("HMAC signature mismatch on %s:\n got: %s\nwant: %s", r.URL.Path, sig, wantSig)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)

		switch {
		case r.URL.Path == "/api/tally-sync/v1/pair":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(cloud.PairResponse{
				AgentID:     7,
				DeviceToken: activeToken,
				HMACSecret:  activeSecret,
			})
			return

		case r.URL.Path == "/api/tally-sync/v1/heartbeat":
			verifySigned(r, raw, false)
			if r.Header.Get("Content-Encoding") != "gzip" {
				t.Errorf("expected gzip on heartbeat")
			}
			if r.Header.Get("X-Idempotency-Key") != "" {
				t.Errorf("expected empty X-Idempotency-Key on heartbeat")
			}
			mu.Lock()
			needRotate := !rotated
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(cloud.HeartbeatResponse{
				AgentID:           7,
				RotateCredentials: needRotate,
			})
			return

		case r.URL.Path == "/api/tally-sync/v1/token/rotate":
			verifySigned(r, raw, false)
			mu.Lock()
			activeToken = "rotated-device-token"
			activeSecret = "rotated-hmac-secret-256-bit"
			rotated = true
			tok, sec := activeToken, activeSecret
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(cloud.TokenRotateResponse{
				AgentID:                      7,
				DeviceToken:                  tok,
				HMACSecret:                   sec,
				PreviousCredentialsExpiresAt: time.Now().Add(5 * time.Minute).Format(time.RFC3339),
			})
			return

		case r.URL.Path == "/api/tally-sync/v1/ingest/vouchers":
			verifySigned(r, raw, false)
			mu.Lock()
			ingestAttempts++
			retryNonces = append(retryNonces, r.Header.Get("X-Tally-Nonce"))
			retryIdempKeys = append(retryIdempKeys, r.Header.Get("X-Idempotency-Key"))
			attempt := ingestAttempts
			mu.Unlock()

			// Verify gzip body inflates to valid JSON.
			gz, err := gzip.NewReader(io.NopCloser(bytesReader(raw)))
			if err != nil {
				t.Errorf("expected valid gzip payload: %v", err)
			} else {
				_, _ = io.ReadAll(gz)
				_ = gz.Close()
			}
			if attempt == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":"busy","message":"retry"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(cloud.IngestResponse{Status: "ok", RowsUpserted: 1, CursorAdvanced: true})
			return

		case r.URL.Path == "/api/tally-sync/v1/backups/uuid-1/chunks/0":
			verifySigned(r, raw, true)
			_ = json.NewEncoder(w).Encode(cloud.BackupChunkResponse{
				BackupUUID:     "uuid-1",
				ChunkIndex:     0,
				ChunkSHA256:    r.Header.Get("X-Chunk-Sha256"),
				UploadedChunks: []int{0},
			})
			return

		case r.URL.Path == "/api/tally-sync/v1/backups/uuid-1/status":
			verifySigned(r, raw, false)
			_ = json.NewEncoder(w).Encode(cloud.BackupStatusResponse{
				BackupUUID:     "uuid-1",
				Status:         "uploading",
				UploadMode:     "relay",
				UploadedChunks: []int{0},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	credStore := config.NewProtectedFileStore(filepath.Join(t.TempDir(), "creds.bin"))
	client, err := cloud.NewClient(cloud.ClientConfig{
		ServerURL:   srv.URL,
		CredStore:   credStore,
		MaxRetries:  3,
		BaseBackoff: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	// 1. Pair and persist credentials.
	if _, err := client.Pair(ctx, cloud.PairRequest{
		PairingCode: "V7KM-4Q9P", MachineName: "SHOP-PC", OSVersion: "Windows 11", AgentVersion: "1.0.0",
	}); err != nil {
		t.Fatalf("Pair failed: %v", err)
	}

	// 2. Heartbeat receives rotate_credentials=true -> automatically rotates and persists!
	hbResp, err := client.Heartbeat(ctx, cloud.HeartbeatRequest{AgentVersion: "1.0.0"})
	if err != nil || !hbResp.RotateCredentials {
		t.Fatalf("Heartbeat failed: resp=%+v err=%v", hbResp, err)
	}
	persisted, err := credStore.Load()
	if err != nil || persisted.DeviceToken != "rotated-device-token" || persisted.HMACSecret != "rotated-hmac-secret-256-bit" {
		t.Fatalf("expected rotated credentials persisted, got %+v err=%v", persisted, err)
	}

	// 3. Ingest retries HTTP 503 with FRESH nonce while keeping SAME X-Idempotency-Key and using rotated creds!
	if _, err := client.IngestVouchers(ctx, "idemp-vch-1", cloud.IngestVouchersRequest{
		TallyCompanyID: 1, SyncBatchID: "b1", TotalChunks: 1,
	}); err != nil {
		t.Fatalf("IngestVouchers failed: %v", err)
	}
	if len(retryNonces) != 2 || retryNonces[0] == retryNonces[1] {
		t.Fatalf("expected 2 distinct fresh nonces across retry, got %v", retryNonces)
	}
	if retryIdempKeys[0] != "idemp-vch-1" || retryIdempKeys[1] != "idemp-vch-1" {
		t.Fatalf("expected identical X-Idempotency-Key across retry, got %v", retryIdempKeys)
	}

	// 4. Binary chunk PUT (zero gzip, X-Chunk-Sha256 signed directly) + GET status.
	chunk := []byte("encrypted-otbak-chunk-payload-bytes")
	if _, err := client.BackupUploadChunk(ctx, "uuid-1", 0, chunk); err != nil {
		t.Fatalf("BackupUploadChunk failed: %v", err)
	}
	status, err := client.BackupStatus(ctx, "uuid-1")
	if err != nil || len(status.UploadedChunks) != 1 {
		t.Fatalf("BackupStatus failed: status=%+v err=%v", status, err)
	}
}

func bytesReader(b []byte) io.Reader {
	return &sliceReader{b: b}
}

type sliceReader struct {
	b []byte
	i int
}

func (r *sliceReader) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
}
