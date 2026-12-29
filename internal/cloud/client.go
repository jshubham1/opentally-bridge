package cloud

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/opentally/opentally-bridge/internal/config"
)

const (
	wirePrefix          = "/api/tally-sync/v1"
	maxResponseBodySize = 8 << 20 // 8 MiB cap on cloud JSON responses
)

// APIError represents a non-2xx HTTP error response from the OpenTally cloud API.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("cloud api HTTP %d (%s): %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("cloud api HTTP %d: %s", e.StatusCode, e.Message)
}

// IsUnauthorized returns true for HTTP 401 responses (e.g., revoked credentials).
func (e *APIError) IsUnauthorized() bool { return e.StatusCode == http.StatusUnauthorized }

// IsConflict returns true for HTTP 409 responses (idempotency payload hash mismatch).
func (e *APIError) IsConflict() bool { return e.StatusCode == http.StatusConflict }

// ClientConfig configures the OpenTally Wire Protocol v1.1 HTTPS client.
type ClientConfig struct {
	ServerURL    string
	AgentVersion string
	Credentials  config.Credentials
	CredStore    config.CredentialStore
	HTTPClient   *http.Client
	MaxRetries   int
	BaseBackoff  time.Duration
	Now          func() time.Time
}

// Client implements all 16 OpenTally Wire Protocol v1.1 endpoints with gzip upload,
// canonical HMAC-SHA256 signing, fresh nonce/timestamp per retry, streaming-safe binary
// chunk PUTs, and automatic credential rotation.
type Client struct {
	mu           sync.RWMutex
	baseURL      string
	userAgent    string
	creds        config.Credentials
	credStore    config.CredentialStore
	httpClient   *http.Client
	maxRetries   int
	baseBackoff  time.Duration
	nowFn        func() time.Time
}

// NewClient constructs a Wire Protocol v1.1 cloud client.
func NewClient(cfg ClientConfig) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	if base == "" {
		return nil, errors.New("cloud: server_url is required")
	}
	if _, err := url.Parse(base); err != nil {
		return nil, fmt.Errorf("cloud: invalid server_url: %w", err)
	}
	ver := strings.TrimSpace(cfg.AgentVersion)
	if ver == "" {
		ver = config.AgentVersion
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	maxRetries := cfg.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 3
	}
	baseBackoff := cfg.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = 300 * time.Millisecond
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Client{
		baseURL:     base,
		userAgent:   "OpenTallyBridge/" + ver,
		creds:       cfg.Credentials,
		credStore:   cfg.CredStore,
		httpClient:  hc,
		maxRetries:  maxRetries,
		baseBackoff: baseBackoff,
		nowFn:       nowFn,
	}, nil
}

// Credentials returns a snapshot of the active device credentials.
func (c *Client) Credentials() config.Credentials {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.creds
}

// SetCredentials updates in-memory credentials and persists them if a CredentialStore is configured.
func (c *Client) SetCredentials(creds config.Credentials) error {
	c.mu.Lock()
	c.creds = creds
	store := c.credStore
	c.mu.Unlock()
	if store != nil {
		return store.Save(creds)
	}
	return nil
}

// ComputeCanonicalSignature computes the exact OpenTally Wire Protocol v1.1 HMAC-SHA256 signature:
// METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + IDEMPOTENCY_KEY + "\n" + BODY_SHA256
func ComputeCanonicalSignature(secret, method, rawPath, timestamp, nonce, idempotencyKey, bodySHA256 string) string {
	canonical := strings.Join([]string{
		strings.ToUpper(method),
		rawPath,
		timestamp,
		nonce,
		idempotencyKey,
		strings.ToLower(bodySHA256),
	}, "\n")
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// Pair exchanges a one-time pairing code (no Bearer/HMAC auth) and persists received credentials.
func (c *Client) Pair(ctx context.Context, req PairRequest) (*PairResponse, error) {
	var resp PairResponse
	if err := c.doUnauthenticatedJSON(ctx, http.MethodPost, wirePrefix+"/pair", req, &resp); err != nil {
		return nil, err
	}
	creds := c.Credentials()
	creds.AgentID = resp.AgentID
	creds.DeviceToken = resp.DeviceToken
	creds.HMACSecret = resp.HMACSecret
	if err := c.SetCredentials(creds); err != nil {
		return &resp, fmt.Errorf("cloud: paired but failed to persist credentials: %w", err)
	}
	return &resp, nil
}

// RotateToken requests fresh credentials and persists them immediately.
func (c *Client) RotateToken(ctx context.Context) (*TokenRotateResponse, error) {
	var resp TokenRotateResponse
	if err := c.doSignedJSON(ctx, http.MethodPost, wirePrefix+"/token/rotate", "", struct{}{}, &resp, true); err != nil {
		return nil, err
	}
	old := c.Credentials()
	updated := old
	updated.AgentID = resp.AgentID
	updated.PreviousDeviceToken = old.DeviceToken
	updated.PreviousHMACSecret = old.HMACSecret
	updated.DeviceToken = resp.DeviceToken
	updated.HMACSecret = resp.HMACSecret
	updated.RotatedAt = c.nowFn().UTC().Format(time.RFC3339)
	if err := c.SetCredentials(updated); err != nil {
		return &resp, fmt.Errorf("cloud: rotated token but failed to persist credentials: %w", err)
	}
	return &resp, nil
}

// Heartbeat reports Tally liveness/diagnostics and automatically executes RotateToken
// when the cloud backend signals rotate_credentials=true.
func (c *Client) Heartbeat(ctx context.Context, req HeartbeatRequest) (*HeartbeatResponse, error) {
	var resp HeartbeatResponse
	if err := c.doSignedJSON(ctx, http.MethodPost, wirePrefix+"/heartbeat", "", req, &resp, true); err != nil {
		return nil, err
	}
	if resp.RotateCredentials {
		if _, err := c.RotateToken(ctx); err != nil {
			return &resp, fmt.Errorf("cloud: auto token rotation failed: %w", err)
		}
	}
	return &resp, nil
}

// RegisterCompany registers or updates a Tally company identity and returns committed cursors.
func (c *Client) RegisterCompany(ctx context.Context, req CompanyRegisterRequest) (*CompanyRegisterResponse, error) {
	var resp CompanyRegisterResponse
	if err := c.doSignedJSON(ctx, http.MethodPost, wirePrefix+"/companies/register", "", req, &resp, true); err != nil {
		return nil, err
	}
	return &resp, nil
}

// IngestMasters posts a gzipped master chunk synchronously with X-Idempotency-Key.
func (c *Client) IngestMasters(ctx context.Context, idempKey string, req IngestMastersRequest) (*IngestResponse, error) {
	var resp IngestResponse
	if err := c.doSignedJSON(ctx, http.MethodPost, wirePrefix+"/ingest/masters", idempKey, req, &resp, true); err != nil {
		return nil, err
	}
	return &resp, nil
}

// IngestVouchers posts a gzipped voucher chunk synchronously with X-Idempotency-Key.
func (c *Client) IngestVouchers(ctx context.Context, idempKey string, req IngestVouchersRequest) (*IngestResponse, error) {
	var resp IngestResponse
	if err := c.doSignedJSON(ctx, http.MethodPost, wirePrefix+"/ingest/vouchers", idempKey, req, &resp, true); err != nil {
		return nil, err
	}
	return &resp, nil
}

// IngestBalances posts gzipped stock balances, ledger balances, and pending bills synchronously.
func (c *Client) IngestBalances(ctx context.Context, idempKey string, req IngestBalancesRequest) (*IngestResponse, error) {
	var resp IngestResponse
	if err := c.doSignedJSON(ctx, http.MethodPost, wirePrefix+"/ingest/balances", idempKey, req, &resp, true); err != nil {
		return nil, err
	}
	return &resp, nil
}

// IngestReconcile posts Tier-2 Alt+D tombstones and Automatic _vchnumber shift patches.
func (c *Client) IngestReconcile(ctx context.Context, idempKey string, req IngestReconcileRequest) (*IngestResponse, error) {
	var resp IngestResponse
	if err := c.doSignedJSON(ctx, http.MethodPost, wirePrefix+"/ingest/reconcile", idempKey, req, &resp, true); err != nil {
		return nil, err
	}
	return &resp, nil
}

// IngestReports posts paired-extent verified authoritative Financial/Inventory report snapshots.
func (c *Client) IngestReports(ctx context.Context, idempKey string, req IngestReportsRequest) (*IngestResponse, error) {
	var resp IngestResponse
	if err := c.doSignedJSON(ctx, http.MethodPost, wirePrefix+"/ingest/reports", idempKey, req, &resp, true); err != nil {
		return nil, err
	}
	return &resp, nil
}

// LeaseOutbox calls mutating POST /api/tally-sync/v1/outbox/lease to claim pending/verifying jobs.
func (c *Client) LeaseOutbox(ctx context.Context, req OutboxLeaseRequest) (*OutboxLeaseResponse, error) {
	var resp OutboxLeaseResponse
	if err := c.doSignedJSON(ctx, http.MethodPost, wirePrefix+"/outbox/lease", "", req, &resp, true); err != nil {
		return nil, err
	}
	return &resp, nil
}

// AckOutbox submits the final outbox execution status, 7-counter summary, read-back verdict, and XML audit trail.
func (c *Client) AckOutbox(ctx context.Context, jobID int64, req OutboxAckRequest) (*OutboxAckResponse, error) {
	var resp OutboxAckResponse
	path := fmt.Sprintf("%s/outbox/%d/ack", wirePrefix, jobID)
	if err := c.doSignedJSON(ctx, http.MethodPost, path, "", req, &resp, true); err != nil {
		return nil, err
	}
	return &resp, nil
}

// BackupInit initiates an encrypted .otbak cloud backup upload session.
func (c *Client) BackupInit(ctx context.Context, req BackupInitRequest) (*BackupInitResponse, error) {
	var resp BackupInitResponse
	if err := c.doSignedJSON(ctx, http.MethodPost, wirePrefix+"/backups/init", "", req, &resp, true); err != nil {
		return nil, err
	}
	return &resp, nil
}

// BackupUploadChunk uploads one raw binary chunk (application/octet-stream, zero gzip)
// signing X-Chunk-Sha256 directly in the BODY_SHA256 slot of the canonical HMAC string.
func (c *Client) BackupUploadChunk(ctx context.Context, backupUUID string, chunkIndex int, chunk []byte) (*BackupChunkResponse, error) {
	sum := sha256.Sum256(chunk)
	chunkHex := hex.EncodeToString(sum[:])
	path := fmt.Sprintf("%s/backups/%s/chunks/%d", wirePrefix, url.PathEscape(backupUUID), chunkIndex)

	var resp BackupChunkResponse
	err := c.executeSignedWithRetry(ctx, http.MethodPut, path, "", chunk, "application/octet-stream", "", chunkHex, &resp)
	if err != nil {
		return nil, err
	}
	return &resp, nil
}

// BackupStatus queries uploaded chunk indices and refreshes presigned multipart URLs for resume.
func (c *Client) BackupStatus(ctx context.Context, backupUUID string) (*BackupStatusResponse, error) {
	path := fmt.Sprintf("%s/backups/%s/status", wirePrefix, url.PathEscape(backupUUID))
	var resp BackupStatusResponse
	if err := c.doSignedGET(ctx, path, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// BackupComplete finalizes a cloud backup session and triggers server SHA-256 verification.
func (c *Client) BackupComplete(ctx context.Context, backupUUID string, req BackupCompleteRequest) (*BackupCompleteResponse, error) {
	path := fmt.Sprintf("%s/backups/%s/complete", wirePrefix, url.PathEscape(backupUUID))
	var resp BackupCompleteResponse
	if err := c.doSignedJSON(ctx, http.MethodPost, path, "", req, &resp, true); err != nil {
		return nil, err
	}
	return &resp, nil
}

// BackupDownloadURL retrieves a short-lived signed download URL for 1-click Side-by-Side Restore.
func (c *Client) BackupDownloadURL(ctx context.Context, backupUUID string) (*BackupDownloadURLResponse, error) {
	path := fmt.Sprintf("%s/backups/%s/download-url", wirePrefix, url.PathEscape(backupUUID))
	var resp BackupDownloadURLResponse
	if err := c.doSignedGET(ctx, path, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) doUnauthenticatedJSON(ctx context.Context, method, path string, body any, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("cloud: marshal request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return decodeJSONResponse(resp, out)
}

func (c *Client) doSignedGET(ctx context.Context, path string, out any) error {
	emptyHash := sha256.Sum256(nil)
	return c.executeSignedWithRetry(ctx, http.MethodGet, path, "", nil, "", "", hex.EncodeToString(emptyHash[:]), out)
}

func (c *Client) doSignedJSON(ctx context.Context, method, path, idempKey string, body any, out any, useGzip bool) error {
	jsonBytes, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("cloud: marshal request: %w", err)
	}
	wireBytes := jsonBytes
	contentEncoding := ""
	if useGzip {
		var gzBuf bytes.Buffer
		gz := gzip.NewWriter(&gzBuf)
		if _, err := gz.Write(jsonBytes); err != nil {
			_ = gz.Close()
			return fmt.Errorf("cloud: gzip write: %w", err)
		}
		if err := gz.Close(); err != nil {
			return fmt.Errorf("cloud: gzip close: %w", err)
		}
		wireBytes = gzBuf.Bytes()
		contentEncoding = "gzip"
	}
	sum := sha256.Sum256(wireBytes)
	bodySHA := hex.EncodeToString(sum[:])
	return c.executeSignedWithRetry(ctx, method, path, idempKey, wireBytes, "application/json", contentEncoding, bodySHA, out)
}

func (c *Client) executeSignedWithRetry(
	ctx context.Context,
	method string,
	rawPath string,
	idempKey string,
	wireBytes []byte,
	contentType string,
	contentEncoding string,
	bodySHA256 string,
	out any,
) error {
	var lastErr error
	for attempt := 0; attempt < c.maxRetries; attempt++ {
		if attempt > 0 {
			delay := c.baseBackoff << (attempt - 1)
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
		}

		creds := c.Credentials()
		if creds.DeviceToken == "" || creds.HMACSecret == "" {
			return errors.New("cloud: device credentials not configured")
		}

		// Wire Protocol v1.1 rule: generate a FRESH nonce and timestamp on every retry
		// while preserving the exact X-Idempotency-Key.
		nonce, err := randomNonceHex(16)
		if err != nil {
			return fmt.Errorf("cloud: generate nonce: %w", err)
		}
		ts := strconv.FormatInt(c.nowFn().UTC().Unix(), 10)
		sig := ComputeCanonicalSignature(creds.HMACSecret, method, rawPath, ts, nonce, idempKey, bodySHA256)

		var bodyReader io.Reader
		if wireBytes != nil {
			bodyReader = bytes.NewReader(wireBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+rawPath, bodyReader)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+creds.DeviceToken)
		req.Header.Set("X-Tally-Timestamp", ts)
		req.Header.Set("X-Tally-Nonce", nonce)
		req.Header.Set("X-Tally-Signature", sig)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", c.userAgent)
		if idempKey != "" {
			req.Header.Set("X-Idempotency-Key", idempKey)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if contentEncoding != "" {
			req.Header.Set("Content-Encoding", contentEncoding)
		}
		if method == http.MethodPut && strings.Contains(rawPath, "/chunks/") {
			req.Header.Set("X-Chunk-Sha256", bodySHA256)
		}
		if wireBytes != nil {
			req.ContentLength = int64(len(wireBytes))
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			continue
		}
		decodeErr := decodeJSONResponse(resp, out)
		_ = resp.Body.Close()
		if decodeErr == nil {
			return nil
		}
		lastErr = decodeErr

		var apiErr *APIError
		if errors.As(decodeErr, &apiErr) {
			// Only retry 429 or 5xx transient server failures.
			if apiErr.StatusCode != http.StatusTooManyRequests && apiErr.StatusCode < 500 {
				return apiErr
			}
			continue
		}
		return decodeErr
	}
	return lastErr
}

func decodeJSONResponse(resp *http.Response, out any) error {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodySize))
	if err != nil {
		return fmt.Errorf("cloud: read response body: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errBody struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &errBody)
		msg := strings.TrimSpace(errBody.Message)
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		return &APIError{
			StatusCode: resp.StatusCode,
			Code:       errBody.Error,
			Message:    msg,
		}
	}
	if out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("cloud: decode response JSON: %w", err)
	}
	return nil
}

func randomNonceHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
