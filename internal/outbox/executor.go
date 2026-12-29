package outbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/opentally/opentally-bridge/internal/cloud"
	"github.com/opentally/opentally-bridge/internal/store"
	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
	"github.com/opentally/opentally-bridge/internal/tally/parsers"
)

// CloudOutboxClient abstracts the two cloud outbox endpoints for testability.
type CloudOutboxClient interface {
	LeaseOutbox(ctx context.Context, req cloud.OutboxLeaseRequest) (*cloud.OutboxLeaseResponse, error)
	AckOutbox(ctx context.Context, jobID int64, req cloud.OutboxAckRequest) (*cloud.OutboxAckResponse, error)
}

// CancelPayload carries the full original voucher XML envelope required for safe ACTION="Cancel".
// Supports both Go-native and Bagisto PHP Wire Protocol v1.1 field names.
type CancelPayload struct {
	CompanyName        string `json:"company_name"`
	Action             string `json:"action,omitempty"`
	TallyAction        string `json:"tally_action,omitempty"`
	GUID               string `json:"guid"`
	TargetTallyGUID    string `json:"target_tally_guid,omitempty"`
	RemoteID           string `json:"remote_id"`
	VoucherDate        string `json:"voucher_date"`
	OriginalXML        string `json:"original_xml"`
	OriginalRequestXML string `json:"original_request_xml,omitempty"`
	CancelNarration    string `json:"cancel_narration,omitempty"`
	Reason             string `json:"reason,omitempty"`
}

// ExecutionSummary reports the outcome of a single outbox job execution.
type ExecutionSummary struct {
	JobID           int64
	Status          string
	ReadbackVerdict string
	TallyGUID       string
	TallyMasterID   string
	ErrorCode       string
	SkippedPost     bool
}

// Executor implements the 10-Layer Anti-Corruption Bi-Directional Write Engine:
//   - Local SQLite POSTING -> VERIFYING crash recovery + server must_verify enforcement
//   - Educational Mode guard (blocks non-sandbox production writes)
//   - Closed GST Period (min_writable_date) + FY date bounds guard
//   - Series-level VOUCHERNUMBERSERIES.* Auto Renumber back-date block
//   - Integer-paise zero-sum & Indian GST state-code validation
//   - Hard-disabled ACTION="Delete"
//   - Deterministic REMOTEID/GUID pre-write existence check
//   - Single-flight PriorityWrite TallyGate POST
//   - Strict 7-counter ImportResult parse (catching silent EXCEPTIONS=1 & Cancel ALTERED=1/CANCELLED=0)
//   - Mandatory read-back verification (exact Date, IsOptional/IsCancelled, 0-paise party amount; master GUID/MASTERID capture)
//   - Cloud ACK with encrypted-at-rest request/response XML audit trail
type Executor struct {
	tallyClient *tally.Client
	cloudClient CloudOutboxClient
	store       *store.Store
	nowFn       func() time.Time
}

// NewExecutor creates an outbox executor.
func NewExecutor(tc *tally.Client, cc CloudOutboxClient, st *store.Store) *Executor {
	return &Executor{
		tallyClient: tc,
		cloudClient: cc,
		store:       st,
		nowFn:       time.Now,
	}
}

// ProcessPending recovers any crashed local POSTING/VERIFYING jobs first, then leases and
// executes newly eligible cloud outbox jobs for the given company.
func (e *Executor) ProcessPending(ctx context.Context, env *tally.Environment, co store.CompanyState, limit int) ([]ExecutionSummary, error) {
	if limit <= 0 {
		limit = 10
	}
	var summaries []ExecutionSummary

	// 1. Crash Recovery: resolve any local SQLite jobs left in POSTING/VERIFYING/ACK_PENDING first!
	recovered, err := e.RecoverLocalJobs(ctx, env, co)
	if err != nil {
		return summaries, err
	}
	summaries = append(summaries, recovered...)

	// 2. Lease fresh pending/verifying jobs from cloud via mutating POST /outbox/lease.
	leaseResp, err := e.cloudClient.LeaseOutbox(ctx, cloud.OutboxLeaseRequest{
		TallyCompanyID: co.TallyCompanyID,
		Limit:          limit,
	})
	if err != nil {
		return summaries, fmt.Errorf("outbox: lease jobs: %w", err)
	}

	for _, job := range leaseResp.Jobs {
		sum, err := e.ExecuteLeasedJob(ctx, env, co, job)
		if err != nil {
			return summaries, err
		}
		summaries = append(summaries, sum)
	}
	return summaries, nil
}

// RecoverLocalJobs resumes any jobs left in POSTING, VERIFYING, or ACK_PENDING after a crash
// or power loss, strictly enforcing GUID verification BEFORE ever retrying a POST.
func (e *Executor) RecoverLocalJobs(ctx context.Context, env *tally.Environment, co store.CompanyState) ([]ExecutionSummary, error) {
	pending, err := e.store.ListOutboxMustVerify(ctx)
	if err != nil {
		return nil, err
	}
	var out []ExecutionSummary
	for _, local := range pending {
		if co.IdentityHash != "" && local.IdentityHash != "" && local.IdentityHash != co.IdentityHash {
			continue
		}
		if local.State == store.OutboxStateAckPending {
			ackReq := buildAckFromLocal(local)
			if _, err := e.cloudClient.AckOutbox(ctx, local.JobID, ackReq); err != nil {
				return out, fmt.Errorf("outbox: replay ack job %d: %w", local.JobID, err)
			}
			local.State = store.OutboxStateDone
			_ = e.store.UpsertOutboxJob(ctx, local)
			out = append(out, ExecutionSummary{
				JobID:           local.JobID,
				Status:          local.FinalStatus,
				ReadbackVerdict: local.ReadbackVerdict,
				TallyGUID:       local.TallyGUID,
				TallyMasterID:   local.TallyMasterID,
				ErrorCode:       local.ErrorCode,
				SkippedPost:     true,
			})
			continue
		}

		// Re-run through ExecuteLeasedJob with MustVerify=true so Tally is ALWAYS queried first!
		leased := cloud.LeasedOutboxJob{
			JobID:          local.JobID,
			TallyCompanyID: local.TallyCompanyID,
			IdentityHash:   local.IdentityHash,
			IdempotencyKey: local.IdempotencyKey,
			RemoteID:       local.RemoteID,
			EntityType:     local.EntityType,
			PostingMode:    local.PostingMode,
			VoucherDate:    local.VoucherDate,
			LeaseToken:     local.LeaseToken,
			MustVerify:     true,
			Payload:        json.RawMessage(local.PayloadJSON),
		}
		sum, err := e.ExecuteLeasedJob(ctx, env, co, leased)
		if err != nil {
			return out, err
		}
		out = append(out, sum)
	}
	return out, nil
}

// ExecuteLeasedJob executes one leased outbox job through Layers 5–10 of the Anti-Corruption Shield.
func (e *Executor) ExecuteLeasedJob(ctx context.Context, env *tally.Environment, co store.CompanyState, job cloud.LeasedOutboxJob) (ExecutionSummary, error) {
	start := e.nowFn()
	local := store.LocalOutboxJob{
		JobID:          job.JobID,
		IdentityHash:   co.IdentityHash,
		TallyCompanyID: job.TallyCompanyID,
		IdempotencyKey: job.IdempotencyKey,
		RemoteID:       job.RemoteID,
		EntityType:     job.EntityType,
		PostingMode:    job.PostingMode,
		VoucherDate:    job.VoucherDate,
		LeaseToken:     job.LeaseToken,
		State:          store.OutboxStateLeased,
		MustVerify:     job.MustVerify,
		PayloadJSON:    string(job.Payload),
	}
	if err := e.store.UpsertOutboxJob(ctx, local); err != nil {
		return ExecutionSummary{}, err
	}

	// Hard-disallow delete action at the very top of execution.
	if strings.EqualFold(job.PostingMode, "delete") || strings.EqualFold(job.EntityType, "delete") {
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", "DELETE_ACTION_FORBIDDEN", tally.ErrDeleteActionForbidden.Error(), nil, "", "", "", false)
	}

	// Layer 5A: Educational Mode Guard (block production writes unless company.IsSandbox=true).
	if env != nil && env.IsEducationalMode && !co.IsSandbox {
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", "EDUCATIONAL_MODE_BLOCKED",
			"Tally is in Educational Mode; production writes are blocked unless company is marked sandbox", nil, "", "", "", false)
	}

	switch job.EntityType {
	case "voucher_cancel":
		return e.executeVoucherCancel(ctx, co, local, job, start)
	case "ledger":
		return e.executeLedgerCreate(ctx, env, co, local, job, start)
	case "stock_item":
		return e.executeStockItemCreate(ctx, env, co, local, job, start)
	default:
		return e.executeVoucherCreate(ctx, co, local, job, start)
	}
}

func (e *Executor) executeVoucherCreate(ctx context.Context, co store.CompanyState, local store.LocalOutboxJob, job cloud.LeasedOutboxJob, start time.Time) (ExecutionSummary, error) {
	req, err := decodeVoucherWritePayload(job.Payload, co, job)
	if err != nil {
		code := "INVALID_PAYLOAD"
		if errors.Is(err, tally.ErrDeleteActionForbidden) {
			code = "DELETE_ACTION_FORBIDDEN"
		}
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", code, err.Error(), nil, "", "", "", false)
	}

	// Layer 5B: Closed GST period lock (min_writable_date) + FY date range check.
	if err := validateCompanyDateLocks(co, req.Date); err != nil {
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", "CLOSED_PERIOD_LOCKED", err.Error(), nil, "", "", "", false)
	}

	// Layer 5C: Series-level VOUCHERNUMBERSERIES.* preflight (blocks back-dated Regular on Auto Renumber!).
	if code, err := applyVoucherNumberingPreflight(co, &req); err != nil {
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", code, err.Error(), nil, "", "", "", false)
	}

	// Layer 5D: Build + validate zero-sum int64 paise, Dr/Cr polarity, GST state code, GSTIN checksum.
	reqXML, err := envelopes.BuildVoucherCreateEnvelope(req)
	if err != nil {
		code := "PREFLIGHT_VALIDATION_FAILED"
		if errors.Is(err, tally.ErrDeleteActionForbidden) {
			code = "DELETE_ACTION_FORBIDDEN"
		}
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", code, err.Error(), nil, "", "", "", false)
	}
	local.RequestXML = reqXML
	local.RequestSHA256 = sha256Hex(reqXML)

	// Layer 6: Pre-write deterministic REMOTEID/GUID existence check (also handles crashed POSTING recovery!).
	existing, err := e.lookupVoucherInTally(ctx, req.CompanyName, req.GUID, req.RemoteID)
	if err == nil && existing != nil {
		verdict, status, errCode, errMsg := verifyVoucherReadBack(req, *existing)
		return e.finalizeAndAck(ctx, local, start, status, verdict, errCode, errMsg, nil, existing.GUID, strconv.FormatInt(existing.MasterID, 10), existing.VoucherNumber, true)
	}

	// Layer 7: Durable SQLite POSTING + must_verify=1 fence BEFORE sending bytes over TCP!
	if err := e.store.MarkOutboxPosting(ctx, local.JobID, local.RequestSHA256, reqXML); err != nil {
		return ExecutionSummary{}, err
	}
	local.State = store.OutboxStatePosting
	local.MustVerify = true

	respBytes, err := e.tallyClient.SendXML(ctx, tally.PriorityWrite, tally.RetrySingleAttempt, 0, reqXML)
	if err != nil {
		// On transport/timeout error, keep local SQLite row in POSTING (must_verify=1) and attempt read-back immediately!
		if rb, rbErr := e.lookupVoucherInTally(ctx, req.CompanyName, req.GUID, req.RemoteID); rbErr == nil && rb != nil {
			verdict, status, errCode, errMsg := verifyVoucherReadBack(req, *rb)
			return e.finalizeAndAck(ctx, local, start, status, verdict, errCode, errMsg, nil, rb.GUID, strconv.FormatInt(rb.MasterID, 10), rb.VoucherNumber, false)
		}
		return ExecutionSummary{}, fmt.Errorf("outbox: tally write transport failure (fenced in POSTING for verification): %w", err)
	}
	local.ResponseXML = string(respBytes)

	// Layer 8: Strict 7-counter parse (catches silent EXCEPTIONS=1 & missing master dependencies!).
	importRes, parseErr := parsers.ParseImportResult(respBytes)
	countersJSON, _ := json.Marshal(importRes)
	local.CountersJSON = string(countersJSON)
	_ = e.store.MarkOutboxVerifying(ctx, local.JobID, local.ResponseXML, local.CountersJSON)

	if parseErr != nil {
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", "IMPORT_RESULT_PARSE_ERROR", parseErr.Error(), importRes, "", "", "", false)
	}
	if importRes.IsMissingDependencyError() {
		return e.finalizeAndAck(ctx, local, start, "waiting_dependency", "failed", "MISSING_TALLY_MASTER", strings.Join(importRes.LineErrors, "; "), importRes, "", "", "", false)
	}
	if err := importRes.ValidateCreate(); err != nil {
		code := "TALLY_IMPORT_ERROR"
		if errors.Is(err, parsers.ErrSilentImportException) {
			code = "TALLY_IMPORT_EXCEPTION"
		}
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", code, err.Error(), importRes, "", "", "", false)
	}

	// Layer 9: Mandatory Read-Back Verification by GUID/REMOTEID!
	found, rbErr := e.lookupVoucherInTally(ctx, req.CompanyName, req.GUID, req.RemoteID)
	if rbErr != nil || found == nil {
		msg := "voucher created according to counters but not returned by GUID read-back"
		if rbErr != nil {
			msg = rbErr.Error()
		}
		return e.finalizeAndAck(ctx, local, start, "posted_unverified", "not_found", "READBACK_NOT_FOUND", msg, importRes, req.GUID, strconv.FormatInt(importRes.LastVchID, 10), req.VoucherNumber, false)
	}

	verdict, status, errCode, errMsg := verifyVoucherReadBack(req, *found)
	masterID := strconv.FormatInt(found.MasterID, 10)
	if found.MasterID == 0 && importRes.LastVchID > 0 {
		masterID = strconv.FormatInt(importRes.LastVchID, 10)
	}
	return e.finalizeAndAck(ctx, local, start, status, verdict, errCode, errMsg, importRes, found.GUID, masterID, found.VoucherNumber, false)
}

func (e *Executor) executeVoucherCancel(ctx context.Context, co store.CompanyState, local store.LocalOutboxJob, job cloud.LeasedOutboxJob, start time.Time) (ExecutionSummary, error) {
	var cp CancelPayload
	if err := json.Unmarshal(job.Payload, &cp); err != nil {
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", "INVALID_CANCEL_PAYLOAD", err.Error(), nil, "", "", "", false)
	}
	if strings.EqualFold(strings.TrimSpace(cp.Action), "delete") || strings.EqualFold(strings.TrimSpace(cp.TallyAction), "delete") {
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", "DELETE_ACTION_FORBIDDEN", tally.ErrDeleteActionForbidden.Error(), nil, "", "", "", false)
	}
	if cp.CompanyName == "" {
		cp.CompanyName = co.CompanyName
	}
	if cp.RemoteID == "" {
		cp.RemoteID = job.RemoteID
	}
	if cp.GUID == "" {
		cp.GUID = strings.TrimSpace(cp.TargetTallyGUID)
	}
	if cp.GUID == "" {
		cp.GUID = cp.RemoteID
	}
	if strings.TrimSpace(cp.OriginalXML) == "" {
		cp.OriginalXML = cp.OriginalRequestXML
	}
	if strings.TrimSpace(cp.CancelNarration) == "" {
		cp.CancelNarration = strings.TrimSpace(cp.Reason)
	}
	vchDate := parsers.NormalizeTallyDate(cp.VoucherDate)
	if vchDate == "" && job.VoucherDate != "" {
		vchDate = parsers.NormalizeTallyDate(job.VoucherDate)
	}
	if vchDate != "" {
		if err := validateCompanyDateLocks(co, vchDate); err != nil {
			return e.finalizeAndAck(ctx, local, start, "failed", "failed", "CLOSED_PERIOD_LOCKED", err.Error(), nil, "", "", "", false)
		}
	}

	// Build full-body ACTION="Cancel" (refuses minimal stubs and hard-disallows ACTION="Delete").
	cancelXML, err := envelopes.BuildVoucherCancelEnvelope(cp.OriginalXML, cp.CancelNarration)
	if err != nil {
		code := "INVALID_CANCEL_ENVELOPE"
		if errors.Is(err, tally.ErrDeleteActionForbidden) {
			code = "DELETE_ACTION_FORBIDDEN"
		}
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", code, err.Error(), nil, "", "", "", false)
	}
	local.RequestXML = cancelXML
	local.RequestSHA256 = sha256Hex(cancelXML)

	// Layer 6: Pre-check if voucher is ALREADY cancelled in Tally (crash recovery / idempotency).
	if existing, err := e.lookupVoucherInTally(ctx, cp.CompanyName, cp.GUID, cp.RemoteID); err == nil && existing != nil && existing.IsCancelled {
		return e.finalizeAndAck(ctx, local, start, "confirmed", "cancelled_verified", "", "", nil, existing.GUID, strconv.FormatInt(existing.MasterID, 10), existing.VoucherNumber, true)
	}

	// Layer 7: Fence POSTING -> single-flight POST.
	if err := e.store.MarkOutboxPosting(ctx, local.JobID, local.RequestSHA256, cancelXML); err != nil {
		return ExecutionSummary{}, err
	}

	respBytes, err := e.tallyClient.SendXML(ctx, tally.PriorityWrite, tally.RetrySingleAttempt, 0, cancelXML)
	if err != nil {
		return ExecutionSummary{}, fmt.Errorf("outbox: cancel transport error: %w", err)
	}
	local.ResponseXML = string(respBytes)

	// Layer 8: Strict 7-counter parse verifying TallyPrime's ALTERED==1 / CANCELLED==0 law!
	importRes, parseErr := parsers.ParseImportResult(respBytes)
	countersJSON, _ := json.Marshal(importRes)
	local.CountersJSON = string(countersJSON)
	_ = e.store.MarkOutboxVerifying(ctx, local.JobID, local.ResponseXML, local.CountersJSON)

	if parseErr != nil {
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", "IMPORT_RESULT_PARSE_ERROR", parseErr.Error(), importRes, "", "", "", false)
	}
	if err := importRes.ValidateCancel(); err != nil {
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", "TALLY_CANCEL_COUNTER_ERROR", err.Error(), importRes, "", "", "", false)
	}

	// Layer 9: Mandatory read-back confirming ISCANCELLED == Yes and zeroed ledger impact!
	found, rbErr := e.lookupVoucherInTally(ctx, cp.CompanyName, cp.GUID, cp.RemoteID)
	if rbErr != nil || found == nil {
		return e.finalizeAndAck(ctx, local, start, "posted_unverified", "not_found", "CANCEL_READBACK_NOT_FOUND", "cancelled voucher not found on read-back", importRes, cp.GUID, "", "", false)
	}
	if !found.IsCancelled || found.TotalAmountPaise != 0 {
		return e.finalizeAndAck(ctx, local, start, "mismatch", "mismatch", "CANCEL_READBACK_MISMATCH",
			fmt.Sprintf("read-back mismatch: is_cancelled=%v total_paise=%d", found.IsCancelled, found.TotalAmountPaise),
			importRes, found.GUID, strconv.FormatInt(found.MasterID, 10), found.VoucherNumber, false)
	}
	return e.finalizeAndAck(ctx, local, start, "confirmed", "cancelled_verified", "", "", importRes, found.GUID, strconv.FormatInt(found.MasterID, 10), found.VoucherNumber, false)
}

func (e *Executor) executeLedgerCreate(ctx context.Context, env *tally.Environment, co store.CompanyState, local store.LocalOutboxJob, job cloud.LeasedOutboxJob, start time.Time) (ExecutionSummary, error) {
	if hasForbiddenDeleteAction(job.Payload) {
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", "DELETE_ACTION_FORBIDDEN", tally.ErrDeleteActionForbidden.Error(), nil, "", "", "", false)
	}
	var req envelopes.LedgerWriteRequest
	if err := json.Unmarshal(job.Payload, &req); err != nil {
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", "INVALID_PAYLOAD", err.Error(), nil, "", "", "", false)
	}
	var phpAlias struct {
		ParentGroup string `json:"parent_group"`
		StateName   string `json:"state_name"`
		TallyAction string `json:"tally_action"`
	}
	_ = json.Unmarshal(job.Payload, &phpAlias)
	if req.Parent == "" && phpAlias.ParentGroup != "" {
		req.Parent = phpAlias.ParentGroup
	}
	if req.State == "" && phpAlias.StateName != "" {
		req.State = phpAlias.StateName
	}
	if req.Action == "" && phpAlias.TallyAction != "" {
		req.Action = phpAlias.TallyAction
	}
	if req.CompanyName == "" {
		req.CompanyName = co.CompanyName
	}
	if req.RemoteID == "" {
		req.RemoteID = job.RemoteID
	}
	if req.Profile == "" && env != nil {
		req.Profile = env.SchemaProfile
	}
	reqXML, err := envelopes.BuildLedgerCreateEnvelope(req)
	if err != nil {
		code := "PREFLIGHT_VALIDATION_FAILED"
		if errors.Is(err, tally.ErrDeleteActionForbidden) {
			code = "DELETE_ACTION_FORBIDDEN"
		}
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", code, err.Error(), nil, "", "", "", false)
	}
	return e.executeMasterCreateCommon(ctx, local, start, req.CompanyName, "Ledger", req.Name, req.RemoteID, reqXML)
}

func (e *Executor) executeStockItemCreate(ctx context.Context, env *tally.Environment, co store.CompanyState, local store.LocalOutboxJob, job cloud.LeasedOutboxJob, start time.Time) (ExecutionSummary, error) {
	if hasForbiddenDeleteAction(job.Payload) {
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", "DELETE_ACTION_FORBIDDEN", tally.ErrDeleteActionForbidden.Error(), nil, "", "", "", false)
	}
	var req envelopes.StockItemWriteRequest
	if err := json.Unmarshal(job.Payload, &req); err != nil {
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", "INVALID_PAYLOAD", err.Error(), nil, "", "", "", false)
	}
	var phpAlias struct {
		StockGroupName string  `json:"stock_group_name"`
		BaseUnit       string  `json:"base_unit"`
		GSTRate        float64 `json:"gst_rate"`
		TallyAction    string  `json:"tally_action"`
	}
	_ = json.Unmarshal(job.Payload, &phpAlias)
	if req.Parent == "" && phpAlias.StockGroupName != "" {
		req.Parent = phpAlias.StockGroupName
	}
	if req.BaseUnits == "" && phpAlias.BaseUnit != "" {
		req.BaseUnits = phpAlias.BaseUnit
	}
	if req.IGSTRate == 0 && phpAlias.GSTRate > 0 {
		req.IGSTRate = phpAlias.GSTRate
		req.GSTApplicable = true
	}
	if req.Action == "" && phpAlias.TallyAction != "" {
		req.Action = phpAlias.TallyAction
	}
	if req.CompanyName == "" {
		req.CompanyName = co.CompanyName
	}
	if req.RemoteID == "" {
		req.RemoteID = job.RemoteID
	}
	if req.Profile == "" && env != nil {
		req.Profile = env.SchemaProfile
	}
	reqXML, err := envelopes.BuildStockItemCreateEnvelope(req)
	if err != nil {
		code := "PREFLIGHT_VALIDATION_FAILED"
		if errors.Is(err, tally.ErrDeleteActionForbidden) {
			code = "DELETE_ACTION_FORBIDDEN"
		}
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", code, err.Error(), nil, "", "", "", false)
	}
	return e.executeMasterCreateCommon(ctx, local, start, req.CompanyName, "StockItem", req.Name, req.RemoteID, reqXML)
}

func (e *Executor) executeMasterCreateCommon(ctx context.Context, local store.LocalOutboxJob, start time.Time, companyName, masterType, name, remoteID, reqXML string) (ExecutionSummary, error) {
	local.RequestXML = reqXML
	local.RequestSHA256 = sha256Hex(reqXML)

	// Layer 6: Pre-check by NAME/REMOTEID.
	if existing, err := e.lookupMasterInTally(ctx, companyName, masterType, name, remoteID); err == nil && existing != nil {
		return e.finalizeAndAck(ctx, local, start, "confirmed", "confirmed", "", "", nil, existing.GUID, strconv.FormatInt(existing.MasterID, 10), "", true)
	}

	// Layer 7: Fence POSTING -> POST.
	if err := e.store.MarkOutboxPosting(ctx, local.JobID, local.RequestSHA256, reqXML); err != nil {
		return ExecutionSummary{}, err
	}
	respBytes, err := e.tallyClient.SendXML(ctx, tally.PriorityWrite, tally.RetrySingleAttempt, 0, reqXML)
	if err != nil {
		return ExecutionSummary{}, fmt.Errorf("outbox: master create transport error: %w", err)
	}
	local.ResponseXML = string(respBytes)

	// Layer 8: 7-counter parse.
	importRes, parseErr := parsers.ParseImportResult(respBytes)
	countersJSON, _ := json.Marshal(importRes)
	local.CountersJSON = string(countersJSON)
	_ = e.store.MarkOutboxVerifying(ctx, local.JobID, local.ResponseXML, local.CountersJSON)

	if parseErr != nil {
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", "IMPORT_RESULT_PARSE_ERROR", parseErr.Error(), importRes, "", "", "", false)
	}
	if importRes.IsMissingDependencyError() {
		return e.finalizeAndAck(ctx, local, start, "waiting_dependency", "failed", "MISSING_TALLY_MASTER", strings.Join(importRes.LineErrors, "; "), importRes, "", "", "", false)
	}
	if err := importRes.ValidateCreate(); err != nil {
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", "TALLY_IMPORT_ERROR", err.Error(), importRes, "", "", "", false)
	}

	// Layer 9: Mandatory read-back by NAME/REMOTEID to capture Tally's authoritative GUID & MASTERID
	// (essential because TallyPrime returns LASTMID=0 on master creates!).
	found, rbErr := e.lookupMasterInTally(ctx, companyName, masterType, name, remoteID)
	if rbErr != nil || found == nil {
		return e.finalizeAndAck(ctx, local, start, "posted_unverified", "not_found", "MASTER_READBACK_NOT_FOUND", "created master not found on read-back", importRes, "", "", "", false)
	}
	return e.finalizeAndAck(ctx, local, start, "confirmed", "confirmed", "", "", importRes, found.GUID, strconv.FormatInt(found.MasterID, 10), "", false)
}

func (e *Executor) lookupVoucherInTally(ctx context.Context, companyName, guid, remoteID string) (*parsers.Voucher, error) {
	envXML, err := envelopes.VoucherByGUIDOrRemoteID(companyName, guid, remoteID)
	if err != nil {
		return nil, err
	}
	raw, err := e.tallyClient.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envXML)
	if err != nil {
		return nil, err
	}
	vouchers, err := parsers.ParseVouchers(raw)
	if err != nil {
		return nil, err
	}
	if len(vouchers) == 0 {
		return nil, nil
	}
	return &vouchers[0], nil
}

func (e *Executor) lookupMasterInTally(ctx context.Context, companyName, masterType, name, remoteID string) (*parsers.MasterIndexEntry, error) {
	envXML, err := envelopes.MasterByNameOrRemoteID(companyName, masterType, name, remoteID)
	if err != nil {
		return nil, err
	}
	raw, err := e.tallyClient.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envXML)
	if err != nil {
		return nil, err
	}
	entries, err := parsers.ParseMasterGUIDIndex(raw)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, nil
	}
	return &entries[0], nil
}

func (e *Executor) finalizeAndAck(
	ctx context.Context,
	local store.LocalOutboxJob,
	start time.Time,
	status string,
	verdict string,
	errCode string,
	errMsg string,
	counters *parsers.ImportResult,
	tallyGUID string,
	tallyMasterID string,
	tallyVchNo string,
	skippedPost bool,
) (ExecutionSummary, error) {
	local.State = store.OutboxStateAckPending
	local.FinalStatus = status
	local.ReadbackVerdict = verdict
	local.ErrorCode = errCode
	local.ErrorMessage = errMsg
	local.TallyGUID = tallyGUID
	local.TallyMasterID = tallyMasterID
	local.TallyVoucherNumber = tallyVchNo
	if counters != nil {
		if raw, err := json.Marshal(counters); err == nil {
			local.CountersJSON = string(raw)
		}
	}
	_ = e.store.UpsertOutboxJob(ctx, local)

	ackReq := cloud.OutboxAckRequest{
		LeaseToken:         local.LeaseToken,
		Status:             status,
		TallyGUID:          tallyGUID,
		TallyMasterID:      tallyMasterID,
		TallyVoucherNumber: tallyVchNo,
		Counters:           counters,
		ReadbackVerdict:    verdict,
		RequestSHA256:      local.RequestSHA256,
		RequestXML:         local.RequestXML,
		ResponseXML:        local.ResponseXML,
		ErrorCode:          errCode,
		ErrorMessage:       errMsg,
		DurationMs:         e.nowFn().Sub(start).Milliseconds(),
	}
	if _, err := e.cloudClient.AckOutbox(ctx, local.JobID, ackReq); err != nil {
		return ExecutionSummary{}, fmt.Errorf("outbox: cloud ack job %d: %w", local.JobID, err)
	}

	local.State = store.OutboxStateDone
	local.MustVerify = false
	_ = e.store.UpsertOutboxJob(ctx, local)

	return ExecutionSummary{
		JobID:           local.JobID,
		Status:          status,
		ReadbackVerdict: verdict,
		TallyGUID:       tallyGUID,
		TallyMasterID:   tallyMasterID,
		ErrorCode:       errCode,
		SkippedPost:     skippedPost,
	}, nil
}

func validateCompanyDateLocks(co store.CompanyState, voucherDate string) error {
	if _, err := tally.ParseTallyDate(voucherDate); err != nil {
		return err
	}
	if co.BooksFrom != "" && voucherDate < co.BooksFrom {
		return fmt.Errorf("voucher_date %s is before books_from %s", voucherDate, co.BooksFrom)
	}
	if co.EndingAt != "" && voucherDate > co.EndingAt {
		return fmt.Errorf("voucher_date %s is after FY ending_at %s", voucherDate, co.EndingAt)
	}
	if co.MinWritableDate != "" && voucherDate < co.MinWritableDate {
		return fmt.Errorf("voucher_date %s is locked by min_writable_date %s", voucherDate, co.MinWritableDate)
	}
	return nil
}

// applyVoucherNumberingPreflight checks synced VOUCHERNUMBERSERIES.* metadata:
//   - Automatic + Auto Renumber: BLOCKS back-dated Regular creates (< company.LastVoucherDate)
//   - Automatic + Auto Retain: clears VoucherNumber so Tally auto-assigns cleanly
//   - Manual + PreventDuplicates: requires non-empty VoucherNumber
func applyVoucherNumberingPreflight(co store.CompanyState, req *envelopes.VoucherWriteRequest) (string, error) {
	if strings.TrimSpace(co.VoucherNumberingJSON) == "" || co.VoucherNumberingJSON == "[]" {
		return "", nil
	}
	var vTypes []parsers.VoucherType
	if err := json.Unmarshal([]byte(co.VoucherNumberingJSON), &vTypes); err != nil {
		return "", nil
	}

	targetName := strings.TrimSpace(req.VoucherTypeName)
	if targetName == "" {
		targetName = defaultVoucherTypeNameForPreflight(req.EntityType)
	}
	var matched *parsers.VoucherType
	for i := range vTypes {
		if strings.EqualFold(vTypes[i].Name, targetName) {
			matched = &vTypes[i]
			break
		}
	}
	if matched == nil {
		return "", nil
	}

	series := matched.EffectiveSeries(req.Date)
	method := strings.ToLower(strings.TrimSpace(series.NumberingMethod))
	subMethod := strings.ToLower(strings.TrimSpace(series.NumberingSubMethod))
	if subMethod == "" {
		subMethod = strings.ToLower(strings.TrimSpace(series.NumberingBehavior))
	}

	if strings.HasPrefix(method, "automatic") && !strings.Contains(method, "manual override") {
		if strings.Contains(subMethod, "auto renumber") {
			if !req.IsOptional && co.LastVoucherDate != "" && req.Date < co.LastVoucherDate {
				return "AUTO_RENUMBER_BACKDATE_BLOCKED", fmt.Errorf(
					"voucher type %q series %q uses Automatic + Auto Renumber; Regular back-dated create (%s < last_voucher_date %s) is blocked to prevent GST invoice renumbering",
					matched.Name, series.Name, req.Date, co.LastVoucherDate,
				)
			}
		}
		if strings.Contains(subMethod, "auto retain") {
			// Omit client VoucherNumber so Tally assigns next sequential number cleanly.
			req.VoucherNumber = ""
		}
	}

	if method == "manual" && series.PreventDuplicates && strings.TrimSpace(req.VoucherNumber) == "" {
		return "MANUAL_VOUCHER_NUMBER_REQUIRED", fmt.Errorf(
			"voucher type %q uses Manual + Prevent Duplicates; a unique voucher_number is required", matched.Name,
		)
	}
	return "", nil
}

func defaultVoucherTypeNameForPreflight(et envelopes.VoucherEntityType) string {
	switch et {
	case envelopes.VoucherSales, envelopes.VoucherSalesInvoice:
		return "Sales"
	case envelopes.VoucherQuotation, envelopes.VoucherSalesOrder:
		return "Sales Order"
	case envelopes.VoucherDeliveryNote:
		return "Delivery Note"
	case envelopes.VoucherCreditNote:
		return "Credit Note"
	case envelopes.VoucherReceipt:
		return "Receipt"
	case envelopes.VoucherPurchase:
		return "Purchase"
	case envelopes.VoucherPurchaseOrder:
		return "Purchase Order"
	case envelopes.VoucherReceiptNote:
		return "Receipt Note"
	case envelopes.VoucherDebitNote:
		return "Debit Note"
	case envelopes.VoucherPayment:
		return "Payment"
	case envelopes.VoucherContra:
		return "Contra"
	case envelopes.VoucherJournal:
		return "Journal"
	case envelopes.VoucherStockJournal:
		return "Stock Journal"
	default:
		return string(et)
	}
}

func verifyVoucherReadBack(req envelopes.VoucherWriteRequest, found parsers.Voucher) (verdict, status, errCode, errMsg string) {
	if found.VoucherDate != req.Date {
		return "mismatch", "mismatch", "READBACK_DATE_MISMATCH",
			fmt.Sprintf("read-back date %q != requested %q", found.VoucherDate, req.Date)
	}
	if found.IsOptional != req.IsOptional {
		return "mismatch", "mismatch", "READBACK_OPTIONAL_MISMATCH",
			fmt.Sprintf("read-back is_optional=%v != requested %v", found.IsOptional, req.IsOptional)
	}
	if found.IsCancelled {
		return "mismatch", "mismatch", "READBACK_UNEXPECTED_CANCELLED",
			"newly created voucher read back as cancelled"
	}

	// Verify exact party ledger amount to 0 paise tolerance (when voucher has a party leg).
	var wantPartyPaise int64
	var hasPartyLeg bool
	for _, leg := range req.LedgerEntries {
		if leg.IsPartyLedger {
			wantPartyPaise = leg.AmountPaise
			hasPartyLeg = true
			break
		}
	}
	if hasPartyLeg {
		var gotPartyPaise int64
		var foundPartyLeg bool
		for _, le := range found.LedgerEntries {
			if le.IsPartyLedger || strings.EqualFold(le.LedgerName, req.PartyLedgerName) {
				gotPartyPaise = le.SignedPaise
				foundPartyLeg = true
				break
			}
		}
		if !foundPartyLeg || gotPartyPaise != wantPartyPaise {
			return "mismatch", "mismatch", "READBACK_PARTY_AMOUNT_MISMATCH",
				fmt.Sprintf("read-back party amount %d != requested %d paise", gotPartyPaise, wantPartyPaise)
		}
	}
	return "confirmed", "confirmed", "", ""
}

func buildAckFromLocal(local store.LocalOutboxJob) cloud.OutboxAckRequest {
	var counters *parsers.ImportResult
	if local.CountersJSON != "" && local.CountersJSON != "{}" {
		var r parsers.ImportResult
		if err := json.Unmarshal([]byte(local.CountersJSON), &r); err == nil {
			counters = &r
		}
	}
	return cloud.OutboxAckRequest{
		LeaseToken:         local.LeaseToken,
		Status:             local.FinalStatus,
		TallyGUID:          local.TallyGUID,
		TallyMasterID:      local.TallyMasterID,
		TallyVoucherNumber: local.TallyVoucherNumber,
		Counters:           counters,
		ReadbackVerdict:    local.ReadbackVerdict,
		RequestSHA256:      local.RequestSHA256,
		RequestXML:         local.RequestXML,
		ResponseXML:        local.ResponseXML,
		ErrorCode:          local.ErrorCode,
		ErrorMessage:       local.ErrorMessage,
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hasForbiddenDeleteAction(raw json.RawMessage) bool {
	var probe struct {
		Action      string `json:"action"`
		TallyAction string `json:"tally_action"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(probe.Action), "delete") ||
		strings.EqualFold(strings.TrimSpace(probe.TallyAction), "delete")
}

// decodeVoucherWritePayload normalizes BOTH Go-native VoucherWriteRequest JSON and
// Bagisto PHP Wire Protocol v1.1 outbox payloads (sales/sales_invoice, voucher_type,
// voucher_date, reference_no, tally_action, allow_round_off_override, party_name,
// lines, and per-entry signed_amount_paise / is_debit / tax_type / is_round_off).
func decodeVoucherWritePayload(raw json.RawMessage, co store.CompanyState, job cloud.LeasedOutboxJob) (envelopes.VoucherWriteRequest, error) {
	if hasForbiddenDeleteAction(raw) {
		return envelopes.VoucherWriteRequest{}, tally.ErrDeleteActionForbidden
	}

	var req envelopes.VoucherWriteRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return req, err
	}

	type phpBillAlloc struct {
		Name              string `json:"name"`
		BillType          string `json:"bill_type"`
		BillCreditPeriod  string `json:"bill_credit_period"`
		AmountPaise       *int64 `json:"amount_paise"`
		SignedAmountPaise *int64 `json:"signed_amount_paise"`
	}
	type phpLedgerEntry struct {
		LedgerName        string         `json:"ledger_name"`
		IsDeemedPositive  *bool          `json:"is_deemed_positive"`
		IsDebit           *bool          `json:"is_debit"`
		IsPartyLedger     bool           `json:"is_party_ledger"`
		TaxComponent      string         `json:"tax_component"`
		TaxType           string         `json:"tax_type"`
		IsRoundOff        bool           `json:"is_round_off"`
		AmountPaise       *int64         `json:"amount_paise"`
		SignedAmountPaise *int64         `json:"signed_amount_paise"`
		BillAllocations   []phpBillAlloc `json:"bill_allocations"`
	}
	type phpLine struct {
		StockItemName        string                       `json:"stock_item_name"`
		ItemName             string                       `json:"item_name"`
		Name                 string                       `json:"name"`
		IsDeemedPositive     *bool                        `json:"is_deemed_positive"`
		IsDebit              *bool                        `json:"is_debit"`
		Direction            string                       `json:"direction"`
		Rate                 any                          `json:"rate"`
		Unit                 string                       `json:"unit"`
		DiscountPct          any                          `json:"discount_pct"`
		ActualQty            any                          `json:"actual_qty"`
		BilledQty            any                          `json:"billed_qty"`
		Qty                  any                          `json:"qty"`
		HSNOverride          string                       `json:"hsn_override"`
		HSNCode              string                       `json:"hsn_code"`
		AccountingLedgerName string                       `json:"accounting_ledger_name"`
		GodownName           string                       `json:"godown_name"`
		BatchName            string                       `json:"batch_name"`
		AmountPaise          *int64                       `json:"amount_paise"`
		SignedAmountPaise    *int64                       `json:"signed_amount_paise"`
		Batches              []envelopes.VoucherBatchInput `json:"batches"`
	}
	var alias struct {
		VoucherType           string           `json:"voucher_type"`
		VoucherDate           string           `json:"voucher_date"`
		ReferenceNo           string           `json:"reference_no"`
		TallyAction           string           `json:"tally_action"`
		AllowRoundOffOverride bool             `json:"allow_round_off_override"`
		PartyName             string           `json:"party_name"`
		LedgerEntries         []phpLedgerEntry `json:"ledger_entries"`
		Lines                 []phpLine        `json:"lines"`
	}
	_ = json.Unmarshal(raw, &alias)

	if req.Action == "" && alias.TallyAction != "" {
		req.Action = alias.TallyAction
	}
	if strings.EqualFold(strings.TrimSpace(req.Action), "delete") {
		return req, tally.ErrDeleteActionForbidden
	}
	if req.VoucherTypeName == "" && alias.VoucherType != "" {
		req.VoucherTypeName = alias.VoucherType
	}
	if req.Date == "" && alias.VoucherDate != "" {
		req.Date = alias.VoucherDate
	}
	if req.Reference == "" && alias.ReferenceNo != "" {
		req.Reference = alias.ReferenceNo
	}
	if alias.AllowRoundOffOverride {
		req.AllowLargeRoundOff = true
	}

	// Normalize PHP ledger_entries fields (signed_amount_paise, is_debit, tax_type, is_round_off).
	if len(alias.LedgerEntries) == len(req.LedgerEntries) {
		for i, pe := range alias.LedgerEntries {
			if req.LedgerEntries[i].AmountPaise == 0 && pe.SignedAmountPaise != nil {
				req.LedgerEntries[i].AmountPaise = *pe.SignedAmountPaise
			}
			if pe.IsDeemedPositive == nil {
				if pe.IsDebit != nil {
					req.LedgerEntries[i].IsDeemedPositive = *pe.IsDebit
				} else if req.LedgerEntries[i].AmountPaise != 0 {
					req.LedgerEntries[i].IsDeemedPositive = req.LedgerEntries[i].AmountPaise < 0
				}
			}
			if req.LedgerEntries[i].TaxComponent == "" {
				if pe.IsRoundOff {
					req.LedgerEntries[i].TaxComponent = "round_off"
				} else if pe.TaxType != "" {
					req.LedgerEntries[i].TaxComponent = pe.TaxType
				}
			}
			if len(pe.BillAllocations) == len(req.LedgerEntries[i].BillAllocations) {
				for bi, pba := range pe.BillAllocations {
					if req.LedgerEntries[i].BillAllocations[bi].AmountPaise == 0 && pba.SignedAmountPaise != nil {
						req.LedgerEntries[i].BillAllocations[bi].AmountPaise = *pba.SignedAmountPaise
					}
				}
			}
		}
	}

	if req.CompanyName == "" {
		req.CompanyName = co.CompanyName
	}
	if req.CompanyStateCode == "" {
		if len(co.GSTIN) >= 2 {
			req.CompanyStateCode = co.GSTIN[:2]
		} else if co.StateName != "" {
			req.CompanyStateCode = envelopes.StateCodeFromName(co.StateName)
		}
	}
	if req.RemoteID == "" {
		req.RemoteID = job.RemoteID
	}
	if req.GUID == "" {
		req.GUID = req.RemoteID
	}
	if req.EntityType == "" {
		req.EntityType = envelopes.VoucherEntityType(job.EntityType)
	}
	if req.Date == "" && job.VoucherDate != "" {
		req.Date = job.VoucherDate
	}
	req.Date = parsers.NormalizeTallyDate(req.Date)
	if req.EffectiveDate != "" {
		req.EffectiveDate = parsers.NormalizeTallyDate(req.EffectiveDate)
	}
	if req.ReferenceDate != "" {
		req.ReferenceDate = parsers.NormalizeTallyDate(req.ReferenceDate)
	}
	if req.OrigVoucherDate != "" {
		req.OrigVoucherDate = parsers.NormalizeTallyDate(req.OrigVoucherDate)
	}
	if strings.EqualFold(job.PostingMode, "optional") || req.EntityType == envelopes.VoucherQuotation {
		req.IsOptional = true
	}

	// Resolve PartyLedgerName from party_name or the is_party_ledger=true leg.
	if strings.TrimSpace(req.PartyLedgerName) == "" {
		if strings.TrimSpace(req.PartyName) != "" {
			req.PartyLedgerName = strings.TrimSpace(req.PartyName)
		} else if strings.TrimSpace(alias.PartyName) != "" {
			req.PartyLedgerName = strings.TrimSpace(alias.PartyName)
		} else {
			for _, leg := range req.LedgerEntries {
				if leg.IsPartyLedger && strings.TrimSpace(leg.LedgerName) != "" {
					req.PartyLedgerName = strings.TrimSpace(leg.LedgerName)
					break
				}
			}
		}
	}

	// Map PHP `lines` into InventoryEntries when InventoryEntries is empty AND either:
	//   - EntityType is stock_journal, OR
	//   - LedgerEntries do not already sum to 0 (Item-Invoice mode where inventory lines balance the voucher).
	// When LedgerEntries already include the Sales/Purchase ledger and sum to 0 (e.g., QuotationService conversion),
	// keep Accounting Voucher View so amounts are never double-counted.
	if len(req.InventoryEntries) == 0 && len(alias.Lines) > 0 {
		var ledgerSum int64
		for _, leg := range req.LedgerEntries {
			ledgerSum += leg.AmountPaise
		}
		if req.EntityType == envelopes.VoucherStockJournal || ledgerSum != 0 {
			for _, pl := range alias.Lines {
				itemName := strings.TrimSpace(pl.StockItemName)
				if itemName == "" {
					itemName = strings.TrimSpace(pl.ItemName)
				}
				if itemName == "" {
					itemName = strings.TrimSpace(pl.Name)
				}
				var amt int64
				if pl.AmountPaise != nil {
					amt = *pl.AmountPaise
				} else if pl.SignedAmountPaise != nil {
					amt = *pl.SignedAmountPaise
				}
				isPos := amt < 0
				if pl.IsDeemedPositive != nil {
					isPos = *pl.IsDeemedPositive
				} else if pl.IsDebit != nil {
					isPos = *pl.IsDebit
				}
				actualQty := formatQtyWithUnit(pl.ActualQty, pl.Qty, pl.Unit)
				billedQty := formatQtyWithUnit(pl.BilledQty, pl.Qty, pl.Unit)
				rateStr := formatRateWithUnit(pl.Rate, pl.Unit)
				hsn := strings.TrimSpace(pl.HSNOverride)
				if hsn == "" {
					hsn = strings.TrimSpace(pl.HSNCode)
				}
				batches := pl.Batches
				if len(batches) == 0 && (pl.GodownName != "" || pl.BatchName != "") {
					batches = []envelopes.VoucherBatchInput{{
						GodownName:  pl.GodownName,
						BatchName:   pl.BatchName,
						ActualQty:   actualQty,
						BilledQty:   billedQty,
						AmountPaise: amt,
					}}
				}
				req.InventoryEntries = append(req.InventoryEntries, envelopes.VoucherInventoryLine{
					StockItemName:        itemName,
					IsDeemedPositive:     isPos,
					Direction:            pl.Direction,
					Rate:                 rateStr,
					DiscountPct:          anyToString(pl.DiscountPct),
					ActualQty:            actualQty,
					BilledQty:            billedQty,
					HSNOverride:          hsn,
					AccountingLedgerName: pl.AccountingLedgerName,
					AmountPaise:          amt,
					Batches:              batches,
				})
			}
		}
	}

	return req, nil
}

func anyToString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(t, 10)
	default:
		return strings.TrimSpace(fmt.Sprint(t))
	}
}

func formatQtyWithUnit(primary, fallback any, unit string) string {
	s := anyToString(primary)
	if s == "" {
		s = anyToString(fallback)
	}
	if s == "" {
		return ""
	}
	if unit != "" && !strings.Contains(s, " ") {
		return s + " " + unit
	}
	return s
}

func formatRateWithUnit(rate any, unit string) string {
	s := anyToString(rate)
	if s == "" {
		return ""
	}
	if unit != "" && !strings.Contains(s, "/") {
		return s + "/" + unit
	}
	return s
}
