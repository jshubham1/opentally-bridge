package outbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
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
		MasterName   string `json:"master_name"`
		OriginalName string `json:"original_name"`
		TargetName   string `json:"target_name"`
		ParentGroup  string `json:"parent_group"`
		StateName    string `json:"state_name"`
		PartyGSTIN   string `json:"party_gstin"`
		AddressText  string `json:"address_text"`
		CreditDays   any    `json:"credit_days"`
		TallyAction  string `json:"tally_action"`
	}
	_ = json.Unmarshal(job.Payload, &phpAlias)
	if strings.TrimSpace(req.Name) == "" && strings.TrimSpace(phpAlias.MasterName) != "" {
		req.Name = strings.TrimSpace(phpAlias.MasterName)
	}
	if strings.TrimSpace(req.OriginalName) == "" {
		if strings.TrimSpace(phpAlias.OriginalName) != "" {
			req.OriginalName = strings.TrimSpace(phpAlias.OriginalName)
		} else if strings.TrimSpace(phpAlias.TargetName) != "" {
			req.OriginalName = strings.TrimSpace(phpAlias.TargetName)
		}
	}
	if req.Parent == "" && phpAlias.ParentGroup != "" {
		req.Parent = phpAlias.ParentGroup
	}
	if req.State == "" && phpAlias.StateName != "" {
		req.State = phpAlias.StateName
	}
	if strings.TrimSpace(req.GSTIN) == "" && strings.TrimSpace(phpAlias.PartyGSTIN) != "" {
		req.GSTIN = strings.TrimSpace(phpAlias.PartyGSTIN)
	}
	if strings.EqualFold(strings.TrimSpace(req.GSTIN), "URP") {
		req.GSTIN = ""
		if strings.TrimSpace(req.GSTRegistrationType) == "" {
			req.GSTRegistrationType = "Unregistered/Consumer"
		}
	}
	req.AddressLines = cleanAddressLines(req.AddressLines)
	if len(req.AddressLines) == 0 && strings.TrimSpace(phpAlias.AddressText) != "" {
		req.AddressLines = splitAddressText(phpAlias.AddressText)
	}
	if strings.TrimSpace(req.BillCreditPeriod) == "" && phpAlias.CreditDays != nil {
		if daysStr := formatCreditPeriod(phpAlias.CreditDays); daysStr != "" {
			req.BillCreditPeriod = daysStr
		}
	}
	if req.Action == "" && phpAlias.TallyAction != "" {
		req.Action = phpAlias.TallyAction
	}
	if req.Action == "" && strings.EqualFold(strings.TrimSpace(job.PostingMode), "alter") {
		req.Action = "Alter"
	}
	if req.ApplicableFrom != "" {
		req.ApplicableFrom = parsers.NormalizeTallyDate(req.ApplicableFrom)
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
	isAlter := strings.EqualFold(strings.TrimSpace(req.Action), "alter")
	return e.executeMasterCreateCommon(ctx, local, start, req.CompanyName, "Ledger", req.Name, req.RemoteID, reqXML, isAlter)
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
		MasterName     string  `json:"master_name"`
		OriginalName   string  `json:"original_name"`
		TargetName     string  `json:"target_name"`
		StockGroupName string  `json:"stock_group_name"`
		ParentGroup    string  `json:"parent_group"`
		BaseUnit       string  `json:"base_unit"`
		GSTRate        float64 `json:"gst_rate"`
		TallyAction    string  `json:"tally_action"`
	}
	_ = json.Unmarshal(job.Payload, &phpAlias)
	if strings.TrimSpace(req.Name) == "" && strings.TrimSpace(phpAlias.MasterName) != "" {
		req.Name = strings.TrimSpace(phpAlias.MasterName)
	}
	if strings.TrimSpace(req.OriginalName) == "" {
		if strings.TrimSpace(phpAlias.OriginalName) != "" {
			req.OriginalName = strings.TrimSpace(phpAlias.OriginalName)
		} else if strings.TrimSpace(phpAlias.TargetName) != "" {
			req.OriginalName = strings.TrimSpace(phpAlias.TargetName)
		}
	}
	if req.Parent == "" && phpAlias.StockGroupName != "" {
		req.Parent = phpAlias.StockGroupName
	}
	if req.Parent == "" && phpAlias.ParentGroup != "" {
		req.Parent = phpAlias.ParentGroup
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
	if req.Action == "" && strings.EqualFold(strings.TrimSpace(job.PostingMode), "alter") {
		req.Action = "Alter"
	}
	if req.ApplicableFrom != "" {
		req.ApplicableFrom = parsers.NormalizeTallyDate(req.ApplicableFrom)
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
	isAlter := strings.EqualFold(strings.TrimSpace(req.Action), "alter")
	return e.executeMasterCreateCommon(ctx, local, start, req.CompanyName, "StockItem", req.Name, req.RemoteID, reqXML, isAlter)
}

func (e *Executor) executeMasterCreateCommon(ctx context.Context, local store.LocalOutboxJob, start time.Time, companyName, masterType, name, remoteID, reqXML string, isAlter bool) (ExecutionSummary, error) {
	local.RequestXML = reqXML
	local.RequestSHA256 = sha256Hex(reqXML)

	// Layer 6: Pre-check by NAME/REMOTEID (only short-circuit idempotent Create; Alter MUST post updates).
	if !isAlter {
		if existing, err := e.lookupMasterInTally(ctx, companyName, masterType, name, remoteID); err == nil && existing != nil {
			return e.finalizeAndAck(ctx, local, start, "confirmed", "confirmed", "", "", nil, existing.GUID, strconv.FormatInt(existing.MasterID, 10), "", true)
		}
	}

	// Layer 7: Fence POSTING -> POST.
	if err := e.store.MarkOutboxPosting(ctx, local.JobID, local.RequestSHA256, reqXML); err != nil {
		return ExecutionSummary{}, err
	}
	respBytes, err := e.tallyClient.SendXML(ctx, tally.PriorityWrite, tally.RetrySingleAttempt, 0, reqXML)
	if err != nil {
		return ExecutionSummary{}, fmt.Errorf("outbox: master write transport error: %w", err)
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
	var validateErr error
	if isAlter {
		validateErr = importRes.ValidateAlter()
	} else {
		validateErr = importRes.ValidateCreate()
	}
	if validateErr != nil {
		code := "TALLY_IMPORT_ERROR"
		if errors.Is(validateErr, parsers.ErrSilentImportException) {
			code = "TALLY_IMPORT_EXCEPTION"
		}
		return e.finalizeAndAck(ctx, local, start, "failed", "failed", code, validateErr.Error(), importRes, "", "", "", false)
	}

	// Layer 9: Mandatory read-back by NAME/REMOTEID to capture Tally's authoritative GUID & MASTERID
	// (essential because TallyPrime returns LASTMID=0 on master creates!).
	found, rbErr := e.lookupMasterInTally(ctx, companyName, masterType, name, remoteID)
	if rbErr != nil || found == nil {
		return e.finalizeAndAck(ctx, local, start, "posted_unverified", "not_found", "MASTER_READBACK_NOT_FOUND", "written master not found on read-back", importRes, "", "", "", false)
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
// original_invoice_no/date, gst_reason, bill_allocations, bank_allocations, lines,
// and per-entry signed_amount_paise / is_debit / tax_type / is_round_off).
func decodeVoucherWritePayload(raw json.RawMessage, co store.CompanyState, job cloud.LeasedOutboxJob) (envelopes.VoucherWriteRequest, error) {
	if hasForbiddenDeleteAction(raw) {
		return envelopes.VoucherWriteRequest{}, tally.ErrDeleteActionForbidden
	}

	var req envelopes.VoucherWriteRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return req, err
	}

	type phpBillAlloc struct {
		LedgerName        string `json:"ledger_name"`
		Name              string `json:"name"`
		BillName          string `json:"bill_name"`
		BillRef           string `json:"bill_ref"`
		RefName           string `json:"ref_name"`
		BillType          string `json:"bill_type"`
		Type              string `json:"type"`
		BillCreditPeriod  string `json:"bill_credit_period"`
		CreditPeriod      string `json:"credit_period"`
		CreditDays        any    `json:"credit_days"`
		AmountPaise       *int64 `json:"amount_paise"`
		SignedAmountPaise *int64 `json:"signed_amount_paise"`
		Amount            any    `json:"amount"`
	}
	type phpBankAlloc struct {
		LedgerName        string `json:"ledger_name"`
		BankLedgerName    string `json:"bank_ledger_name"`
		Date              string `json:"date"`
		InstrumentDate    string `json:"instrument_date"`
		ChequeDate        string `json:"cheque_date"`
		TransactionType   string `json:"transaction_type"`
		PaymentMode       string `json:"payment_mode"`
		Mode              string `json:"mode"`
		TransferMode      string `json:"transfer_mode"`
		InstrumentNumber  string `json:"instrument_number"`
		InstrumentNo      string `json:"instrument_no"`
		ChequeNo          string `json:"cheque_no"`
		UTRNo             string `json:"utr_no"`
		ReferenceNo       string `json:"reference_no"`
		PaymentFavouring  string `json:"payment_favouring"`
		Favouring         string `json:"favouring"`
		AmountPaise       *int64 `json:"amount_paise"`
		SignedAmountPaise *int64 `json:"signed_amount_paise"`
		Amount            any    `json:"amount"`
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
		BankAllocations   []phpBankAlloc `json:"bank_allocations"`
	}
	type phpLine struct {
		StockItemName        string                        `json:"stock_item_name"`
		ItemName             string                        `json:"item_name"`
		Name                 string                        `json:"name"`
		IsDeemedPositive     *bool                         `json:"is_deemed_positive"`
		IsDebit              *bool                         `json:"is_debit"`
		IsInward             *bool                         `json:"is_inward"`
		Direction            string                        `json:"direction"`
		Rate                 any                           `json:"rate"`
		RatePaise            *int64                        `json:"rate_paise"`
		Unit                 string                        `json:"unit"`
		DiscountPct          any                           `json:"discount_pct"`
		ActualQty            any                           `json:"actual_qty"`
		BilledQty            any                           `json:"billed_qty"`
		Qty                  any                           `json:"qty"`
		HSNOverride          string                        `json:"hsn_override"`
		HSNCode              string                        `json:"hsn_code"`
		AccountingLedgerName string                        `json:"accounting_ledger_name"`
		GodownName           string                        `json:"godown_name"`
		BatchName            string                        `json:"batch_name"`
		OrderNo              string                        `json:"order_no"`
		OrderDueDate         string                        `json:"order_due_date"`
		TrackingNumber       string                        `json:"tracking_number"`
		AmountPaise          *int64                        `json:"amount_paise"`
		SignedAmountPaise    *int64                        `json:"signed_amount_paise"`
		TaxablePaise         *int64                        `json:"taxable_paise"`
		Amount               any                           `json:"amount"`
		Batches              []envelopes.VoucherBatchInput `json:"batches"`
	}
	var alias struct {
		VoucherType           string           `json:"voucher_type"`
		VoucherDate           string           `json:"voucher_date"`
		ReferenceNo           string           `json:"reference_no"`
		SupplierInvoiceNo     string           `json:"supplier_invoice_no"`
		SupplierInvoiceDate   string           `json:"supplier_invoice_date"`
		OriginalInvoiceNo     string           `json:"original_invoice_no"`
		OriginalInvoiceDate   string           `json:"original_invoice_date"`
		GSTReason             string           `json:"gst_reason"`
		TallyAction           string           `json:"tally_action"`
		AllowRoundOffOverride bool             `json:"allow_round_off_override"`
		PartyName             string           `json:"party_name"`
		LedgerEntries         []phpLedgerEntry `json:"ledger_entries"`
		Lines                 []phpLine        `json:"lines"`
		BillAllocations       []phpBillAlloc   `json:"bill_allocations"`
		BankAllocationsRaw    json.RawMessage  `json:"bank_allocations"`
		BankAllocationSingle  *phpBankAlloc    `json:"bank_allocation"`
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
	if req.Reference == "" && alias.SupplierInvoiceNo != "" {
		req.Reference = alias.SupplierInvoiceNo
	}
	if req.ReferenceDate == "" && alias.SupplierInvoiceDate != "" {
		req.ReferenceDate = alias.SupplierInvoiceDate
	}
	if req.OrigVoucherNo == "" && strings.TrimSpace(alias.OriginalInvoiceNo) != "" {
		req.OrigVoucherNo = strings.TrimSpace(alias.OriginalInvoiceNo)
	}
	if req.OrigVoucherDate == "" && strings.TrimSpace(alias.OriginalInvoiceDate) != "" {
		req.OrigVoucherDate = strings.TrimSpace(alias.OriginalInvoiceDate)
	}
	if req.GSTReasonForNote == "" && strings.TrimSpace(alias.GSTReason) != "" {
		req.GSTReasonForNote = strings.TrimSpace(alias.GSTReason)
	}
	if alias.AllowRoundOffOverride {
		req.AllowLargeRoundOff = true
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

	convertBillAllocs := func(leg envelopes.VoucherLedgerLeg, rawBills []phpBillAlloc) []envelopes.BillAllocationInput {
		out := make([]envelopes.BillAllocationInput, 0, len(rawBills))
		var unsignedPositiveSum int64
		allUnsignedPositive := len(rawBills) > 0
		for _, pba := range rawBills {
			name := firstNonEmptyStr(pba.Name, pba.BillName, pba.BillRef, pba.RefName)
			billType := normalizeBillType(firstNonEmptyStr(pba.BillType, pba.Type))
			if name == "" {
				if billType == "On Account" {
					name = "On Account"
				} else if billType == "New Ref" || billType == "Advance" {
					name = firstNonEmptyStr(req.Reference, req.VoucherNumber, req.RemoteID)
				}
			}
			creditPeriod := firstNonEmptyStr(pba.BillCreditPeriod, pba.CreditPeriod)
			if creditPeriod == "" && pba.CreditDays != nil {
				creditPeriod = formatCreditPeriod(pba.CreditDays)
			}
			var amt int64
			isExplicitSigned := false
			if pba.SignedAmountPaise != nil {
				amt = *pba.SignedAmountPaise
				isExplicitSigned = true
			} else if pba.AmountPaise != nil {
				amt = *pba.AmountPaise
			} else if pba.Amount != nil {
				if parsed, ok := parseRupeesToPaise(pba.Amount); ok {
					amt = parsed
					if leg.IsDeemedPositive && amt > 0 {
						amt = -amt
					} else if !leg.IsDeemedPositive && amt < 0 {
						amt = -amt
					}
					isExplicitSigned = true
				}
			}
			if amt == 0 && len(rawBills) == 1 {
				amt = leg.AmountPaise
				isExplicitSigned = true
			}
			if isExplicitSigned || amt <= 0 {
				allUnsignedPositive = false
			} else {
				unsignedPositiveSum += amt
			}
			out = append(out, envelopes.BillAllocationInput{
				Name:             name,
				BillType:         billType,
				BillCreditPeriod: creditPeriod,
				AmountPaise:      amt,
			})
		}
		if leg.IsDeemedPositive && allUnsignedPositive && unsignedPositiveSum == -leg.AmountPaise {
			for i := range out {
				out[i].AmountPaise = -out[i].AmountPaise
			}
		}
		return out
	}

	convertBankAllocs := func(leg envelopes.VoucherLedgerLeg, rawBanks []phpBankAlloc) []envelopes.BankAllocationInput {
		out := make([]envelopes.BankAllocationInput, 0, len(rawBanks))
		for _, pbk := range rawBanks {
			dt := parsers.NormalizeTallyDate(firstNonEmptyStr(pbk.Date, req.Date))
			instDate := parsers.NormalizeTallyDate(firstNonEmptyStr(pbk.InstrumentDate, pbk.ChequeDate, dt))
			txType, transferMode := normalizeBankMode(
				firstNonEmptyStr(pbk.TransactionType, pbk.PaymentMode, pbk.Mode),
				pbk.TransferMode,
			)
			instNo := firstNonEmptyStr(pbk.InstrumentNumber, pbk.InstrumentNo, pbk.ChequeNo, pbk.UTRNo, pbk.ReferenceNo)
			favouring := firstNonEmptyStr(pbk.PaymentFavouring, pbk.Favouring, req.PartyLedgerName, req.PartyName, alias.PartyName)
			var amt int64
			if pbk.SignedAmountPaise != nil {
				amt = *pbk.SignedAmountPaise
			} else if pbk.AmountPaise != nil {
				amt = *pbk.AmountPaise
				if leg.IsDeemedPositive && amt > 0 {
					amt = -amt
				}
			} else if pbk.Amount != nil {
				if parsed, ok := parseRupeesToPaise(pbk.Amount); ok {
					amt = parsed
					if leg.IsDeemedPositive && amt > 0 {
						amt = -amt
					} else if !leg.IsDeemedPositive && amt < 0 {
						amt = -amt
					}
				}
			}
			if amt == 0 && len(rawBanks) == 1 {
				amt = leg.AmountPaise
			}
			out = append(out, envelopes.BankAllocationInput{
				Date:             dt,
				InstrumentDate:   instDate,
				TransactionType:  txType,
				TransferMode:     transferMode,
				InstrumentNumber: instNo,
				PaymentFavouring: favouring,
				AmountPaise:      amt,
			})
		}
		return out
	}

	// Normalize PHP ledger_entries fields (signed_amount_paise, is_debit, tax_type, is_round_off, bill/bank allocations).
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
			if len(pe.BillAllocations) > 0 {
				req.LedgerEntries[i].BillAllocations = convertBillAllocs(req.LedgerEntries[i], pe.BillAllocations)
			}
			if len(pe.BankAllocations) > 0 {
				req.LedgerEntries[i].BankAllocations = convertBankAllocs(req.LedgerEntries[i], pe.BankAllocations)
			}
		}
	}

	// Normalize date format on any direct Go-native bank allocations.
	for i := range req.LedgerEntries {
		for bi := range req.LedgerEntries[i].BankAllocations {
			if req.LedgerEntries[i].BankAllocations[bi].Date != "" {
				req.LedgerEntries[i].BankAllocations[bi].Date = parsers.NormalizeTallyDate(req.LedgerEntries[i].BankAllocations[bi].Date)
			}
			if req.LedgerEntries[i].BankAllocations[bi].InstrumentDate != "" {
				req.LedgerEntries[i].BankAllocations[bi].InstrumentDate = parsers.NormalizeTallyDate(req.LedgerEntries[i].BankAllocations[bi].InstrumentDate)
			}
		}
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

	// Attach top-level PHP bill_allocations when not already attached to a ledger leg.
	if len(alias.BillAllocations) > 0 && len(req.LedgerEntries) > 0 {
		hasExistingBills := false
		for _, leg := range req.LedgerEntries {
			if len(leg.BillAllocations) > 0 {
				hasExistingBills = true
				break
			}
		}
		if !hasExistingBills {
			byIdx := make(map[int][]phpBillAlloc)
			defaultIdx := findPartyLedgerIndex(req.LedgerEntries, req.PartyLedgerName)
			for _, pba := range alias.BillAllocations {
				targetIdx := defaultIdx
				if strings.TrimSpace(pba.LedgerName) != "" {
					if idx := findLedgerIndexByName(req.LedgerEntries, pba.LedgerName); idx >= 0 {
						targetIdx = idx
					}
				}
				if targetIdx >= 0 {
					byIdx[targetIdx] = append(byIdx[targetIdx], pba)
				}
			}
			for idx, list := range byIdx {
				req.LedgerEntries[idx].BillAllocations = convertBillAllocs(req.LedgerEntries[idx], list)
			}
		}
	}

	// Attach top-level PHP bank_allocations (array or single object) when not already attached to a ledger leg.
	var topBanks []phpBankAlloc
	if len(alias.BankAllocationsRaw) > 0 {
		if err := json.Unmarshal(alias.BankAllocationsRaw, &topBanks); err != nil {
			var single phpBankAlloc
			if err2 := json.Unmarshal(alias.BankAllocationsRaw, &single); err2 == nil {
				topBanks = []phpBankAlloc{single}
			}
		}
	}
	if len(topBanks) == 0 && alias.BankAllocationSingle != nil {
		topBanks = []phpBankAlloc{*alias.BankAllocationSingle}
	}
	if len(topBanks) > 0 && len(req.LedgerEntries) > 0 {
		hasExistingBanks := false
		for _, leg := range req.LedgerEntries {
			if len(leg.BankAllocations) > 0 {
				hasExistingBanks = true
				break
			}
		}
		if !hasExistingBanks {
			byIdx := make(map[int][]phpBankAlloc)
			defaultIdx := findBankLedgerIndex(req.LedgerEntries)
			for _, pbk := range topBanks {
				targetIdx := defaultIdx
				if name := firstNonEmptyStr(pbk.BankLedgerName, pbk.LedgerName); name != "" {
					if idx := findLedgerIndexByName(req.LedgerEntries, name); idx >= 0 {
						targetIdx = idx
					}
				}
				if targetIdx >= 0 {
					byIdx[targetIdx] = append(byIdx[targetIdx], pbk)
				}
			}
			for idx, list := range byIdx {
				req.LedgerEntries[idx].BankAllocations = convertBankAllocs(req.LedgerEntries[idx], list)
			}
		}
	}

	// ALWAYS map PHP `lines` into InventoryEntries whenever InventoryEntries is empty and len(alias.Lines) > 0.
	// This ensures Item Invoices ("sales"), converted Quotations, BOQ Sales Invoices, and Stock Journals
	// always emit proper Tally inventory entries (with balanced ledger reconciliation to prevent double-counting).
	if len(req.InventoryEntries) == 0 && len(alias.Lines) > 0 {
		for _, pl := range alias.Lines {
			itemName := firstNonEmptyStr(pl.StockItemName, pl.ItemName, pl.Name)
			actualQty := formatQtyWithUnit(pl.ActualQty, pl.Qty, pl.Unit)
			billedQty := formatQtyWithUnit(pl.BilledQty, pl.Qty, pl.Unit)
			rateStr := formatRateWithUnit(pl.Rate, pl.Unit)
			if rateStr == "" && pl.RatePaise != nil {
				rateStr = formatRateWithUnit(envelopes.FormatPaise(*pl.RatePaise), pl.Unit)
			}
			hsn := firstNonEmptyStr(pl.HSNOverride, pl.HSNCode)

			var amt int64
			explicitSigned := false
			if pl.SignedAmountPaise != nil {
				amt = *pl.SignedAmountPaise
				explicitSigned = true
			} else if pl.AmountPaise != nil {
				amt = *pl.AmountPaise
			} else if pl.TaxablePaise != nil {
				amt = *pl.TaxablePaise
			} else if pl.Amount != nil {
				if parsed, ok := parseRupeesToPaise(pl.Amount); ok {
					amt = parsed
				}
			} else {
				amt = computeLineAmountPaise(pl.BilledQty, pl.Qty, pl.ActualQty, pl.Rate, pl.RatePaise, pl.DiscountPct)
			}

			var isPos bool
			dir := normalizeDirection(pl.Direction, pl.IsInward)
			if req.EntityType == envelopes.VoucherStockJournal {
				if dir == "" {
					if pl.IsDeemedPositive != nil {
						if *pl.IsDeemedPositive {
							dir = "in"
						} else {
							dir = "out"
						}
					} else if pl.IsDebit != nil {
						if *pl.IsDebit {
							dir = "in"
						} else {
							dir = "out"
						}
					} else if amt < 0 {
						dir = "in"
					} else {
						dir = "out"
					}
				}
				isPos = (dir == "in")
				if !explicitSigned {
					if isPos && amt > 0 {
						amt = -amt
					} else if !isPos && amt < 0 {
						amt = -amt
					}
				}
			} else {
				if pl.IsDeemedPositive != nil {
					isPos = *pl.IsDeemedPositive
				} else if pl.IsDebit != nil {
					isPos = *pl.IsDebit
				} else if explicitSigned && amt != 0 {
					isPos = amt < 0
				} else if pl.AmountPaise != nil && *pl.AmountPaise < 0 {
					isPos = true
				} else {
					isPos = defaultInventoryIsDebit(req.EntityType)
				}
				if !explicitSigned {
					if isPos && amt > 0 {
						amt = -amt
					} else if !isPos && amt < 0 {
						amt = -amt
					}
				}
			}

			batches := pl.Batches
			if len(batches) == 0 && (pl.GodownName != "" || pl.BatchName != "" || pl.OrderNo != "" || pl.OrderDueDate != "" || pl.TrackingNumber != "") {
				batches = []envelopes.VoucherBatchInput{{
					GodownName:     strings.TrimSpace(pl.GodownName),
					BatchName:      strings.TrimSpace(pl.BatchName),
					OrderNo:        strings.TrimSpace(pl.OrderNo),
					OrderDueDate:   parsers.NormalizeTallyDate(pl.OrderDueDate),
					TrackingNumber: strings.TrimSpace(pl.TrackingNumber),
					ActualQty:      actualQty,
					BilledQty:      billedQty,
					AmountPaise:    amt,
				}}
			} else {
				for bi := range batches {
					if batches[bi].OrderDueDate != "" {
						batches[bi].OrderDueDate = parsers.NormalizeTallyDate(batches[bi].OrderDueDate)
					}
				}
				if len(batches) == 1 && batches[0].AmountPaise == 0 {
					batches[0].AmountPaise = amt
				}
			}

			req.InventoryEntries = append(req.InventoryEntries, envelopes.VoucherInventoryLine{
				StockItemName:        itemName,
				IsDeemedPositive:     isPos,
				Direction:            dir,
				IsInward:             pl.IsInward,
				Rate:                 rateStr,
				DiscountPct:          anyToString(pl.DiscountPct),
				ActualQty:            actualQty,
				BilledQty:            billedQty,
				HSNOverride:          hsn,
				AccountingLedgerName: strings.TrimSpace(pl.AccountingLedgerName),
				AmountPaise:          amt,
				Batches:              batches,
			})
		}

		// When PHP sends zero-sum ledger_entries (including the Sales/Purchase income/expense leg)
		// alongside item lines[], absorb that accounting leg into InventoryEntries[].AccountingLedgerName
		// so TallyPrime Invoice Mode never double-counts the item total.
		reconcileInvoiceInventoryWithBalancedLedgers(&req)
	}

	return req, nil
}

func reconcileInvoiceInventoryWithBalancedLedgers(req *envelopes.VoucherWriteRequest) {
	if req.EntityType == envelopes.VoucherStockJournal || len(req.InventoryEntries) == 0 || len(req.LedgerEntries) == 0 {
		return
	}
	var ledgerSum int64
	for _, leg := range req.LedgerEntries {
		ledgerSum += leg.AmountPaise
	}
	if ledgerSum != 0 {
		return
	}

	var invSum int64
	for _, item := range req.InventoryEntries {
		invSum += item.AmountPaise
	}

	isEligibleAccountingLeg := func(leg envelopes.VoucherLedgerLeg) bool {
		if leg.IsPartyLedger {
			return false
		}
		comp := strings.ToLower(strings.TrimSpace(leg.TaxComponent))
		if comp != "" {
			return false
		}
		lower := strings.ToLower(leg.LedgerName)
		if strings.Contains(lower, "cgst") || strings.Contains(lower, "sgst") ||
			strings.Contains(lower, "utgst") || strings.Contains(lower, "igst") ||
			strings.Contains(lower, "round off") || strings.Contains(lower, "round-off") ||
			strings.Contains(lower, "roundoff") || strings.Contains(lower, "rounding") {
			return false
		}
		return true
	}

	// If a single line omitted rate/amount completely (invSum == 0), inherit from the single eligible accounting leg.
	if invSum == 0 && len(req.InventoryEntries) == 1 {
		wantDebit := req.InventoryEntries[0].IsDeemedPositive
		var candidateIdx = -1
		for i, leg := range req.LedgerEntries {
			if !isEligibleAccountingLeg(leg) {
				continue
			}
			if (wantDebit && leg.AmountPaise < 0) || (!wantDebit && leg.AmountPaise > 0) {
				if candidateIdx >= 0 {
					candidateIdx = -2
					break
				}
				candidateIdx = i
			}
		}
		if candidateIdx >= 0 {
			amt := req.LedgerEntries[candidateIdx].AmountPaise
			req.InventoryEntries[0].AmountPaise = amt
			if len(req.InventoryEntries[0].Batches) == 1 && req.InventoryEntries[0].Batches[0].AmountPaise == 0 {
				req.InventoryEntries[0].Batches[0].AmountPaise = amt
			}
			invSum = amt
		}
	}
	if invSum == 0 {
		return
	}

	sameSign := func(a, b int64) bool {
		return (a > 0 && b > 0) || (a < 0 && b < 0)
	}
	isSalesOrPurchaseLedger := func(name string) bool {
		l := strings.ToLower(name)
		return strings.Contains(l, "sales") || strings.Contains(l, "purchase")
	}

	removeIndices := func(drop map[int]bool, defaultLedger string) {
		filtered := make([]envelopes.VoucherLedgerLeg, 0, len(req.LedgerEntries)-len(drop))
		for i, leg := range req.LedgerEntries {
			if !drop[i] {
				filtered = append(filtered, leg)
			}
		}
		req.LedgerEntries = filtered
		if defaultLedger != "" {
			for i := range req.InventoryEntries {
				if strings.TrimSpace(req.InventoryEntries[i].AccountingLedgerName) == "" {
					req.InventoryEntries[i].AccountingLedgerName = defaultLedger
				}
			}
		}
	}

	// Strategy 1: Explicit per-line AccountingLedgerName exact group match.
	allHaveAcct := true
	grouped := make(map[string]int64)
	for _, item := range req.InventoryEntries {
		name := strings.ToLower(strings.TrimSpace(item.AccountingLedgerName))
		if name == "" {
			allHaveAcct = false
			break
		}
		grouped[name] += item.AmountPaise
	}
	if allHaveAcct && len(grouped) > 0 {
		drop := make(map[int]bool)
		matchedSum := int64(0)
		for i, leg := range req.LedgerEntries {
			if !isEligibleAccountingLeg(leg) {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(leg.LedgerName))
			if wantAmt, ok := grouped[key]; ok && wantAmt == leg.AmountPaise {
				drop[i] = true
				matchedSum += leg.AmountPaise
				delete(grouped, key)
			}
		}
		if len(grouped) == 0 && matchedSum == invSum {
			removeIndices(drop, "")
			return
		}
	}

	// Strategy 2: Single eligible ledger leg matching exact invSum (prefer Sales/Purchase name).
	bestSingle := -1
	for i, leg := range req.LedgerEntries {
		if !isEligibleAccountingLeg(leg) || leg.AmountPaise != invSum {
			continue
		}
		if bestSingle < 0 || isSalesOrPurchaseLedger(leg.LedgerName) {
			bestSingle = i
			if isSalesOrPurchaseLedger(leg.LedgerName) {
				break
			}
		}
	}
	if bestSingle >= 0 {
		removeIndices(map[int]bool{bestSingle: true}, req.LedgerEntries[bestSingle].LedgerName)
		return
	}

	// Strategy 3: Combined eligible Sales/Purchase legs matching invSum.
	var spSum int64
	spDrop := make(map[int]bool)
	firstSPName := ""
	for i, leg := range req.LedgerEntries {
		if isEligibleAccountingLeg(leg) && sameSign(leg.AmountPaise, invSum) && isSalesOrPurchaseLedger(leg.LedgerName) {
			spSum += leg.AmountPaise
			spDrop[i] = true
			if firstSPName == "" {
				firstSPName = leg.LedgerName
			}
		}
	}
	if len(spDrop) > 0 && spSum == invSum {
		removeIndices(spDrop, firstSPName)
		return
	}

	// Strategy 4: All eligible same-sign accounting legs matching invSum.
	var allEligSum int64
	allDrop := make(map[int]bool)
	firstEligName := ""
	for i, leg := range req.LedgerEntries {
		if isEligibleAccountingLeg(leg) && sameSign(leg.AmountPaise, invSum) {
			allEligSum += leg.AmountPaise
			allDrop[i] = true
			if firstEligName == "" {
				firstEligName = leg.LedgerName
			}
		}
	}
	if len(allDrop) > 0 && allEligSum == invSum {
		removeIndices(allDrop, firstEligName)
	}
}

func defaultInventoryIsDebit(et envelopes.VoucherEntityType) bool {
	switch et {
	case envelopes.VoucherPurchase, envelopes.VoucherPurchaseOrder, envelopes.VoucherReceiptNote, envelopes.VoucherCreditNote:
		return true
	default:
		return false
	}
}

func normalizeDirection(dir string, isInward *bool) string {
	switch strings.ToLower(strings.TrimSpace(dir)) {
	case "in", "inward":
		return "in"
	case "out", "outward":
		return "out"
	case "":
		if isInward != nil {
			if *isInward {
				return "in"
			}
			return "out"
		}
		return ""
	default:
		return strings.ToLower(strings.TrimSpace(dir))
	}
}

func normalizeBillType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "agst ref", "agst_ref", "against ref", "against_ref", "against":
		return "Agst Ref"
	case "new ref", "new_ref", "new":
		return "New Ref"
	case "advance", "adv":
		return "Advance"
	case "on account", "on_account", "onaccount":
		return "On Account"
	default:
		return strings.TrimSpace(raw)
	}
}

func normalizeBankMode(rawMode, rawTransferMode string) (txType, transferMode string) {
	mode := strings.TrimSpace(rawMode)
	transfer := strings.TrimSpace(rawTransferMode)
	switch strings.ToLower(mode) {
	case "upi":
		if transfer == "" {
			transfer = "UPI"
		}
		return "e-Fund Transfer", transfer
	case "neft":
		if transfer == "" {
			transfer = "NEFT"
		}
		return "e-Fund Transfer", transfer
	case "rtgs":
		if transfer == "" {
			transfer = "RTGS"
		}
		return "e-Fund Transfer", transfer
	case "imps":
		if transfer == "" {
			transfer = "IMPS"
		}
		return "e-Fund Transfer", transfer
	case "e-fund transfer", "efund", "bank_transfer", "bank transfer", "online":
		return "e-Fund Transfer", transfer
	case "inter bank transfer", "inter_bank_transfer":
		return "Inter Bank Transfer", transfer
	case "cheque", "check", "dd", "cheque/dd":
		return "Cheque", transfer
	case "cash":
		return "Cash", transfer
	case "card", "pos", "credit_card", "debit_card":
		return "Card", transfer
	default:
		return mode, transfer
	}
}

func findLedgerIndexByName(legs []envelopes.VoucherLedgerLeg, name string) int {
	target := strings.TrimSpace(name)
	for i, leg := range legs {
		if strings.EqualFold(strings.TrimSpace(leg.LedgerName), target) {
			return i
		}
	}
	return -1
}

func findPartyLedgerIndex(legs []envelopes.VoucherLedgerLeg, partyName string) int {
	for i, leg := range legs {
		if leg.IsPartyLedger {
			return i
		}
	}
	if strings.TrimSpace(partyName) != "" {
		if idx := findLedgerIndexByName(legs, partyName); idx >= 0 {
			return idx
		}
	}
	if len(legs) > 0 {
		return 0
	}
	return -1
}

func findBankLedgerIndex(legs []envelopes.VoucherLedgerLeg) int {
	fallback := -1
	for i, leg := range legs {
		if leg.IsPartyLedger {
			continue
		}
		lower := strings.ToLower(leg.LedgerName)
		if strings.Contains(lower, "bank") || strings.Contains(lower, "cash") ||
			strings.Contains(lower, "upi") || strings.Contains(lower, "hdfc") ||
			strings.Contains(lower, "icici") || strings.Contains(lower, "sbi") ||
			strings.Contains(lower, "axis") || strings.Contains(lower, "kotak") {
			return i
		}
		if fallback < 0 && strings.TrimSpace(leg.TaxComponent) == "" {
			fallback = i
		}
	}
	return fallback
}

func splitAddressText(text string) []string {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	return cleanAddressLines(strings.Split(normalized, "\n"))
}

func cleanAddressLines(lines []string) []string {
	var out []string
	for _, line := range lines {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func formatCreditPeriod(v any) string {
	s := anyToString(v)
	if s == "" || s == "0" {
		return ""
	}
	if _, err := strconv.Atoi(s); err == nil {
		return s + " Days"
	}
	return s
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func parseLeadingFloat(v any) (float64, bool) {
	switch t := v.(type) {
	case nil:
		return 0, false
	case float64:
		return t, true
	case int64:
		return float64(t), true
	case int:
		return float64(t), true
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return 0, false
		}
		if idx := strings.IndexAny(s, " /"); idx > 0 {
			s = s[:idx]
		}
		s = strings.ReplaceAll(s, ",", "")
		f, err := strconv.ParseFloat(s, 64)
		return f, err == nil
	default:
		return parseLeadingFloat(fmt.Sprint(t))
	}
}

func parseRupeesToPaise(v any) (int64, bool) {
	f, ok := parseLeadingFloat(v)
	if !ok {
		return 0, false
	}
	return int64(math.Round(f * 100.0)), true
}

func computeLineAmountPaise(billedQty, qty, actualQty, rate any, ratePaise *int64, discountPct any) int64 {
	q, ok := parseLeadingFloat(billedQty)
	if !ok || q == 0 {
		q, ok = parseLeadingFloat(qty)
	}
	if !ok || q == 0 {
		q, ok = parseLeadingFloat(actualQty)
	}
	if !ok || q == 0 {
		return 0
	}
	var rp float64
	if ratePaise != nil && *ratePaise != 0 {
		rp = float64(*ratePaise)
	} else if r, rok := parseLeadingFloat(rate); rok && r != 0 {
		rp = r * 100.0
	} else {
		return 0
	}
	disc, _ := parseLeadingFloat(discountPct)
	if disc < 0 {
		disc = 0
	}
	if disc > 100 {
		disc = 100
	}
	return int64(math.Round(q * rp * (1.0 - disc/100.0)))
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
