package syncer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/opentally/opentally-bridge/internal/cloud"
	"github.com/opentally/opentally-bridge/internal/store"
	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
	"github.com/opentally/opentally-bridge/internal/tally/parsers"
)

const (
	DefaultMaxChunkRows     = 200
	DefaultFollowUpDelay    = 30 * time.Second
	DefaultDriftTolerancePa = 1 // ₹0.01 (1 paise)
)

// ErrExtentChanged indicates Tally mutated mid-snapshot on a point-in-time read
// (balances, pending bills, or financial reports); the snapshot was discarded and must retry.
var ErrExtentChanged = errors.New("syncer: company BookExtent changed mid-snapshot; discarded for retry")

// CloudSink abstracts the OpenTally cloud endpoints needed by the syncer.
type CloudSink interface {
	RegisterCompany(ctx context.Context, req cloud.CompanyRegisterRequest) (*cloud.CompanyRegisterResponse, error)
	IngestMasters(ctx context.Context, idempKey string, req cloud.IngestMastersRequest) (*cloud.IngestResponse, error)
	IngestVouchers(ctx context.Context, idempKey string, req cloud.IngestVouchersRequest) (*cloud.IngestResponse, error)
	IngestBalances(ctx context.Context, idempKey string, req cloud.IngestBalancesRequest) (*cloud.IngestResponse, error)
	IngestReconcile(ctx context.Context, idempKey string, req cloud.IngestReconcileRequest) (*cloud.IngestResponse, error)
	IngestReports(ctx context.Context, idempKey string, req cloud.IngestReportsRequest) (*cloud.IngestResponse, error)
}

// SessionRegistry tracks companies already registered with the cloud during the current
// process session so idle poll ticks skip redundant RegisterCompany and BookExtent calls.
type SessionRegistry struct {
	mu         sync.RWMutex
	registered map[string]bool
}

// NewSessionRegistry creates an empty thread-safe session registry.
func NewSessionRegistry() *SessionRegistry {
	return &SessionRegistry{
		registered: make(map[string]bool),
	}
}

// IsRegistered reports whether identityHash has already been registered in this session.
func (r *SessionRegistry) IsRegistered(identityHash string) bool {
	if r == nil || identityHash == "" {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.registered[identityHash]
}

// MarkRegistered records that identityHash was registered and enabled in this session.
func (r *SessionRegistry) MarkRegistered(identityHash string) {
	if r == nil || identityHash == "" {
		return
	}
	r.mu.Lock()
	if r.registered == nil {
		r.registered = make(map[string]bool)
	}
	r.registered[identityHash] = true
	r.mu.Unlock()
}

// Forget removes identityHash from the session cache so the next cycle re-registers it.
func (r *SessionRegistry) Forget(identityHash string) {
	if r == nil || identityHash == "" {
		return
	}
	r.mu.Lock()
	delete(r.registered, identityHash)
	r.mu.Unlock()
}

// Reset clears all session registration entries (e.g., after re-pairing to a new server).
func (r *SessionRegistry) Reset() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.registered = make(map[string]bool)
	r.mu.Unlock()
}

// Config configures the 2-level AlterID watermark syncer.
type Config struct {
	MaxChunkRows        int
	GentleBackfillPause time.Duration
	FollowUpDelay       time.Duration
	Now                 func() time.Time
	Session             *SessionRegistry
}

// CycleOptions controls per-company sync behavior and multi-instance source metadata.
type CycleOptions struct {
	IncludeReports  bool
	ForceReRegister bool
	SourcePort      int
	SourceLabel     string
}

// CycleResult summarizes one SyncCompanyCycle execution for observability and scheduling.
type CycleResult struct {
	IdentityHash          string
	TallyCompanyID        int64
	SourcePort            int
	SourceLabel           string
	IdleSkipped           bool
	FYSplitDetected       bool
	BackupRollback        bool
	MastersSynced         int
	VouchersSynced        int
	VoucherBatchesFetched int
	BalancesRefreshed     bool
	ReportsSynced         int
	ReconcileDeleted      int
	ReconcileNumberShifts int
	DriftDetected         bool
	NeedsFollowUp         bool
	FollowUpAfter         time.Duration
}

// DateWindow represents a date-aggregated voucher fetch window produced by PlanDateBatches.
type DateWindow struct {
	From  tally.TallyDate
	To    tally.TallyDate
	Count int
}

// Syncer orchestrates 2-level AlterID sync, date-aggregated voucher batching, paired-extent
// delta & snapshot semantics, 3-tier reconciliation, backup-rollback / FY-split detection,
// and authoritative Financial/Inventory report extraction.
type Syncer struct {
	tallyClient *tally.Client
	cloudSink   CloudSink
	store       *store.Store
	profile     tally.SchemaProfile
	cfg         Config
	session     *SessionRegistry
}

// New creates a Syncer bound to local Tally, cloud API, and local SQLite store.
func New(tc *tally.Client, sink CloudSink, st *store.Store, cfg Config) *Syncer {
	if cfg.MaxChunkRows <= 0 || cfg.MaxChunkRows > 500 {
		cfg.MaxChunkRows = DefaultMaxChunkRows
	}
	if cfg.FollowUpDelay <= 0 {
		cfg.FollowUpDelay = DefaultFollowUpDelay
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	sess := cfg.Session
	if sess == nil {
		sess = NewSessionRegistry()
	}
	return &Syncer{
		tallyClient: tc,
		cloudSink:   sink,
		store:       st,
		profile:     tally.SchemaPrime3Plus,
		cfg:         cfg,
		session:     sess,
	}
}

// SetSchemaProfile configures TallyPrime 3.0+ vs Tally.ERP 9 envelope selection.
func (s *Syncer) SetSchemaProfile(p tally.SchemaProfile) {
	if p != "" {
		s.profile = p
	}
}

// SyncOnce runs StartupProbe, discovers all loaded companies, and runs one full delta + snapshot cycle.
func (s *Syncer) SyncOnce(ctx context.Context, includeReports bool) ([]CycleResult, error) {
	env, err := s.tallyClient.StartupProbe(ctx)
	if err != nil {
		return nil, err
	}
	s.SetSchemaProfile(env.SchemaProfile)

	rawCompanies, err := s.tallyClient.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyDiscovery())
	if err != nil {
		return nil, fmt.Errorf("syncer: company discovery: %w", err)
	}
	companies, err := parsers.ParseCompanies(rawCompanies)
	if err != nil {
		return nil, err
	}
	if len(companies) == 0 {
		return nil, tally.ErrNoCompanyOpen
	}

	results := make([]CycleResult, 0, len(companies))
	for _, co := range companies {
		res, err := s.SyncCompanyCycle(ctx, co, includeReports)
		if err != nil {
			return results, err
		}
		results = append(results, res)
	}
	return results, nil
}

// SyncCompanyCycle runs one complete 2-level AlterID delta, balance/bills refresh, and optional
// report snapshot sync for a single loaded Tally company.
func (s *Syncer) SyncCompanyCycle(ctx context.Context, co parsers.CompanyInfo, includeReports bool) (CycleResult, error) {
	return s.SyncCompanyCycleWithOptions(ctx, co, CycleOptions{IncludeReports: includeReports})
}

// SyncCompanyCycleWithOptions runs one 2-level AlterID cycle with explicit session/source options
// and an ultra-lightweight idle fast-path when AlterIDs have not changed.
func (s *Syncer) SyncCompanyCycleWithOptions(ctx context.Context, co parsers.CompanyInfo, opts CycleOptions) (CycleResult, error) {
	res := CycleResult{
		IdentityHash: co.IdentityHash,
		SourcePort:   opts.SourcePort,
		SourceLabel:  opts.SourceLabel,
	}

	// 1. Load local state (or detect brand-new / FY-split company via identity_hash).
	localState, err := s.store.GetCompanyState(ctx, co.IdentityHash)
	isNewIdentity := errors.Is(err, store.ErrNotFound)
	if err != nil && !isNewIdentity {
		return res, err
	}
	if isNewIdentity {
		res.FYSplitDetected = true
		localState = store.CompanyState{
			IdentityHash: co.IdentityHash,
			CompanyGUID:  co.GUID,
		}
	}

	sourceChanged := (opts.SourcePort > 0 && localState.SourcePort != opts.SourcePort) ||
		(opts.SourceLabel != "" && localState.SourceLabel != opts.SourceLabel)

	// Fast-path idle check: when already registered in this session and both AlterIDs match our
	// committed local watermarks, skip RegisterCompany, opening fetchExtent, and closing fetchExtent!
	if !isNewIdentity &&
		s.session.IsRegistered(co.IdentityHash) &&
		localState.TallyCompanyID > 0 &&
		co.AltMstID == localState.LastMasterAlterID &&
		co.AltVchID == localState.LastVoucherAlterID &&
		!opts.IncludeReports &&
		!opts.ForceReRegister &&
		!sourceChanged {
		res.TallyCompanyID = localState.TallyCompanyID
		if res.SourcePort == 0 {
			res.SourcePort = localState.SourcePort
		}
		if res.SourceLabel == "" {
			res.SourceLabel = localState.SourceLabel
		}
		res.IdleSkipped = true
		return res, nil
	}

	// 2. Register/refresh company with cloud and reconcile committed cursors.
	regResp, err := s.cloudSink.RegisterCompany(ctx, cloud.CompanyRegisterRequest{
		CompanyGUID:      co.GUID,
		CompanyNumber:    co.CompanyNumber,
		Name:             co.Name,
		FormalName:       co.FormalName,
		GSTIN:            co.GSTIN,
		StateName:        co.StateName,
		BooksFrom:        isoOrRaw(co.BooksFrom),
		StartingFrom:     isoOrRaw(co.StartingFrom),
		EndingAt:         isoOrRaw(co.EndingAt),
		LastVoucherDate:  isoOrRaw(co.LastVoucherDate),
		IsEditLogEnabled: co.IsEditLogEnabled,
		SourcePort:       opts.SourcePort,
		SourceLabel:      opts.SourceLabel,
	})
	if err != nil {
		return res, fmt.Errorf("syncer: register company: %w", err)
	}
	res.TallyCompanyID = regResp.TallyCompanyID

	// Align local cursor with server committed cursor if local DB is brand new.
	if isNewIdentity {
		localState.LastMasterAlterID = regResp.LastMasterAlterID
		localState.LastVoucherAlterID = regResp.LastVoucherAlterID
	}
	localState.TallyCompanyID = regResp.TallyCompanyID
	localState.CompanyNumber = co.CompanyNumber
	localState.CompanyName = co.Name
	localState.FormalName = co.FormalName
	localState.GSTIN = co.GSTIN
	localState.StateName = co.StateName
	localState.BooksFrom = co.BooksFrom
	localState.StartingFrom = co.StartingFrom
	localState.EndingAt = co.EndingAt
	localState.LastVoucherDate = co.LastVoucherDate
	localState.IsSandbox = regResp.IsSandbox
	localState.IsEditLogEnabled = co.IsEditLogEnabled
	if opts.SourcePort > 0 {
		localState.SourcePort = opts.SourcePort
	}
	if opts.SourceLabel != "" {
		localState.SourceLabel = opts.SourceLabel
	}
	if regResp.MinWritableDate != "" {
		if d, err := tally.ParseISODate(regResp.MinWritableDate); err == nil {
			localState.MinWritableDate = string(d)
		}
	}

	if err := s.store.UpsertCompanyState(ctx, localState); err != nil {
		return res, err
	}
	res.SourcePort = localState.SourcePort
	res.SourceLabel = localState.SourceLabel

	// Honor cloud-side sync pause (sync_enabled=false) without running delta/snapshot syncs.
	if !regResp.SyncEnabled {
		s.session.Forget(co.IdentityHash)
		return res, nil
	}
	s.session.MarkRegistered(co.IdentityHash)

	// 3. Opening CompanyBookExtent check + Backup-Rollback detection.
	openingExtent, err := s.fetchExtent(ctx, co.Name)
	if err != nil {
		return res, err
	}

	resetCursor := false
	if openingExtent.AltVchID < localState.LastVoucherAlterID || openingExtent.AltMstID < localState.LastMasterAlterID {
		// Backup-rollback detected on same identity_hash: reset cursors to 0 and re-reconcile!
		res.BackupRollback = true
		resetCursor = true
		localState.LastMasterAlterID = 0
		localState.LastVoucherAlterID = 0
		if err := s.store.ResetCompanyWatermarks(ctx, co.IdentityHash); err != nil {
			return res, err
		}
		_ = s.store.AppendDiagnostic(ctx, "warn", "syncer", "BACKUP_ROLLBACK_DETECTED",
			fmt.Sprintf("company=%d alt_vch=%d < stored cursor; resetting cursors to 0", regResp.TallyCompanyID, openingExtent.AltVchID), nil)
	}

	fromDate, toDate := resolveFYWindow(co)

	// 4. Master Delta Sync (if AltMstId > cursor).
	masterAdvanced := false
	if openingExtent.AltMstID > localState.LastMasterAlterID || resetCursor {
		count, err := s.syncMastersDelta(ctx, localState, co, fromDate, toDate, localState.LastMasterAlterID, openingExtent.AltMstID, resetCursor)
		if err != nil {
			return res, err
		}
		res.MastersSynced = count
		localState.LastMasterAlterID = openingExtent.AltMstID
		// Atomic post-ACK cursor commit!
		if err := s.store.UpdateCompanyWatermarks(ctx, co.IdentityHash, localState.LastMasterAlterID, localState.LastVoucherAlterID); err != nil {
			return res, err
		}
		masterAdvanced = true
	}

	// 5. Voucher Delta Sync (if AltVchId > cursor) using Date-Aggregated Count Batching
	// bounded strictly up to openingExtent.AltVchID.
	voucherAdvanced := false
	if openingExtent.AltVchID > localState.LastVoucherAlterID || resetCursor {
		vCount, batches, err := s.syncVouchersDelta(ctx, localState, co, fromDate, toDate.AddDays(30), localState.LastVoucherAlterID, openingExtent.AltVchID, resetCursor)
		if err != nil {
			return res, err
		}
		res.VouchersSynced = vCount
		res.VoucherBatchesFetched = batches
		localState.LastVoucherAlterID = openingExtent.AltVchID
		// Atomic post-ACK cursor commit!
		if err := s.store.UpdateCompanyWatermarks(ctx, co.IdentityHash, localState.LastMasterAlterID, localState.LastVoucherAlterID); err != nil {
			return res, err
		}
		voucherAdvanced = true
	}

	// 6. Paired-Extent check for bounded delta: skip closing fetchExtent when nothing changed!
	if masterAdvanced || voucherAdvanced || resetCursor {
		closingExtent, err := s.fetchExtent(ctx, co.Name)
		if err != nil {
			return res, err
		}
		if closingExtent.AltVchID > openingExtent.AltVchID || closingExtent.AltMstID > openingExtent.AltMstID {
			res.NeedsFollowUp = true
			res.FollowUpAfter = s.cfg.FollowUpDelay
		}
	}

	// 7. Auto balance & pending bills snapshot refresh whenever AltVchId advances (strict paired-extent!).
	if voucherAdvanced || masterAdvanced || resetCursor {
		if err := s.SyncBalancesAndBills(ctx, localState, co, fromDate, toDate); err != nil {
			if errors.Is(err, ErrExtentChanged) {
				res.NeedsFollowUp = true
				res.FollowUpAfter = s.cfg.FollowUpDelay
			} else {
				return res, err
			}
		} else {
			res.BalancesRefreshed = true
		}
	}

	// 8. If backup rollback occurred, immediately run Tier-2 reconciliation to clean orphaned rows.
	if res.BackupRollback {
		delCount, shiftCount, err := s.ReconcileCompany(ctx, localState, co, fromDate, toDate.AddDays(30), true)
		if err != nil {
			return res, err
		}
		res.ReconcileDeleted = delCount
		res.ReconcileNumberShifts = shiftCount
	}

	// 9. Optional authoritative Financial/Inventory report snapshots (strict paired-extent!).
	if opts.IncludeReports {
		synced, err := s.SyncReports(ctx, localState, co, fromDate, toDate, envelopes.AllReportTypes)
		if err != nil {
			if errors.Is(err, ErrExtentChanged) {
				res.NeedsFollowUp = true
				res.FollowUpAfter = s.cfg.FollowUpDelay
			} else {
				return res, err
			}
		}
		res.ReportsSynced = synced
	}

	return res, nil
}

func (s *Syncer) fetchExtent(ctx context.Context, companyName string) (tally.BookExtent, error) {
	raw, err := s.tallyClient.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyExtent(companyName))
	if err != nil {
		return tally.BookExtent{}, fmt.Errorf("syncer: fetch BookExtent: %w", err)
	}
	cos, err := parsers.ParseCompanies(raw)
	if err != nil {
		return tally.BookExtent{}, err
	}
	if len(cos) == 0 {
		return tally.BookExtent{}, tally.ErrNoCompanyOpen
	}
	return cos[0].BookExtent(), nil
}

func (s *Syncer) syncMastersDelta(
	ctx context.Context,
	st store.CompanyState,
	co parsers.CompanyInfo,
	from, to tally.TallyDate,
	sinceAlterID, maxAlterID int64,
	resetCursor bool,
) (int, error) {
	rawUnits, err := s.tallyClient.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, envelopes.Units(co.Name, sinceAlterID, maxAlterID))
	if err != nil {
		return 0, fmt.Errorf("syncer: fetch units: %w", err)
	}
	units, err := parsers.ParseUnits(rawUnits)
	if err != nil {
		return 0, err
	}

	rawVT, err := s.tallyClient.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, envelopes.VoucherTypes(co.Name, sinceAlterID, maxAlterID))
	if err != nil {
		return 0, fmt.Errorf("syncer: fetch voucher types: %w", err)
	}
	vTypes, err := parsers.ParseVoucherTypes(rawVT)
	if err != nil {
		return 0, err
	}
	// Persist VOUCHERNUMBERSERIES metadata locally so outbox can run Auto Renumber preflight!
	if len(vTypes) > 0 {
		if vtJSON, err := json.Marshal(vTypes); err == nil {
			_ = s.store.UpdateVoucherNumberingJSON(ctx, co.IdentityHash, string(vtJSON))
		}
	}

	rawSG, err := s.tallyClient.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, envelopes.StockGroups(co.Name, sinceAlterID, maxAlterID, s.profile))
	if err != nil {
		return 0, fmt.Errorf("syncer: fetch stock groups: %w", err)
	}
	stockGroups, err := parsers.ParseStockGroups(rawSG)
	if err != nil {
		return 0, err
	}
	groupFallback := make(map[string]parsers.HSNGSTFallback, len(stockGroups))
	for _, sg := range stockGroups {
		groupFallback[strings.ToLower(sg.Name)] = parsers.HSNGSTFallback{
			HSNCode:       sg.HSNCode,
			GSTRate:       sg.GSTRate,
			GSTTaxability: sg.Taxability,
		}
	}

	rawGodowns, err := s.tallyClient.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, envelopes.Godowns(co.Name, sinceAlterID, maxAlterID))
	if err != nil {
		return 0, fmt.Errorf("syncer: fetch godowns: %w", err)
	}
	godowns, err := parsers.ParseGodowns(rawGodowns)
	if err != nil {
		return 0, err
	}

	siEnv, err := envelopes.StockItems(co.Name, from, to, sinceAlterID, maxAlterID, s.profile)
	if err != nil {
		return 0, err
	}
	rawSI, err := s.tallyClient.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, siEnv)
	if err != nil {
		return 0, fmt.Errorf("syncer: fetch stock items: %w", err)
	}
	stockItems, err := parsers.ParseStockItems(rawSI, groupFallback)
	if err != nil {
		return 0, err
	}

	ledEnv, err := envelopes.Ledgers(co.Name, from, to, sinceAlterID, maxAlterID, s.profile)
	if err != nil {
		return 0, err
	}
	rawLed, err := s.tallyClient.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, ledEnv)
	if err != nil {
		return 0, fmt.Errorf("syncer: fetch ledgers: %w", err)
	}
	ledgers, err := parsers.ParseLedgers(rawLed)
	if err != nil {
		return 0, err
	}

	// Partition combined master rows into chunks <= MaxChunkRows sharing one sync_batch_id.
	batchID := fmt.Sprintf("mst-%d-%d-%d", st.TallyCompanyID, sinceAlterID, maxAlterID)
	chunks := chunkMasterPayloads(st.TallyCompanyID, batchID, sinceAlterID, maxAlterID, resetCursor, s.cfg.MaxChunkRows,
		units, vTypes, stockGroups, godowns, stockItems, ledgers)
	for i := range chunks {
		idempKey := fmt.Sprintf("%s-c%d", batchID, i)
		if _, err := s.cloudSink.IngestMasters(ctx, idempKey, chunks[i]); err != nil {
			return 0, fmt.Errorf("syncer: ingest masters chunk %d: %w", i, err)
		}
	}
	return len(units) + len(vTypes) + len(stockGroups) + len(godowns) + len(stockItems) + len(ledgers), nil
}

// PlanDateBatches packs sparse date-aggregated voucher counts into contiguous [from, to]
// date windows each containing <= maxPerBatch vouchers (avoiding wasted calls across sparse AlterId gaps).
func PlanDateBatches(counts []parsers.DateVoucherCount, maxPerBatch int) []DateWindow {
	if len(counts) == 0 {
		return nil
	}
	if maxPerBatch <= 0 {
		maxPerBatch = DefaultMaxChunkRows
	}
	sorted := make([]parsers.DateVoucherCount, 0, len(counts))
	for _, c := range counts {
		if c.Count > 0 && c.Date != "" {
			sorted = append(sorted, c)
		}
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Date < sorted[j].Date })
	if len(sorted) == 0 {
		return nil
	}

	var windows []DateWindow
	cur := DateWindow{
		From:  tally.TallyDate(sorted[0].Date),
		To:    tally.TallyDate(sorted[0].Date),
		Count: sorted[0].Count,
	}
	for i := 1; i < len(sorted); i++ {
		item := sorted[i]
		if cur.Count+item.Count <= maxPerBatch {
			cur.To = tally.TallyDate(item.Date)
			cur.Count += item.Count
		} else {
			windows = append(windows, cur)
			cur = DateWindow{
				From:  tally.TallyDate(item.Date),
				To:    tally.TallyDate(item.Date),
				Count: item.Count,
			}
		}
	}
	windows = append(windows, cur)
	return windows
}

func (s *Syncer) syncVouchersDelta(
	ctx context.Context,
	st store.CompanyState,
	co parsers.CompanyInfo,
	from, to tally.TallyDate,
	sinceAlterID, maxAlterID int64,
	resetCursor bool,
) (totalVouchers int, batchesFetched int, err error) {
	// 1. Date-aggregated count batching eliminates empty queries across sparse AlterId ranges.
	dcEnv, err := envelopes.VoucherDateCounts(co.Name, from, to, sinceAlterID, maxAlterID)
	if err != nil {
		return 0, 0, err
	}
	rawDC, err := s.tallyClient.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, dcEnv)
	if err != nil {
		return 0, 0, fmt.Errorf("syncer: fetch voucher date counts: %w", err)
	}
	counts, err := parsers.ParseVoucherDateCounts(rawDC)
	if err != nil {
		return 0, 0, err
	}

	windows := PlanDateBatches(counts, s.cfg.MaxChunkRows)
	var allVouchers []parsers.Voucher
	for idx, win := range windows {
		if idx > 0 && s.cfg.GentleBackfillPause > 0 {
			timer := time.NewTimer(s.cfg.GentleBackfillPause)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return 0, batchesFetched, ctx.Err()
			}
		}
		vEnv, err := envelopes.VouchersBounded(co.Name, win.From, win.To, sinceAlterID, maxAlterID)
		if err != nil {
			return 0, batchesFetched, err
		}
		rawV, err := s.tallyClient.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, vEnv)
		if err != nil {
			return 0, batchesFetched, fmt.Errorf("syncer: fetch vouchers [%s..%s]: %w", win.From, win.To, err)
		}
		batch, err := parsers.ParseVouchers(rawV)
		if err != nil {
			return 0, batchesFetched, err
		}
		batchesFetched++
		allVouchers = append(allVouchers, batch...)
	}

	// Normalize VoucherDate to ISO YYYY-MM-DD for Wire Protocol v1.1 ingest validation.
	for i := range allVouchers {
		allVouchers[i].VoucherDate = isoOrRaw(allVouchers[i].VoucherDate)
		allVouchers[i].EffectiveDate = isoOrRaw(allVouchers[i].EffectiveDate)
		allVouchers[i].ReferenceDate = isoOrRaw(allVouchers[i].ReferenceDate)
	}

	batchID := fmt.Sprintf("vch-%d-%d-%d", st.TallyCompanyID, sinceAlterID, maxAlterID)
	totalChunks := (len(allVouchers) + s.cfg.MaxChunkRows - 1) / s.cfg.MaxChunkRows
	if totalChunks == 0 {
		// Still commit an empty final chunk so cloud advances watermark cleanly when non-exported types bumped AltVchId.
		_, err := s.cloudSink.IngestVouchers(ctx, batchID+"-c0", cloud.IngestVouchersRequest{
			TallyCompanyID: st.TallyCompanyID,
			SyncBatchID:    batchID,
			ChunkIndex:     0,
			TotalChunks:    1,
			AlterIDFrom:    sinceAlterID,
			AlterIDTo:      maxAlterID,
			ResetCursor:    resetCursor,
			Vouchers:       []parsers.Voucher{},
		})
		return 0, batchesFetched, err
	}

	for c := 0; c < totalChunks; c++ {
		start := c * s.cfg.MaxChunkRows
		end := start + s.cfg.MaxChunkRows
		if end > len(allVouchers) {
			end = len(allVouchers)
		}
		idempKey := fmt.Sprintf("%s-c%d", batchID, c)
		if _, err := s.cloudSink.IngestVouchers(ctx, idempKey, cloud.IngestVouchersRequest{
			TallyCompanyID: st.TallyCompanyID,
			SyncBatchID:    batchID,
			ChunkIndex:     c,
			TotalChunks:    totalChunks,
			AlterIDFrom:    sinceAlterID,
			AlterIDTo:      maxAlterID,
			ResetCursor:    resetCursor && c == 0,
			Vouchers:       allVouchers[start:end],
		}); err != nil {
			return totalVouchers, batchesFetched, fmt.Errorf("syncer: ingest vouchers chunk %d: %w", c, err)
		}
		totalVouchers += end - start
	}
	return totalVouchers, batchesFetched, nil
}

// SyncBalancesAndBills performs a strict paired-extent (opening_extent == closing_extent)
// point-in-time snapshot of Stock Balances, Ledger Balances, and Pending Bills.
// If Tally mutates mid-read, the snapshot is discarded and ErrExtentChanged is returned.
func (s *Syncer) SyncBalancesAndBills(
	ctx context.Context,
	st store.CompanyState,
	co parsers.CompanyInfo,
	from, to tally.TallyDate,
) error {
	opening, err := s.fetchExtent(ctx, co.Name)
	if err != nil {
		return err
	}

	sbEnv, err := envelopes.StockBalances(co.Name, from, to)
	if err != nil {
		return err
	}
	rawSB, err := s.tallyClient.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, sbEnv)
	if err != nil {
		return fmt.Errorf("syncer: fetch stock balances: %w", err)
	}
	stockBals, err := parsers.ParseStockBalances(rawSB)
	if err != nil {
		return err
	}

	lbEnv, err := envelopes.LedgerBalances(co.Name, from, to)
	if err != nil {
		return err
	}
	rawLB, err := s.tallyClient.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, lbEnv)
	if err != nil {
		return fmt.Errorf("syncer: fetch ledger balances: %w", err)
	}
	ledgerBals, err := parsers.ParseLedgerBalances(rawLB)
	if err != nil {
		return err
	}

	pbEnv, err := envelopes.PendingBills(co.Name, from, to)
	if err != nil {
		return err
	}
	rawPB, err := s.tallyClient.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, pbEnv)
	if err != nil {
		return fmt.Errorf("syncer: fetch pending bills: %w", err)
	}
	bills, err := parsers.ParsePendingBills(rawPB)
	if err != nil {
		return err
	}

	// Paired-extent strict snapshot gate: discard if ANY mutation occurred mid-read!
	closing, err := s.fetchExtent(ctx, co.Name)
	if err != nil {
		return err
	}
	if !opening.EqualSnapshot(closing) {
		return ErrExtentChanged
	}

	ledgerGUIDByName := make(map[string]string, len(ledgerBals))
	for _, lb := range ledgerBals {
		if lb.GUID != "" && strings.TrimSpace(lb.Name) != "" {
			ledgerGUIDByName[strings.ToLower(strings.TrimSpace(lb.Name))] = lb.GUID
		}
	}

	for i := range bills {
		bills[i].BillDate = isoOrRaw(bills[i].BillDate)
		bills[i].DueDate = isoOrRaw(bills[i].DueDate)
		if strings.TrimSpace(bills[i].LedgerGUID) == "" && strings.TrimSpace(bills[i].PartyName) != "" {
			if matchedGUID, ok := ledgerGUIDByName[strings.ToLower(strings.TrimSpace(bills[i].PartyName))]; ok {
				bills[i].LedgerGUID = matchedGUID
				bills[i].BillKeyHash = parsers.ComputeBillKeyHash(matchedGUID, bills[i].BillType, bills[i].BillName, bills[i].BillDate, bills[i].IsAdvance)
			}
		}
	}

	snapID := fmt.Sprintf("bal-%d-%d-%d", st.TallyCompanyID, opening.AltMstID, opening.AltVchID)
	chunks := chunkBalancePayloads(st.TallyCompanyID, snapID, s.cfg.MaxChunkRows, stockBals, ledgerBals, bills)
	for i := range chunks {
		idempKey := fmt.Sprintf("%s-c%d", snapID, i)
		if _, err := s.cloudSink.IngestBalances(ctx, idempKey, chunks[i]); err != nil {
			return fmt.Errorf("syncer: ingest balances chunk %d: %w", i, err)
		}
	}
	return nil
}

// SyncReports exports the requested authoritative Financial/Inventory reports strictly bracketed
// by opening_extent == closing_extent, discarding and returning ErrExtentChanged on mid-read change.
func (s *Syncer) SyncReports(
	ctx context.Context,
	st store.CompanyState,
	co parsers.CompanyInfo,
	from, to tally.TallyDate,
	reportTypes []envelopes.ReportType,
) (int, error) {
	if len(reportTypes) == 0 {
		reportTypes = envelopes.AllReportTypes
	}

	opening, err := s.fetchExtent(ctx, co.Name)
	if err != nil {
		return 0, err
	}

	snapshots := make([]cloud.ReportSnapshotPayload, 0, len(reportTypes))
	fetchedAt := s.cfg.Now().UTC().Format(time.RFC3339)

	for _, rt := range reportTypes {
		envXML, err := envelopes.ReportEnvelope(rt, co.Name, from, to)
		if err != nil {
			return 0, err
		}
		raw, err := s.tallyClient.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, envXML)
		if err != nil {
			return 0, fmt.Errorf("syncer: export report %s: %w", rt, err)
		}
		parsed, err := parsers.ParseReport(rt, raw)
		if err != nil {
			return 0, fmt.Errorf("syncer: parse report %s: %w", rt, err)
		}
		snapshots = append(snapshots, cloud.ReportSnapshotPayload{
			ReportType:     rt,
			PeriodFrom:     from.ISODate(),
			PeriodTo:       to.ISODate(),
			AltMstID:       opening.AltMstID,
			AltVchID:       opening.AltVchID,
			Payload:        parsed.Payload,
			PayloadJSON:    parsed.PayloadJSON,
			IsBalanced:     parsed.IsBalanced,
			ChecksumSHA256: parsed.ChecksumSHA256,
			FetchedAt:      fetchedAt,
		})
	}

	// Paired-extent strict snapshot gate!
	closing, err := s.fetchExtent(ctx, co.Name)
	if err != nil {
		return 0, err
	}
	if !opening.EqualSnapshot(closing) {
		return 0, ErrExtentChanged
	}

	batchID := fmt.Sprintf("rpt-%d-%d-%d-%s-%s", st.TallyCompanyID, opening.AltMstID, opening.AltVchID, from, to)
	if _, err := s.cloudSink.IngestReports(ctx, batchID, cloud.IngestReportsRequest{
		TallyCompanyID: st.TallyCompanyID,
		SyncBatchID:    batchID,
		ChunkIndex:     0,
		TotalChunks:    1,
		Reports:        snapshots,
	}); err != nil {
		return 0, fmt.Errorf("syncer: ingest reports: %w", err)
	}
	return len(snapshots), nil
}

// ReconcileCompany executes Tier-2 reconciliation:
//   - Fetches Tally's compact (GUID, MasterId, AlterId, Date, VoucherNumber) index
//   - Partitions into monthly YYYY-MM SHA-256 hash buckets and diffs against local SQLite buckets
//   - Detects hard-deleted vouchers (Alt+D), hard-deleted masters, AND Automatic _vchnumber shifts
//   - Submits tombstones & voucher number patches to POST /ingest/reconcile
//   - Persists updated monthly buckets ONLY after cloud HTTP 200 ACK!
func (s *Syncer) ReconcileCompany(
	ctx context.Context,
	st store.CompanyState,
	co parsers.CompanyInfo,
	from, to tally.TallyDate,
	includeMasters bool,
) (deletedCount int, numberShiftCount int, err error) {
	idxEnv, err := envelopes.VoucherGUIDIndex(co.Name, from, to)
	if err != nil {
		return 0, 0, err
	}
	rawIdx, err := s.tallyClient.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, idxEnv)
	if err != nil {
		return 0, 0, fmt.Errorf("syncer: fetch voucher guid index: %w", err)
	}
	liveVouchers, err := parsers.ParseVoucherGUIDIndex(rawIdx)
	if err != nil {
		return 0, 0, err
	}

	newBuckets := buildMonthlyVoucherBuckets(co.IdentityHash, liveVouchers)
	oldBuckets, err := s.store.ListGUIDHashBuckets(ctx, co.IdentityHash, "voucher")
	if err != nil {
		return 0, 0, err
	}

	var deletedVoucherGUIDs []string
	var numberPatches []cloud.VoucherNumberPatch

	// Build full lookup across all live vouchers so back-dated moves between months aren't false tombstones!
	liveByGUID := make(map[string]parsers.VoucherIndexEntry, len(liveVouchers))
	for _, lv := range liveVouchers {
		if lv.GUID != "" {
			liveByGUID[lv.GUID] = lv
		}
	}

	// Compare stored buckets against live buckets.
	for monthKey, oldB := range oldBuckets {
		if newB, ok := newBuckets[monthKey]; ok && newB.SHA256Hash == oldB.SHA256Hash {
			// Exact SHA-256 match -> skip diffing this month cleanly!
			continue
		}
		for _, oldEntry := range oldB.Entries {
			live, stillExists := liveByGUID[oldEntry.GUID]
			if !stillExists {
				deletedVoucherGUIDs = append(deletedVoucherGUIDs, oldEntry.GUID)
				continue
			}
			if live.VoucherNumber != oldEntry.VoucherNumber {
				numberPatches = append(numberPatches, cloud.VoucherNumberPatch{
					TallyGUID:     live.GUID,
					VoucherNumber: live.VoucherNumber,
					AlterID:       live.AlterID,
				})
			}
		}
	}

	// Optional daily Master GUID sweeps (StockItem & Ledger).
	var deletedStockGUIDs, deletedLedgerGUIDs []string
	var newStockBucket, newLedgerBucket *store.GUIDHashBucket
	if includeMasters {
		deletedStockGUIDs, newStockBucket, err = s.diffMasterGUIDs(ctx, co, "StockItem", "stock_item")
		if err != nil {
			return 0, 0, err
		}
		deletedLedgerGUIDs, newLedgerBucket, err = s.diffMasterGUIDs(ctx, co, "Ledger", "ledger")
		if err != nil {
			return 0, 0, err
		}
	}

	if len(deletedVoucherGUIDs) > 0 || len(numberPatches) > 0 || len(deletedStockGUIDs) > 0 || len(deletedLedgerGUIDs) > 0 {
		batchID := fmt.Sprintf("rec-%d-%d", st.TallyCompanyID, s.cfg.Now().UTC().UnixNano())
		if _, err := s.cloudSink.IngestReconcile(ctx, batchID, cloud.IngestReconcileRequest{
			TallyCompanyID:        st.TallyCompanyID,
			SyncBatchID:           batchID,
			ChunkIndex:            0,
			TotalChunks:           1,
			DeletedVoucherGUIDs:   deletedVoucherGUIDs,
			DeletedStockItemGUIDs: deletedStockGUIDs,
			DeletedLedgerGUIDs:    deletedLedgerGUIDs,
			VoucherNumberPatches:  numberPatches,
		}); err != nil {
			return 0, 0, fmt.Errorf("syncer: ingest reconcile: %w", err)
		}
	}

	// Commit updated SHA-256 buckets locally ONLY after cloud ACK!
	for _, b := range newBuckets {
		if err := s.store.UpsertGUIDHashBucket(ctx, b); err != nil {
			return 0, 0, err
		}
	}
	// Clear emptied months that existed previously.
	for monthKey := range oldBuckets {
		if _, ok := newBuckets[monthKey]; !ok {
			if err := s.store.UpsertGUIDHashBucket(ctx, store.GUIDHashBucket{
				IdentityHash: co.IdentityHash,
				EntityKind:   "voucher",
				BucketKey:    monthKey,
				SHA256Hash:   hashEntries(nil),
				ItemCount:    0,
				Entries:      nil,
			}); err != nil {
				return 0, 0, err
			}
		}
	}
	if newStockBucket != nil {
		_ = s.store.UpsertGUIDHashBucket(ctx, *newStockBucket)
	}
	if newLedgerBucket != nil {
		_ = s.store.UpsertGUIDHashBucket(ctx, *newLedgerBucket)
	}

	return len(deletedVoucherGUIDs) + len(deletedStockGUIDs) + len(deletedLedgerGUIDs), len(numberPatches), nil
}

// CheckClosingBalanceDrift implements Tier-3 Reconciliation: compares authoritative Tally
// Ledger ClosingBalance against OpeningBalance + SUM(synced voucher entries).
// Any ledger drifting > 1 paise (₹0.01) triggers an immediate Tier-2 reconciliation sweep!
func (s *Syncer) CheckClosingBalanceDrift(
	ctx context.Context,
	st store.CompanyState,
	co parsers.CompanyInfo,
	from, to tally.TallyDate,
	authoritative []parsers.LedgerBalance,
	syncedNetMovementByGUID map[string]int64,
) (driftedGUIDs []string, reconciledDeleted int, reconciledShifts int, err error) {
	for _, lb := range authoritative {
		expectedClosing := lb.OpeningBalancePaise + syncedNetMovementByGUID[lb.GUID]
		diff := lb.ClosingBalancePaise - expectedClosing
		if diff < 0 {
			diff = -diff
		}
		if diff > DefaultDriftTolerancePa {
			driftedGUIDs = append(driftedGUIDs, lb.GUID)
		}
	}
	if len(driftedGUIDs) == 0 {
		return nil, 0, 0, nil
	}
	del, shifts, err := s.ReconcileCompany(ctx, st, co, from, to.AddDays(30), true)
	return driftedGUIDs, del, shifts, err
}

func (s *Syncer) diffMasterGUIDs(ctx context.Context, co parsers.CompanyInfo, tallyType, kind string) ([]string, *store.GUIDHashBucket, error) {
	envXML, err := envelopes.MasterGUIDIndex(co.Name, tallyType)
	if err != nil {
		return nil, nil, err
	}
	raw, err := s.tallyClient.SendXML(ctx, tally.PriorityHeavyRead, tally.RetrySingleAttempt, 0, envXML)
	if err != nil {
		return nil, nil, err
	}
	live, err := parsers.ParseMasterGUIDIndex(raw)
	if err != nil {
		return nil, nil, err
	}

	entries := make([]store.BucketEntry, 0, len(live))
	liveSet := make(map[string]struct{}, len(live))
	for _, m := range live {
		if m.GUID == "" {
			continue
		}
		liveSet[m.GUID] = struct{}{}
		entries = append(entries, store.BucketEntry{GUID: m.GUID, MasterID: m.MasterID, AlterID: m.AlterID})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].GUID < entries[j].GUID })
	newBucket := &store.GUIDHashBucket{
		IdentityHash: co.IdentityHash,
		EntityKind:   kind,
		BucketKey:    "all",
		SHA256Hash:   hashEntries(entries),
		ItemCount:    len(entries),
		Entries:      entries,
	}

	oldBuckets, err := s.store.ListGUIDHashBuckets(ctx, co.IdentityHash, kind)
	if err != nil {
		return nil, nil, err
	}
	var deleted []string
	if oldB, ok := oldBuckets["all"]; ok && oldB.SHA256Hash != newBucket.SHA256Hash {
		for _, e := range oldB.Entries {
			if _, exists := liveSet[e.GUID]; !exists {
				deleted = append(deleted, e.GUID)
			}
		}
	}
	return deleted, newBucket, nil
}

func buildMonthlyVoucherBuckets(identityHash string, live []parsers.VoucherIndexEntry) map[string]store.GUIDHashBucket {
	grouped := make(map[string][]store.BucketEntry)
	for _, v := range live {
		month := "unknown"
		if len(v.Date) >= 6 {
			month = v.Date[:4] + "-" + v.Date[4:6]
		}
		grouped[month] = append(grouped[month], store.BucketEntry{
			GUID:          v.GUID,
			MasterID:      v.MasterID,
			AlterID:       v.AlterID,
			VoucherNumber: v.VoucherNumber,
			Date:          v.Date,
		})
	}
	out := make(map[string]store.GUIDHashBucket, len(grouped))
	for month, entries := range grouped {
		sort.Slice(entries, func(i, j int) bool { return entries[i].GUID < entries[j].GUID })
		out[month] = store.GUIDHashBucket{
			IdentityHash: identityHash,
			EntityKind:   "voucher",
			BucketKey:    month,
			SHA256Hash:   hashEntries(entries),
			ItemCount:    len(entries),
			Entries:      entries,
		}
	}
	return out
}

func hashEntries(entries []store.BucketEntry) string {
	h := sha256.New()
	for _, e := range entries {
		h.Write([]byte(e.GUID))
		h.Write([]byte("|"))
		h.Write([]byte(e.VoucherNumber))
		h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func chunkMasterPayloads(
	companyID int64,
	batchID string,
	alterFrom, alterTo int64,
	resetCursor bool,
	maxRows int,
	units []parsers.Unit,
	vTypes []parsers.VoucherType,
	stockGroups []parsers.StockGroup,
	godowns []parsers.Godown,
	stockItems []parsers.StockItem,
	ledgers []parsers.Ledger,
) []cloud.IngestMastersRequest {
	var chunks []cloud.IngestMastersRequest
	newChunk := func() cloud.IngestMastersRequest {
		return cloud.IngestMastersRequest{
			TallyCompanyID: companyID,
			SyncBatchID:    batchID,
			AlterIDFrom:    alterFrom,
			AlterIDTo:      alterTo,
		}
	}
	cur := newChunk()
	curCount := 0
	flush := func() {
		chunks = append(chunks, cur)
		cur = newChunk()
		curCount = 0
	}

	// Units & VoucherTypes ride on the first chunk (metadata JSON columns on tally_companies).
	cur.Units = units
	cur.VoucherTypes = vTypes

	for _, sg := range stockGroups {
		if curCount >= maxRows {
			flush()
		}
		cur.StockGroups = append(cur.StockGroups, sg)
		curCount++
	}
	for _, g := range godowns {
		if curCount >= maxRows {
			flush()
		}
		cur.Godowns = append(cur.Godowns, g)
		curCount++
	}
	for _, si := range stockItems {
		if curCount >= maxRows {
			flush()
		}
		cur.StockItems = append(cur.StockItems, si)
		curCount++
	}
	for _, l := range ledgers {
		if curCount >= maxRows {
			flush()
		}
		cur.Ledgers = append(cur.Ledgers, l)
		curCount++
	}
	flush()

	total := len(chunks)
	for i := range chunks {
		chunks[i].ChunkIndex = i
		chunks[i].TotalChunks = total
		if i == 0 && resetCursor {
			chunks[i].ResetCursor = true
		}
	}
	return chunks
}

func chunkBalancePayloads(
	companyID int64,
	snapID string,
	maxRows int,
	stockBals []parsers.StockBalance,
	ledgerBals []parsers.LedgerBalance,
	bills []parsers.PendingBill,
) []cloud.IngestBalancesRequest {
	var chunks []cloud.IngestBalancesRequest
	newChunk := func() cloud.IngestBalancesRequest {
		return cloud.IngestBalancesRequest{
			TallyCompanyID:  companyID,
			SyncBatchID:     snapID,
			SnapshotBatchID: snapID,
		}
	}
	cur := newChunk()
	curCount := 0
	flush := func() {
		chunks = append(chunks, cur)
		cur = newChunk()
		curCount = 0
	}

	for _, sb := range stockBals {
		if curCount >= maxRows {
			flush()
		}
		cur.StockBalances = append(cur.StockBalances, sb)
		curCount++
	}
	for _, lb := range ledgerBals {
		if curCount >= maxRows {
			flush()
		}
		cur.LedgerBalances = append(cur.LedgerBalances, lb)
		curCount++
	}
	for _, bl := range bills {
		if curCount >= maxRows {
			flush()
		}
		cur.Bills = append(cur.Bills, bl)
		curCount++
	}
	flush()

	total := len(chunks)
	for i := range chunks {
		chunks[i].ChunkIndex = i
		chunks[i].TotalChunks = total
		chunks[i].IsFinalChunk = i == total-1
	}
	return chunks
}

func resolveFYWindow(co parsers.CompanyInfo) (tally.TallyDate, tally.TallyDate) {
	from, err := tally.ParseTallyDate(co.StartingFrom)
	if err != nil {
		from, err = tally.ParseTallyDate(co.BooksFrom)
		if err != nil {
			from = tally.FromTime(time.Now().AddDate(-1, 0, 0))
		}
	}
	to, err := tally.ParseTallyDate(co.EndingAt)
	if err != nil {
		to = tally.FromTime(time.Now().AddDate(0, 1, 0))
	}
	return from, to
}

func isoOrRaw(d string) string {
	if td, err := tally.ParseTallyDate(d); err == nil {
		return td.ISODate()
	}
	return d
}
