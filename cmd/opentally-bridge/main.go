package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/opentally/opentally-bridge/internal/backup"
	"github.com/opentally/opentally-bridge/internal/cloud"
	"github.com/opentally/opentally-bridge/internal/config"
	"github.com/opentally/opentally-bridge/internal/localui"
	"github.com/opentally/opentally-bridge/internal/outbox"
	"github.com/opentally/opentally-bridge/internal/store"
	"github.com/opentally/opentally-bridge/internal/syncer"
	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
	"github.com/opentally/opentally-bridge/internal/tally/parsers"
	"github.com/opentally/opentally-bridge/internal/tray"
)

const serviceName = "OpenTallyBridge"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "pair":
			return runPairCommand(ctx, args[1:], stdout, stderr)
		case "backup":
			return runBackupCommand(ctx, args[1:], stdout, stderr)
		case "restore":
			return runRestoreCommand(ctx, args[1:], stdout, stderr)
		case "--version", "-version", "version":
			_, _ = fmt.Fprintf(stdout, "opentally-bridge %s (%s/%s)\n", config.AgentVersion, runtime.GOOS, runtime.GOARCH)
			return 0
		}
	}

	fs := flag.NewFlagSet("opentally-bridge", flag.ContinueOnError)
	fs.SetOutput(stderr)
	showVersion := fs.Bool("version", false, "Print version and exit")
	runService := fs.Bool("service", false, "Run as a Windows SCM service (enables elevated Mode A VSS)")
	runCLI := fs.Bool("cli", false, "Run in headless CLI mode without system tray")
	runOnce := fs.Bool("once", false, "Run a single complete sync + outbox (+ optional backup) cycle and exit")
	includeReports := fs.Bool("include-reports", false, "Include authoritative financial/inventory report snapshots")
	runBackupFlag := fs.Bool("backup", false, "Also trigger an encrypted cloud backup during --once cycle")
	cfgPathFlag := fs.String("config", "", "Path to config.json")
	dataDirFlag := fs.String("data-dir", "", "Directory for SQLite store, credentials, and staging")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		_, _ = fmt.Fprintf(stdout, "opentally-bridge %s (%s/%s)\n", config.AgentVersion, runtime.GOOS, runtime.GOARCH)
		return 0
	}

	app, err := openBridgeApp(ctx, *cfgPathFlag, *dataDirFlag, *runService)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer app.Close()

	if *runCLI && *runOnce {
		summary, err := app.RunOnceCycle(ctx, *includeReports, *runBackupFlag)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "cycle error: %v\n", err)
			return 1
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(summary)
		return 0
	}

	if *runService {
		if err := tray.RunAsService(serviceName, func(svcCtx context.Context) error {
			return app.RunDaemon(svcCtx, false)
		}, app.Wake); err != nil {
			_, _ = fmt.Fprintf(stderr, "service error: %v\n", err)
			return 1
		}
		return 0
	}

	// Auto-detect Windows Service Control Manager launch even if --service flag was omitted.
	if isSvc, _ := tray.IsWindowsService(); isSvc {
		if err := tray.RunAsService(serviceName, func(svcCtx context.Context) error {
			return app.RunDaemon(svcCtx, false)
		}, app.Wake); err != nil {
			_, _ = fmt.Fprintf(stderr, "service error: %v\n", err)
			return 1
		}
		return 0
	}

	if err := app.RunDaemon(ctx, !*runCLI); err != nil && !errors.Is(err, context.Canceled) {
		_, _ = fmt.Fprintf(stderr, "runtime error: %v\n", err)
		return 1
	}
	return 0
}

func runPairCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	fs.SetOutput(stderr)
	serverURL := fs.String("server", "", "Cloud server URL (e.g. https://store.example.com)")
	code := fs.String("code", "", "One-time XXXX-XXXX pairing code")
	agentName := fs.String("name", "", "Display name for this PC")
	cfgPathFlag := fs.String("config", "", "Path to config.json")
	dataDirFlag := fs.String("data-dir", "", "Directory for SQLite store and credentials")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*serverURL) == "" || strings.TrimSpace(*code) == "" {
		_, _ = fmt.Fprintln(stderr, "usage: opentally-bridge pair --server <url> --code <XXXX-XXXX>")
		return 2
	}

	app, err := openBridgeApp(ctx, *cfgPathFlag, *dataDirFlag, false)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer app.Close()

	resp, err := app.Pair(ctx, *serverURL, *code, *agentName)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "pair failed: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]any{
		"status":     "paired",
		"agent_id":   resp.AgentID,
		"server_url": app.Config().ServerURL,
	})
	return 0
}

func runBackupCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	companyGUID := fs.String("company", "", "Tally company GUID to back up")
	folderOverride := fs.String("dir", "", "Optional explicit Tally company folder override")
	recoveryKey := fs.String("key", "", "Optional Recovery Key (defaults to local DPAPI key)")
	localOut := fs.String("out", "", "Optional local .otbak output path")
	noUpload := fs.Bool("no-upload", false, "Create encrypted .otbak locally without cloud upload")
	cfgPathFlag := fs.String("config", "", "Path to config.json")
	dataDirFlag := fs.String("data-dir", "", "Directory for SQLite store and credentials")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	app, err := openBridgeApp(ctx, *cfgPathFlag, *dataDirFlag, false)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer app.Close()

	res, err := app.RunBackup(ctx, *companyGUID, *folderOverride, *recoveryKey, *localOut, *noUpload)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "backup failed: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
	return 0
}

func runRestoreCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "", "Path to encrypted .otbak backup file")
	key := fs.String("key", "", "Recovery Key (OTBK-XXXX-XXXX-XXXX-XXXX-XXXX)")
	destRoot := fs.String("dest", "", "Destination Tally data root folder")
	expectedSHA := fs.String("expected-sha256", "", "Optional expected ciphertext SHA-256 hex digest")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*filePath) == "" || strings.TrimSpace(*key) == "" || strings.TrimSpace(*destRoot) == "" {
		_, _ = fmt.Fprintln(stderr, "usage: opentally-bridge restore --file <path> --key <recovery-key> --dest <dir>")
		return 2
	}

	res, err := backup.RestoreFromFile(ctx, backup.RestoreOptions{
		OTBAKPath:                *filePath,
		RecoveryKey:              *key,
		ExpectedCiphertextSHA256: *expectedSHA,
		DestRoot:                 *destRoot,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "restore failed: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
	return 0
}

// OnceCycleSummary reports everything executed in one headless --cli --once or daemon poll pass.
type OnceCycleSummary struct {
	HeartbeatSent            bool                      `json:"heartbeat_sent"`
	BackupRequested          bool                      `json:"backup_requested,omitempty"`
	BackupRequestedCompanies []string                  `json:"backup_requested_companies,omitempty"`
	SyncResults              []syncer.CycleResult      `json:"sync_results"`
	OutboxResults            []outbox.ExecutionSummary `json:"outbox_results,omitempty"`
	BackupResults            []*backup.RunResult       `json:"backup_results,omitempty"`
	TallyVersion             string                    `json:"tally_version,omitempty"`
	TallyEdition             string                    `json:"tally_edition,omitempty"`
}

const defaultBackupRetryCooldown = 5 * time.Minute

type bridgeApp struct {
	mu                  sync.RWMutex
	cfgPath             string
	dataDir             string
	cfg                 config.AgentConfig
	credStore           *config.ProtectedFileStore
	store               *store.Store
	allowVSS            bool
	wakeCh              chan struct{}
	localUISrv          *localui.Server
	backupMu            sync.Mutex
	backupFailedAt      map[string]time.Time
	backupRetryCooldown time.Duration
}

func openBridgeApp(ctx context.Context, cfgPath, dataDir string, allowVSS bool) (*bridgeApp, error) {
	resolvedDataDir := strings.TrimSpace(dataDir)
	if resolvedDataDir == "" {
		resolvedDataDir = defaultAppDataDir()
	}
	resolvedCfgPath := strings.TrimSpace(cfgPath)
	if resolvedCfgPath == "" {
		resolvedCfgPath = filepath.Join(resolvedDataDir, "config.json")
	}

	cfg, err := config.LoadConfig(resolvedCfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			cfg = config.DefaultAgentConfig()
			cfg.DataDir = resolvedDataDir
		} else {
			return nil, fmt.Errorf("load config %s: %w", resolvedCfgPath, err)
		}
	}
	if cfg.DataDir != "" && strings.TrimSpace(dataDir) == "" {
		resolvedDataDir = cfg.DataDir
	} else {
		cfg.DataDir = resolvedDataDir
	}

	if err := os.MkdirAll(resolvedDataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir %s: %w", resolvedDataDir, err)
	}

	st, err := store.Open(ctx, filepath.Join(resolvedDataDir, "opentally.db"))
	if err != nil {
		return nil, fmt.Errorf("open sqlite store: %w", err)
	}

	app := &bridgeApp{
		cfgPath:             resolvedCfgPath,
		dataDir:             resolvedDataDir,
		cfg:                 cfg,
		credStore:           config.NewProtectedFileStore(filepath.Join(resolvedDataDir, "credentials.bin")),
		store:               st,
		allowVSS:            allowVSS,
		wakeCh:              make(chan struct{}, 1),
		backupFailedAt:      make(map[string]time.Time),
		backupRetryCooldown: defaultBackupRetryCooldown,
	}

	uiSrv, err := localui.NewServer(localui.Dependencies{
		Port:             cfg.LocalUIPort,
		Store:            st,
		GetConfig:        app.Config,
		SaveConfig:       app.SaveConfig,
		GetCredentials:   app.credStore.Load,
		SaveCredentials:  app.credStore.Save,
		TallyClient:      app.newTallyClient,
		CloudClient:      func() *cloud.Client { cc, _ := app.newCloudClient(); return cc },
		PairAction:       app.Pair,
		TriggerSync:      func(c context.Context) (any, error) { return app.RunOnceCycle(c, false, false) },
		TriggerReconcile: app.RunReconcileAll,
		TriggerBackup: func(c context.Context, companyGUID, folderOverride, recoveryKey string) (*backup.RunResult, error) {
			return app.RunBackup(c, companyGUID, folderOverride, recoveryKey, "", false)
		},
	})
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	app.localUISrv = uiSrv
	return app, nil
}

func (a *bridgeApp) Close() {
	if a.store != nil {
		_ = a.store.Close()
	}
}

func (a *bridgeApp) Config() config.AgentConfig {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.cfg
}

func (a *bridgeApp) SaveConfig(cfg config.AgentConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := config.SaveConfig(a.cfgPath, cfg); err != nil {
		return err
	}
	a.mu.Lock()
	a.cfg = cfg
	a.mu.Unlock()
	a.Wake()
	return nil
}

// Wake signals the daemon polling loop immediately (e.g. on WM_POWERBROADCAST resume or UI click).
func (a *bridgeApp) Wake() {
	select {
	case a.wakeCh <- struct{}{}:
	default:
	}
}

func (a *bridgeApp) newTallyClient() *tally.Client {
	cfg := a.Config()
	gateCfg := tally.DefaultGateConfig()
	gateCfg.MinSpacing = time.Duration(cfg.MinRequestSpacingMs) * time.Millisecond
	tcCfg := tally.DefaultClientConfig()
	tcCfg.Host = cfg.TallyHost
	tcCfg.Port = cfg.TallyPort
	tcCfg.Gate = tally.NewTallyGate(gateCfg)
	return tally.NewClient(tcCfg)
}

func (a *bridgeApp) newCloudClient() (*cloud.Client, error) {
	cfg := a.Config()
	if strings.TrimSpace(cfg.ServerURL) == "" {
		return nil, errors.New("cloud server_url not configured (run pair first)")
	}
	creds, err := a.credStore.Load()
	if err != nil && !errors.Is(err, config.ErrCredentialsNotFound) {
		return nil, err
	}
	return cloud.NewClient(cloud.ClientConfig{
		ServerURL:    cfg.ServerURL,
		AgentVersion: config.AgentVersion,
		Credentials:  creds,
		CredStore:    a.credStore,
	})
}

func (a *bridgeApp) Pair(ctx context.Context, serverURL, code, agentName string) (*cloud.PairResponse, error) {
	cfg := a.Config()
	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if strings.TrimSpace(agentName) != "" {
		cfg.AgentName = strings.TrimSpace(agentName)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	cc, err := cloud.NewClient(cloud.ClientConfig{
		ServerURL:    cfg.ServerURL,
		AgentVersion: config.AgentVersion,
		CredStore:    a.credStore,
	})
	if err != nil {
		return nil, err
	}
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = cfg.AgentName
	}
	resp, err := cc.Pair(ctx, cloud.PairRequest{
		PairingCode:  strings.ToUpper(strings.TrimSpace(code)),
		Name:         cfg.AgentName,
		MachineName:  hostname,
		OSVersion:    runtime.GOOS + "/" + runtime.GOARCH,
		AgentVersion: config.AgentVersion,
	})
	if err != nil {
		return nil, err
	}
	cfg.AgentID = resp.AgentID
	if err := a.SaveConfig(cfg); err != nil {
		return resp, err
	}
	_ = a.store.AppendDiagnostic(ctx, "info", "pair", "PAIR_SUCCESS",
		fmt.Sprintf("paired agent_id=%d", resp.AgentID), nil)
	return resp, nil
}

// RunOnceCycle executes one full cycle: probe -> heartbeat -> sync -> outbox -> optional backup.
func (a *bridgeApp) RunOnceCycle(ctx context.Context, includeReports, forceBackup bool) (*OnceCycleSummary, error) {
	return a.runCycle(ctx, includeReports, forceBackup, false)
}

func (a *bridgeApp) runCycle(ctx context.Context, includeReports, forceBackup, deferRequestedBackups bool) (*OnceCycleSummary, error) {
	cc, err := a.newCloudClient()
	if err != nil {
		return nil, err
	}
	tc := a.newTallyClient()
	cfg := a.Config()

	env, err := tc.StartupProbe(ctx)
	if err != nil {
		return nil, fmt.Errorf("tally startup probe: %w", err)
	}

	rawCo, err := tc.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyDiscovery())
	if err != nil {
		return nil, fmt.Errorf("company discovery: %w", err)
	}
	companies, err := parsers.ParseCompanies(rawCo)
	if err != nil {
		return nil, err
	}

	hbCompanies := make([]cloud.HeartbeatCompanySummary, 0, len(companies))
	for _, co := range companies {
		hbCompanies = append(hbCompanies, cloud.HeartbeatCompanySummary{
			CompanyGUID:   co.GUID,
			CompanyNumber: co.CompanyNumber,
			BooksFrom:     co.BooksFrom,
			AltMstID:      co.AltMstID,
			AltVchID:      co.AltVchID,
		})
	}
	hostname, _ := os.Hostname()
	hbResp, err := cc.Heartbeat(ctx, cloud.HeartbeatRequest{
		MachineName:       hostname,
		OSVersion:         runtime.GOOS + "/" + runtime.GOARCH,
		AgentVersion:      config.AgentVersion,
		TallyAppName:      env.AppName,
		TallyVersion:      env.AppVersion,
		TallyEdition:      env.Edition,
		IsEducationalMode: env.IsEducationalMode,
		LoadedCompanies:   hbCompanies,
	})
	if err != nil {
		return nil, fmt.Errorf("cloud heartbeat: %w", err)
	}

	syn := syncer.New(tc, cc, a.store, syncer.Config{
		MaxChunkRows:        cfg.MaxChunkRows,
		GentleBackfillPause: time.Duration(cfg.GentleBackfillPauseMs) * time.Millisecond,
	})
	syn.SetSchemaProfile(env.SchemaProfile)

	summary := &OnceCycleSummary{
		HeartbeatSent:   true,
		BackupRequested: hbResp.BackupRequested,
		TallyVersion:    env.AppVersion,
		TallyEdition:    env.Edition,
	}

	doReports := includeReports || hbResp.ReportRefreshRequested
	for _, co := range companies {
		res, err := syn.SyncCompanyCycle(ctx, co, doReports)
		if err != nil {
			return summary, fmt.Errorf("sync company %s: %w", co.CompanyNumber, err)
		}
		summary.SyncResults = append(summary.SyncResults, res)

		st, stErr := a.store.GetCompanyState(ctx, co.IdentityHash)
		if stErr == nil {
			exec := outbox.NewExecutor(tc, cc, a.store)
			obSummaries, obErr := exec.ProcessPending(ctx, env, st, 20)
			if obErr != nil {
				return summary, fmt.Errorf("outbox company %s: %w", co.CompanyNumber, obErr)
			}
			summary.OutboxResults = append(summary.OutboxResults, obSummaries...)
		}

		if shouldRunBackupForCompany(forceBackup, hbResp, co) {
			summary.BackupRequested = true
			summary.BackupRequestedCompanies = append(summary.BackupRequestedCompanies, co.GUID)
			if !deferRequestedBackups {
				bkRes, bkErr := a.RunBackup(ctx, co.GUID, "", "", "", false)
				if bkErr != nil {
					return summary, fmt.Errorf("backup company %s: %w", co.CompanyNumber, bkErr)
				}
				summary.BackupResults = append(summary.BackupResults, bkRes)
			}
		}
	}

	return summary, nil
}

func shouldRunBackupForCompany(forceBackup bool, hbResp *cloud.HeartbeatResponse, co parsers.CompanyInfo) bool {
	if forceBackup {
		return true
	}
	if hbResp == nil {
		return false
	}
	hasPerCompanyRequest := false
	for _, hc := range hbResp.Companies {
		if hc.BackupRequested {
			hasPerCompanyRequest = true
			if matchesHeartbeatCompany(hc, co) {
				return true
			}
		}
	}
	if hasPerCompanyRequest {
		return false
	}
	return hbResp.BackupRequested
}

func matchesHeartbeatCompany(hc cloud.CloudCompanyState, co parsers.CompanyInfo) bool {
	if hc.IdentityHash != "" && co.IdentityHash != "" && strings.EqualFold(hc.IdentityHash, co.IdentityHash) {
		return true
	}
	if hc.CompanyGUID != "" && co.GUID != "" && strings.EqualFold(hc.CompanyGUID, co.GUID) {
		return true
	}
	if hc.CompanyNumber != "" && co.CompanyNumber != "" && strings.EqualFold(hc.CompanyNumber, co.CompanyNumber) {
		return true
	}
	return false
}

func (a *bridgeApp) RunReconcileAll(ctx context.Context) (any, error) {
	cc, err := a.newCloudClient()
	if err != nil {
		return nil, err
	}
	tc := a.newTallyClient()
	env, err := tc.StartupProbe(ctx)
	if err != nil {
		return nil, err
	}
	rawCo, err := tc.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyDiscovery())
	if err != nil {
		return nil, err
	}
	companies, err := parsers.ParseCompanies(rawCo)
	if err != nil {
		return nil, err
	}

	syn := syncer.New(tc, cc, a.store, syncer.Config{MaxChunkRows: a.Config().MaxChunkRows})
	syn.SetSchemaProfile(env.SchemaProfile)

	type recOut struct {
		CompanyNumber string `json:"company_number"`
		Deleted       int    `json:"deleted"`
		NumberShifts  int    `json:"number_shifts"`
	}
	var results []recOut
	for _, co := range companies {
		st, err := a.store.GetCompanyState(ctx, co.IdentityHash)
		if err != nil {
			continue
		}
		from, err := tally.ParseTallyDate(co.StartingFrom)
		if err != nil {
			from = tally.TallyDate("20000101")
		}
		to, err := tally.ParseTallyDate(co.EndingAt)
		if err != nil {
			to = tally.TallyDate("20991231")
		}
		del, shifts, err := syn.ReconcileCompany(ctx, st, co, from, to.AddDays(30), true)
		if err != nil {
			return results, err
		}
		results = append(results, recOut{CompanyNumber: co.CompanyNumber, Deleted: del, NumberShifts: shifts})
	}
	return results, nil
}

func (a *bridgeApp) RunBackup(
	ctx context.Context,
	companyGUID, folderOverride, recoveryKey, localOut string,
	skipUpload bool,
) (*backup.RunResult, error) {
	cfg := a.Config()
	key := strings.TrimSpace(recoveryKey)
	if key == "" {
		var err error
		key, err = a.ensureRecoveryKey()
		if err != nil {
			return nil, err
		}
	}

	var st store.CompanyState
	if companyGUID != "" {
		if found, err := a.store.GetCompanyStateByGUID(ctx, companyGUID); err == nil {
			st = found
		}
	} else if list, err := a.store.ListCompanyStates(ctx); err == nil && len(list) > 0 {
		st = list[0]
	}

	override := strings.TrimSpace(folderOverride)
	if override == "" && st.FolderOverride != "" {
		override = st.FolderOverride
	}
	if override == "" && cfg.CompanyFolderOverrides != nil {
		if v, ok := cfg.CompanyFolderOverrides[st.IdentityHash]; ok && v != "" {
			override = v
		} else if v, ok := cfg.CompanyFolderOverrides[companyGUID]; ok && v != "" {
			override = v
		} else if v, ok := cfg.CompanyFolderOverrides["default"]; ok && v != "" {
			override = v
		}
	}

	tc := a.newTallyClient()
	var tallyVersion, tallyDirectory string
	if env, err := tc.StartupProbe(ctx); err == nil && env != nil {
		tallyVersion = strings.TrimSpace(strings.TrimSpace(env.AppName) + " " + strings.TrimSpace(env.AppVersion))
		if rawCo, coErr := tc.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyDiscovery()); coErr == nil {
			if companies, pErr := parsers.ParseCompanies(rawCo); pErr == nil {
				for _, co := range companies {
					if (companyGUID != "" && strings.EqualFold(co.GUID, companyGUID)) ||
						(st.CompanyNumber != "" && strings.EqualFold(co.CompanyNumber, st.CompanyNumber)) ||
						(companyGUID == "" && st.CompanyNumber == "") {
						if co.Directory != "" {
							tallyDirectory = co.Directory
						}
						if st.CompanyNumber == "" {
							st.CompanyNumber = co.CompanyNumber
						}
						if st.CompanyName == "" {
							st.CompanyName = co.Name
						}
						if st.CompanyGUID == "" {
							st.CompanyGUID = co.GUID
						}
						break
					}
				}
			}
		}
	}

	var cc backup.CloudBackupClient
	if !skipUpload {
		client, err := a.newCloudClient()
		if err != nil {
			return nil, err
		}
		cc = client
	}

	eng := backup.NewEngine(tc, cc, a.store)
	return eng.RunBackup(ctx, backup.RunRequest{
		CompanyGUID:        firstNonEmpty(companyGUID, st.CompanyGUID),
		CompanyNumber:      st.CompanyNumber,
		CompanyName:        st.CompanyName,
		IdentityHash:       st.IdentityHash,
		TallyCompanyID:     st.TallyCompanyID,
		TallyVersion:       tallyVersion,
		UserFolderOverride: override,
		TallyDirectory:     tallyDirectory,
		RecoveryKey:        key,
		StagingRoot:        filepath.Join(a.dataDir, "staging"),
		AllowVSS:           a.allowVSS,
		MaxBytes:           cfg.MaxBackupBytes,
		SkipUpload:         skipUpload,
		LocalOutputPath:    localOut,
	})
}

func (a *bridgeApp) ensureRecoveryKey() (string, error) {
	creds, err := a.credStore.Load()
	if err != nil && !errors.Is(err, config.ErrCredentialsNotFound) {
		return "", err
	}
	if creds.RecoveryKey != "" {
		return creds.RecoveryKey, nil
	}
	rk, err := backup.GenerateRecoveryKey()
	if err != nil {
		return "", err
	}
	creds.RecoveryKey = rk
	creds.RecoveryKeyFingerprint = backup.ComputeKeyFingerprint(rk)
	if err := a.credStore.Save(creds); err != nil {
		return "", err
	}
	return rk, nil
}

// RunDaemon starts the guarded Local UI on 127.0.0.1:19450, the background sync/outbox loop,
// and optionally the pure-Go Win32 system tray with WM_POWERBROADCAST wake hook.
func (a *bridgeApp) RunDaemon(ctx context.Context, withTray bool) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = a.localUISrv.Start(runCtx)
	}()

	var ctrl tray.Controller
	if withTray {
		ctrl = tray.New(tray.Status{
			State:      "online",
			Tooltip:    "OpenTally Bridge",
			LocalUIURL: a.localUISrv.URL(),
		}, tray.Callbacks{
			OnOpenUI:      func() { _ = tray.OpenBrowser(a.localUISrv.URL()) },
			OnSyncNow:     a.Wake,
			OnBackupNow:   func() { _, _ = a.RunBackup(runCtx, "", "", "", "", false) },
			OnPowerResume: a.Wake,
			OnQuit:        cancel,
		})
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		a.pollLoop(runCtx, ctrl)
	}()

	var trayErr error
	if ctrl != nil {
		trayErr = ctrl.Run(runCtx)
		cancel()
	} else {
		<-runCtx.Done()
	}

	wg.Wait()
	return trayErr
}

func (a *bridgeApp) pollLoop(ctx context.Context, ctrl tray.Controller) {
	// Initial startup tick.
	delay := a.runPollTick(ctx, ctrl)

	for {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-a.wakeCh:
			timer.Stop()
			delay = a.runPollTick(ctx, ctrl)
		case <-timer.C:
			delay = a.runPollTick(ctx, ctrl)
		}
	}
}

func (a *bridgeApp) runPollTick(ctx context.Context, ctrl tray.Controller) time.Duration {
	if ctrl != nil {
		ctrl.UpdateStatus(tray.Status{State: "syncing", Tooltip: "OpenTally Bridge — Syncing...", LocalUIURL: a.localUISrv.URL()})
	}
	summary, err := a.runCycle(ctx, false, false, true)
	if err == nil && summary != nil && (summary.BackupRequested || len(summary.BackupRequestedCompanies) > 0) {
		a.runScheduledBackups(ctx, ctrl, summary)
	}
	if ctrl != nil {
		if err != nil {
			ctrl.UpdateStatus(tray.Status{State: "offline", Tooltip: "OpenTally Bridge — Waiting for Tally/Cloud", LocalUIURL: a.localUISrv.URL()})
		} else {
			ctrl.UpdateStatus(tray.Status{State: "online", Tooltip: "OpenTally Bridge — Connected & Synced", LocalUIURL: a.localUISrv.URL()})
		}
	}
	return nextPollDelay(a.Config().PollIntervalSeconds, summary)
}

func (a *bridgeApp) runScheduledBackups(ctx context.Context, ctrl tray.Controller, summary *OnceCycleSummary) {
	targets := summary.BackupRequestedCompanies
	if len(targets) == 0 && summary.BackupRequested {
		targets = []string{""}
	}
	for _, companyGUID := range targets {
		if ctx.Err() != nil {
			return
		}
		if a.isBackupOnCooldown(companyGUID) {
			continue
		}
		if ctrl != nil {
			ctrl.UpdateStatus(tray.Status{
				State:      "syncing",
				Tooltip:    "OpenTally Bridge — Running scheduled cloud backup...",
				LocalUIURL: a.localUISrv.URL(),
			})
		}
		_ = a.store.AppendDiagnostic(ctx, "info", "backup", "AUTO_BACKUP_STARTED",
			fmt.Sprintf("heartbeat BackupRequested triggered automated backup (company_guid=%s)", companyGUID), nil)

		bkRes, bkErr := a.RunBackup(ctx, companyGUID, "", "", "", false)
		if bkErr != nil {
			a.markBackupFailed(companyGUID)
			_ = a.store.AppendDiagnostic(ctx, "error", "backup", "AUTO_BACKUP_FAILED",
				fmt.Sprintf("automated backup failed (company_guid=%s): %v", companyGUID, bkErr), nil)
			continue
		}
		a.clearBackupCooldown(companyGUID)
		summary.BackupResults = append(summary.BackupResults, bkRes)
		_ = a.store.AppendDiagnostic(ctx, "info", "backup", "AUTO_BACKUP_COMPLETED",
			fmt.Sprintf("automated backup verified (company_guid=%s, backup_uuid=%s)", companyGUID, bkRes.BackupUUID), nil)
	}
}

func (a *bridgeApp) isBackupOnCooldown(companyGUID string) bool {
	a.backupMu.Lock()
	defer a.backupMu.Unlock()
	if a.backupRetryCooldown <= 0 {
		return false
	}
	failedAt, ok := a.backupFailedAt[companyGUID]
	if !ok {
		return false
	}
	return time.Since(failedAt) < a.backupRetryCooldown
}

func (a *bridgeApp) markBackupFailed(companyGUID string) {
	a.backupMu.Lock()
	defer a.backupMu.Unlock()
	if a.backupFailedAt == nil {
		a.backupFailedAt = make(map[string]time.Time)
	}
	a.backupFailedAt[companyGUID] = time.Now()
}

func (a *bridgeApp) clearBackupCooldown(companyGUID string) {
	a.backupMu.Lock()
	defer a.backupMu.Unlock()
	delete(a.backupFailedAt, companyGUID)
}

func nextPollDelay(pollIntervalSeconds int, summary *OnceCycleSummary) time.Duration {
	interval := time.Duration(pollIntervalSeconds) * time.Second
	if interval < 5*time.Second {
		interval = 20 * time.Second
	}
	if summary == nil {
		return interval
	}
	var shortest time.Duration
	for _, r := range summary.SyncResults {
		if !r.NeedsFollowUp {
			continue
		}
		d := r.FollowUpAfter
		if d <= 0 {
			d = syncer.DefaultFollowUpDelay
		}
		if shortest == 0 || d < shortest {
			shortest = d
		}
	}
	if shortest > 0 && shortest < interval {
		return shortest
	}
	return interval
}

func defaultAppDataDir() string {
	if runtime.GOOS == "windows" {
		if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
			return filepath.Join(local, "OpenTallyBridge")
		}
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "opentally-bridge")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".opentally-bridge"
	}
	return filepath.Join(home, ".config", "opentally-bridge")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
