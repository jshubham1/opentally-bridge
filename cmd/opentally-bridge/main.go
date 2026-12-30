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

const (
	serviceName               = "OpenTallyBridge"
	defaultBackupRetryCooldown = 5 * time.Minute
	startupEnvCacheTTL        = 15 * time.Minute
)

var (
	acquireSingletonFunc = tray.AcquireSingleInstance
	openBrowserFunc      = tray.OpenBrowser
)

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

	isSvc, _ := tray.IsWindowsService()
	isServiceMode := *runService || isSvc

	// Enforce Windows single-instance mutex in interactive daemon/tray mode so duplicate
	// opentally-bridge.exe launches cannot double-poll Tally.
	if !*runCLI && !*runOnce && !isServiceMode {
		lock, lockErr := acquireSingletonFunc(tray.SingletonMutexName)
		if errors.Is(lockErr, tray.ErrAlreadyRunning) {
			port := resolveLocalUIPort(*cfgPathFlag, *dataDirFlag)
			_ = openBrowserFunc(fmt.Sprintf("http://127.0.0.1:%d", port))
			return 0
		}
		if lock != nil {
			defer func() { _ = lock.Release() }()
		}
	} else if isServiceMode {
		if svcLock, svcErr := acquireSingletonFunc(tray.ServiceSingletonMutexName); svcErr == nil && svcLock != nil {
			defer func() { _ = svcLock.Release() }()
		}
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

	if isServiceMode {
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

func resolveLocalUIPort(cfgPath, dataDir string) int {
	resolvedDataDir := strings.TrimSpace(dataDir)
	if resolvedDataDir == "" {
		resolvedDataDir = defaultAppDataDir()
	}
	resolvedCfgPath := strings.TrimSpace(cfgPath)
	if resolvedCfgPath == "" {
		resolvedCfgPath = filepath.Join(resolvedDataDir, "config.json")
	}
	cfg, err := config.LoadConfig(resolvedCfgPath)
	if err == nil && cfg.LocalUIPort > 0 {
		return cfg.LocalUIPort
	}
	return config.DefaultLocalUIPort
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
	BootGraceWait            time.Duration             `json:"-"`
}

type portState struct {
	wasOnline         bool
	firstSeenOnlineAt time.Time
	cachedEnv         *tally.Environment
	envCachedAt       time.Time
}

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

	tallyMu      sync.Mutex
	tallyClients map[string]*tally.Client
	tallySpacing int

	portMu     sync.Mutex
	portStates map[string]*portState

	pauseMu     sync.RWMutex
	pausedUntil time.Time

	trayMu   sync.Mutex
	trayCtrl tray.Controller

	sessionReg *syncer.SessionRegistry
	nowFn      func() time.Time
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
		tallyClients:        make(map[string]*tally.Client),
		tallySpacing:        cfg.MinRequestSpacingMs,
		portStates:          make(map[string]*portState),
		sessionReg:          syncer.NewSessionRegistry(),
		nowFn:               time.Now,
	}

	uiSrv, err := localui.NewServer(localui.Dependencies{
		Port:               cfg.LocalUIPort,
		Store:              st,
		GetConfig:          app.Config,
		SaveConfig:         app.SaveConfig,
		GetCredentials:     app.credStore.Load,
		SaveCredentials:    app.credStore.Save,
		TallyClient:        app.primaryTallyClient,
		TallyClientForPort: app.getTallyClient,
		CloudClient:        func() *cloud.Client { cc, _ := app.newCloudClient(); return cc },
		PairAction:         app.Pair,
		TriggerSync:        func(c context.Context) (any, error) { return app.RunOnceCycle(c, false, false) },
		TriggerReconcile:   app.RunReconcileAll,
		TriggerBackup: func(c context.Context, companyGUID, folderOverride, recoveryKey string) (*backup.RunResult, error) {
			return app.RunBackup(c, companyGUID, folderOverride, recoveryKey, "", false)
		},
		PauseSync:   app.PauseFor,
		ResumeSync:  app.ResumeSync,
		PausedUntil: app.PausedUntil,
	})
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	app.localUISrv = uiSrv
	return app, nil
}

func (a *bridgeApp) now() time.Time {
	if a.nowFn != nil {
		return a.nowFn()
	}
	return time.Now()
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
	prev := a.cfg
	a.cfg = cfg
	a.mu.Unlock()

	if prev.ServerURL != cfg.ServerURL && a.sessionReg != nil {
		a.sessionReg.Reset()
	}
	a.reconcileTallyClients(prev, cfg)
	a.Wake()
	return nil
}

func (a *bridgeApp) reconcileTallyClients(prev, next config.AgentConfig) {
	spacingChanged := prev.MinRequestSpacingMs != next.MinRequestSpacingMs
	nextInstances := next.EffectiveTallyInstances()
	allowed := make(map[string]struct{}, len(nextInstances))
	for _, inst := range nextInstances {
		allowed[instanceKey(inst.Host, inst.Port)] = struct{}{}
	}

	a.tallyMu.Lock()
	if spacingChanged || a.tallyClients == nil {
		a.tallyClients = make(map[string]*tally.Client)
		a.tallySpacing = next.MinRequestSpacingMs
	} else {
		for k := range a.tallyClients {
			if _, keep := allowed[k]; !keep {
				delete(a.tallyClients, k)
			}
		}
	}
	a.tallyMu.Unlock()

	a.portMu.Lock()
	for k := range a.portStates {
		if _, keep := allowed[k]; !keep {
			delete(a.portStates, k)
		}
	}
	a.portMu.Unlock()
}

// Wake signals the daemon polling loop immediately (e.g. on WM_POWERBROADCAST resume or UI click).
func (a *bridgeApp) Wake() {
	select {
	case a.wakeCh <- struct{}{}:
	default:
	}
}

// PauseFor suspends daemon Tally polling for d (default 1 hour) and updates the tray tooltip immediately.
func (a *bridgeApp) PauseFor(d time.Duration) time.Time {
	if d <= 0 {
		d = time.Hour
	}
	until := a.now().Add(d)
	a.pauseMu.Lock()
	a.pausedUntil = until
	a.pauseMu.Unlock()

	a.updateTrayStatus(tray.Status{
		State:       "paused",
		Paused:      true,
		PausedUntil: until,
		Tooltip:     fmt.Sprintf("OpenTally Bridge — Paused until %s", until.Local().Format("15:04")),
		LocalUIURL:  a.localUIURL(),
	})
	return until
}

// ResumeSync clears any active pause window and immediately wakes the daemon poll loop.
func (a *bridgeApp) ResumeSync() {
	a.pauseMu.Lock()
	a.pausedUntil = time.Time{}
	a.pauseMu.Unlock()

	a.updateTrayStatus(tray.Status{
		State:      "online",
		Paused:     false,
		Tooltip:    "OpenTally Bridge — Resuming sync...",
		LocalUIURL: a.localUIURL(),
	})
	a.Wake()
}

// PausedUntil returns the active pause deadline, or zero time when not paused (or expired).
func (a *bridgeApp) PausedUntil() time.Time {
	a.pauseMu.RLock()
	until := a.pausedUntil
	a.pauseMu.RUnlock()
	if until.IsZero() || !a.now().Before(until) {
		return time.Time{}
	}
	return until
}

// IsPaused reports whether background polling is currently paused.
func (a *bridgeApp) IsPaused() bool {
	return !a.PausedUntil().IsZero()
}

func (a *bridgeApp) setTrayController(ctrl tray.Controller) {
	a.trayMu.Lock()
	a.trayCtrl = ctrl
	a.trayMu.Unlock()
}

func (a *bridgeApp) updateTrayStatus(st tray.Status) {
	a.trayMu.Lock()
	ctrl := a.trayCtrl
	a.trayMu.Unlock()
	if ctrl != nil {
		ctrl.UpdateStatus(st)
	}
}

func (a *bridgeApp) localUIURL() string {
	if a.localUISrv != nil {
		return a.localUISrv.URL()
	}
	return fmt.Sprintf("http://127.0.0.1:%d", a.Config().LocalUIPort)
}

func instanceKey(host string, port int) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		h = config.DefaultTallyHost
	}
	return fmt.Sprintf("%s:%d", h, port)
}

// getTallyClient returns the shared, persistent tally.Client (and single-flight TallyGate) for host:port.
func (a *bridgeApp) getTallyClient(host string, port int) *tally.Client {
	cfg := a.Config()
	h := strings.TrimSpace(host)
	if h == "" {
		h = cfg.TallyHost
		if h == "" {
			h = config.DefaultTallyHost
		}
	}
	if port <= 0 {
		port = cfg.TallyPort
		if port <= 0 {
			port = config.DefaultTallyPort
		}
	}
	key := instanceKey(h, port)
	spacing := cfg.MinRequestSpacingMs

	a.tallyMu.Lock()
	defer a.tallyMu.Unlock()

	if a.tallyClients == nil || a.tallySpacing != spacing {
		a.tallyClients = make(map[string]*tally.Client)
		a.tallySpacing = spacing
	}
	if tc, ok := a.tallyClients[key]; ok {
		return tc
	}

	gateCfg := tally.DefaultGateConfig()
	gateCfg.MinSpacing = time.Duration(spacing) * time.Millisecond
	tcCfg := tally.DefaultClientConfig()
	tcCfg.Host = h
	tcCfg.Port = port
	tcCfg.Gate = tally.NewTallyGate(gateCfg)
	tc := tally.NewClient(tcCfg)
	a.tallyClients[key] = tc
	return tc
}

func (a *bridgeApp) primaryTallyClient() *tally.Client {
	cfg := a.Config()
	instances := cfg.EffectiveTallyInstances()
	if len(instances) > 0 {
		return a.getTallyClient(instances[0].Host, instances[0].Port)
	}
	return a.getTallyClient(cfg.TallyHost, cfg.TallyPort)
}

func (a *bridgeApp) tallyClientForPort(port int) *tally.Client {
	if port <= 0 {
		return a.primaryTallyClient()
	}
	cfg := a.Config()
	for _, inst := range cfg.EffectiveTallyInstances() {
		if inst.Port == port {
			return a.getTallyClient(inst.Host, inst.Port)
		}
	}
	for _, inst := range cfg.TallyInstances {
		if inst.Port == port {
			return a.getTallyClient(inst.Host, inst.Port)
		}
	}
	return a.getTallyClient(cfg.TallyHost, port)
}

func (a *bridgeApp) tallyClientForCompanyState(st store.CompanyState, fallback *tally.Client) *tally.Client {
	if st.SourcePort > 0 {
		return a.tallyClientForPort(st.SourcePort)
	}
	if fallback != nil {
		return fallback
	}
	return a.primaryTallyClient()
}

func (a *bridgeApp) markPortOffline(key string) {
	a.portMu.Lock()
	if ps, ok := a.portStates[key]; ok {
		ps.wasOnline = false
		ps.firstSeenOnlineAt = time.Time{}
		ps.cachedEnv = nil
		ps.envCachedAt = time.Time{}
	}
	a.portMu.Unlock()
}

func isPortOfflineError(err error) bool {
	if err == nil {
		return false
	}
	return tally.IsTransportError(err) ||
		errors.Is(err, tally.ErrTallyNotRunning) ||
		errors.Is(err, tally.ErrTallyBusy) ||
		errors.Is(err, tally.ErrPortCollision) ||
		errors.Is(err, tally.ErrCircuitOpen)
}

// probeOrCacheInstance enforces the BootGraceSeconds delay on offline->online transitions
// (letting TallyPrime spawn at 100% native speed) and caches StartupProbe results per port
// for 15 minutes until a transport error or Tally shutdown invalidates the cache.
func (a *bridgeApp) probeOrCacheInstance(
	ctx context.Context,
	inst config.TallyInstanceConfig,
	tc *tally.Client,
	applyBootGrace bool,
) (*tally.Environment, time.Duration, error) {
	key := instanceKey(inst.Host, inst.Port)
	now := a.now()
	grace := time.Duration(a.Config().BootGraceSeconds) * time.Second

	a.portMu.Lock()
	ps, ok := a.portStates[key]
	if !ok {
		ps = &portState{}
		a.portStates[key] = ps
	}
	if ps.wasOnline && ps.cachedEnv != nil && now.Sub(ps.envCachedAt) < startupEnvCacheTTL {
		env := ps.cachedEnv
		a.portMu.Unlock()
		return env, 0, nil
	}
	if applyBootGrace && grace > 0 && ps.wasOnline && ps.cachedEnv == nil && !ps.firstSeenOnlineAt.IsZero() {
		elapsed := now.Sub(ps.firstSeenOnlineAt)
		if elapsed < grace {
			rem := grace - elapsed
			a.portMu.Unlock()
			return nil, rem, nil
		}
	}
	wasOnline := ps.wasOnline
	a.portMu.Unlock()

	if !wasOnline && applyBootGrace && grace > 0 {
		if _, err := tc.Ping(ctx); err != nil {
			if isPortOfflineError(err) {
				a.markPortOffline(key)
			}
			return nil, 0, err
		}
		seenAt := a.now()
		a.portMu.Lock()
		ps = a.portStates[key]
		if ps == nil {
			ps = &portState{}
			a.portStates[key] = ps
		}
		ps.wasOnline = true
		ps.firstSeenOnlineAt = seenAt
		ps.cachedEnv = nil
		ps.envCachedAt = time.Time{}
		a.portMu.Unlock()

		_ = a.store.AppendDiagnostic(ctx, "info", "tally", "BOOT_GRACE_WAIT",
			fmt.Sprintf("Tally online on %s (%s:%d); waiting %ds boot grace before first sync", inst.Label, inst.Host, inst.Port, int(grace.Seconds())), nil)
		return nil, grace, nil
	}

	env, err := tc.StartupProbe(ctx)
	if err != nil {
		if isPortOfflineError(err) {
			a.markPortOffline(key)
		}
		return nil, 0, err
	}

	cachedAt := a.now()
	a.portMu.Lock()
	ps = a.portStates[key]
	if ps == nil {
		ps = &portState{}
		a.portStates[key] = ps
	}
	ps.wasOnline = true
	if ps.firstSeenOnlineAt.IsZero() {
		ps.firstSeenOnlineAt = cachedAt
	}
	ps.cachedEnv = env
	ps.envCachedAt = cachedAt
	a.portMu.Unlock()

	return env, 0, nil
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
	if a.sessionReg != nil {
		a.sessionReg.Reset()
	}
	_ = a.store.AppendDiagnostic(ctx, "info", "pair", "PAIR_SUCCESS",
		fmt.Sprintf("paired agent_id=%d", resp.AgentID), nil)
	return resp, nil
}

// RunOnceCycle executes one full cycle: probe -> heartbeat -> sync -> outbox -> optional backup
// without daemon boot-grace waiting.
func (a *bridgeApp) RunOnceCycle(ctx context.Context, includeReports, forceBackup bool) (*OnceCycleSummary, error) {
	return a.runCycle(ctx, includeReports, forceBackup, false, false)
}

type discoveredInstance struct {
	inst      config.TallyInstanceConfig
	tc        *tally.Client
	env       *tally.Environment
	companies []parsers.CompanyInfo
}

func (a *bridgeApp) runCycle(ctx context.Context, includeReports, forceBackup, deferRequestedBackups, daemonMode bool) (*OnceCycleSummary, error) {
	cc, err := a.newCloudClient()
	if err != nil {
		return nil, err
	}
	cfg := a.Config()
	instances := cfg.EffectiveTallyInstances()
	if len(instances) == 0 {
		return nil, errors.New("no enabled Tally instances configured")
	}

	var (
		reachable        []discoveredInstance
		instanceErrs     []error
		minGraceWait     time.Duration
		inBootGraceCount int
	)

	for _, inst := range instances {
		tc := a.getTallyClient(inst.Host, inst.Port)
		env, graceRem, probeErr := a.probeOrCacheInstance(ctx, inst, tc, daemonMode)
		if probeErr != nil {
			instanceErrs = append(instanceErrs, fmt.Errorf("%s (%s:%d): tally startup probe: %w", inst.Label, inst.Host, inst.Port, probeErr))
			continue
		}
		if graceRem > 0 {
			inBootGraceCount++
			if minGraceWait == 0 || graceRem < minGraceWait {
				minGraceWait = graceRem
			}
			continue
		}

		rawCo, coErr := tc.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyDiscovery())
		if coErr != nil {
			if isPortOfflineError(coErr) {
				a.markPortOffline(instanceKey(inst.Host, inst.Port))
			}
			instanceErrs = append(instanceErrs, fmt.Errorf("%s (%s:%d): company discovery: %w", inst.Label, inst.Host, inst.Port, coErr))
			continue
		}
		companies, parseErr := parsers.ParseCompanies(rawCo)
		if parseErr != nil {
			instanceErrs = append(instanceErrs, fmt.Errorf("%s (%s:%d): %w", inst.Label, inst.Host, inst.Port, parseErr))
			continue
		}

		reachable = append(reachable, discoveredInstance{
			inst:      inst,
			tc:        tc,
			env:       env,
			companies: companies,
		})
	}

	if len(reachable) == 0 {
		if inBootGraceCount > 0 {
			return &OnceCycleSummary{BootGraceWait: minGraceWait}, nil
		}
		return nil, errors.Join(instanceErrs...)
	}

	hbCompanies := make([]cloud.HeartbeatCompanySummary, 0)
	primaryEnv := reachable[0].env
	for _, ri := range reachable {
		for _, co := range ri.companies {
			if cfg.IsCompanyExcluded(co.IdentityHash, co.GUID) {
				continue
			}
			hbCompanies = append(hbCompanies, cloud.HeartbeatCompanySummary{
				CompanyGUID:   co.GUID,
				CompanyNumber: co.CompanyNumber,
				BooksFrom:     co.BooksFrom,
				AltMstID:      co.AltMstID,
				AltVchID:      co.AltVchID,
				SourcePort:    ri.inst.Port,
				SourceLabel:   ri.inst.Label,
			})
		}
	}

	hostname, _ := os.Hostname()
	hbResp, err := cc.Heartbeat(ctx, cloud.HeartbeatRequest{
		MachineName:       hostname,
		OSVersion:         runtime.GOOS + "/" + runtime.GOARCH,
		AgentVersion:      config.AgentVersion,
		TallyAppName:      primaryEnv.AppName,
		TallyVersion:      primaryEnv.AppVersion,
		TallyEdition:      primaryEnv.Edition,
		IsEducationalMode: primaryEnv.IsEducationalMode,
		LoadedCompanies:   hbCompanies,
	})
	if err != nil {
		return nil, fmt.Errorf("cloud heartbeat: %w", err)
	}

	summary := &OnceCycleSummary{
		HeartbeatSent:   true,
		BackupRequested: hbResp.BackupRequested,
		TallyVersion:    primaryEnv.AppVersion,
		TallyEdition:    primaryEnv.Edition,
		BootGraceWait:   minGraceWait,
	}

	doReports := includeReports || hbResp.ReportRefreshRequested
	forceReReg := hbResp.ForceSync
	succeededInstances := 0
	var syncErrs []error

	for _, ri := range reachable {
		syn := syncer.New(ri.tc, cc, a.store, syncer.Config{
			MaxChunkRows:        cfg.MaxChunkRows,
			GentleBackfillPause: time.Duration(cfg.GentleBackfillPauseMs) * time.Millisecond,
			Session:             a.sessionReg,
		})
		syn.SetSchemaProfile(ri.env.SchemaProfile)

		instFailed := false
		for _, co := range ri.companies {
			if cfg.IsCompanyExcluded(co.IdentityHash, co.GUID) {
				continue
			}
			res, syncErr := syn.SyncCompanyCycleWithOptions(ctx, co, syncer.CycleOptions{
				IncludeReports:  doReports,
				ForceReRegister: forceReReg,
				SourcePort:      ri.inst.Port,
				SourceLabel:     ri.inst.Label,
			})
			if syncErr != nil {
				if isPortOfflineError(syncErr) {
					a.markPortOffline(instanceKey(ri.inst.Host, ri.inst.Port))
				}
				errWrapped := fmt.Errorf("sync company %s (port %d): %w", co.CompanyNumber, ri.inst.Port, syncErr)
				if len(reachable) == 1 && len(instances) == 1 {
					return summary, errWrapped
				}
				syncErrs = append(syncErrs, errWrapped)
				instFailed = true
				break
			}
			summary.SyncResults = append(summary.SyncResults, res)

			st, stErr := a.store.GetCompanyState(ctx, co.IdentityHash)
			if stErr == nil {
				outboxTC := a.tallyClientForCompanyState(st, ri.tc)
				exec := outbox.NewExecutor(outboxTC, cc, a.store)
				obSummaries, obErr := exec.ProcessPending(ctx, ri.env, st, 20)
				if obErr != nil {
					if isPortOfflineError(obErr) {
						a.markPortOffline(instanceKey(ri.inst.Host, ri.inst.Port))
					}
					errWrapped := fmt.Errorf("outbox company %s (port %d): %w", co.CompanyNumber, ri.inst.Port, obErr)
					if len(reachable) == 1 && len(instances) == 1 {
						return summary, errWrapped
					}
					syncErrs = append(syncErrs, errWrapped)
					instFailed = true
					break
				}
				summary.OutboxResults = append(summary.OutboxResults, obSummaries...)
			}

			if shouldRunBackupForCompany(forceBackup, hbResp, co) {
				summary.BackupRequested = true
				summary.BackupRequestedCompanies = append(summary.BackupRequestedCompanies, co.GUID)
				if !deferRequestedBackups {
					bkRes, bkErr := a.RunBackup(ctx, co.GUID, "", "", "", false)
					if bkErr != nil {
						errWrapped := fmt.Errorf("backup company %s (port %d): %w", co.CompanyNumber, ri.inst.Port, bkErr)
						if len(reachable) == 1 && len(instances) == 1 {
							return summary, errWrapped
						}
						syncErrs = append(syncErrs, errWrapped)
						instFailed = true
						break
					}
					summary.BackupResults = append(summary.BackupResults, bkRes)
				}
			}
		}
		if !instFailed {
			succeededInstances++
		}
	}

	if succeededInstances == 0 && len(syncErrs) > 0 {
		return summary, errors.Join(syncErrs...)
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
	cfg := a.Config()
	instances := cfg.EffectiveTallyInstances()
	if len(instances) == 0 {
		return nil, errors.New("no enabled Tally instances configured")
	}

	type recOut struct {
		CompanyNumber string `json:"company_number"`
		SourcePort    int    `json:"source_port,omitempty"`
		Deleted       int    `json:"deleted"`
		NumberShifts  int    `json:"number_shifts"`
	}
	var results []recOut
	var errs []error
	succeeded := 0

	for _, inst := range instances {
		tc := a.getTallyClient(inst.Host, inst.Port)
		env, _, envErr := a.probeOrCacheInstance(ctx, inst, tc, false)
		if envErr != nil {
			errs = append(errs, fmt.Errorf("%s (%s:%d): %w", inst.Label, inst.Host, inst.Port, envErr))
			continue
		}
		rawCo, coErr := tc.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyDiscovery())
		if coErr != nil {
			if isPortOfflineError(coErr) {
				a.markPortOffline(instanceKey(inst.Host, inst.Port))
			}
			errs = append(errs, fmt.Errorf("%s (%s:%d): %w", inst.Label, inst.Host, inst.Port, coErr))
			continue
		}
		companies, parseErr := parsers.ParseCompanies(rawCo)
		if parseErr != nil {
			errs = append(errs, parseErr)
			continue
		}

		for _, co := range companies {
			if cfg.IsCompanyExcluded(co.IdentityHash, co.GUID) {
				continue
			}
			st, stErr := a.store.GetCompanyState(ctx, co.IdentityHash)
			if stErr != nil {
				continue
			}
			companyTC := a.tallyClientForCompanyState(st, tc)
			syn := syncer.New(companyTC, cc, a.store, syncer.Config{
				MaxChunkRows: cfg.MaxChunkRows,
				Session:      a.sessionReg,
			})
			syn.SetSchemaProfile(env.SchemaProfile)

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
				errs = append(errs, err)
				continue
			}
			results = append(results, recOut{
				CompanyNumber: co.CompanyNumber,
				SourcePort:    inst.Port,
				Deleted:       del,
				NumberShifts:  shifts,
			})
		}
		succeeded++
	}

	if succeeded == 0 && len(errs) > 0 {
		return results, errors.Join(errs...)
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

	// Route strictly to the exact Tally port hosting this company (never cross Pakka/Kaccha ports!).
	tc, tallyVersion, tallyDirectory := a.resolveBackupTallyClient(ctx, companyGUID, &st)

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

func (a *bridgeApp) resolveBackupTallyClient(ctx context.Context, companyGUID string, st *store.CompanyState) (*tally.Client, string, string) {
	inspect := func(tc *tally.Client) (matched bool, version, dir string) {
		env, err := tc.StartupProbe(ctx)
		if err != nil || env == nil {
			return false, "", ""
		}
		version = strings.TrimSpace(strings.TrimSpace(env.AppName) + " " + strings.TrimSpace(env.AppVersion))
		rawCo, coErr := tc.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyDiscovery())
		if coErr != nil {
			return false, version, ""
		}
		companies, pErr := parsers.ParseCompanies(rawCo)
		if pErr != nil {
			return false, version, ""
		}
		for _, co := range companies {
			if (companyGUID != "" && strings.EqualFold(co.GUID, companyGUID)) ||
				(st.CompanyNumber != "" && strings.EqualFold(co.CompanyNumber, st.CompanyNumber)) ||
				(companyGUID == "" && st.CompanyNumber == "") {
				if co.Directory != "" {
					dir = co.Directory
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
				return true, version, dir
			}
		}
		return false, version, ""
	}

	if st.SourcePort > 0 {
		tc := a.tallyClientForPort(st.SourcePort)
		_, version, dir := inspect(tc)
		return tc, version, dir
	}

	instances := a.Config().EffectiveTallyInstances()
	for _, inst := range instances {
		tc := a.getTallyClient(inst.Host, inst.Port)
		if matched, version, dir := inspect(tc); matched {
			st.SourcePort = inst.Port
			st.SourceLabel = inst.Label
			return tc, version, dir
		}
	}

	primary := a.primaryTallyClient()
	_, version, dir := inspect(primary)
	return primary, version, dir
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
			OnOpenUI:  func() { _ = openBrowserFunc(a.localUISrv.URL()) },
			OnSyncNow: a.Wake,
			OnTogglePause: func() {
				if a.IsPaused() {
					a.ResumeSync()
				} else {
					a.PauseFor(time.Hour)
				}
			},
			OnBackupNow:   func() { _, _ = a.RunBackup(runCtx, "", "", "", "", false) },
			OnPowerResume: a.Wake,
			OnQuit:        cancel,
		})
		a.setTrayController(ctrl)
		defer a.setTrayController(nil)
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
	if until := a.PausedUntil(); !until.IsZero() {
		if ctrl != nil {
			ctrl.UpdateStatus(tray.Status{
				State:       "paused",
				Paused:      true,
				PausedUntil: until,
				Tooltip:     fmt.Sprintf("OpenTally Bridge — Paused until %s", until.Local().Format("15:04")),
				LocalUIURL:  a.localUIURL(),
			})
		}
		rem := until.Sub(a.now())
		if rem <= 0 {
			return time.Second
		}
		interval := time.Duration(a.Config().PollIntervalSeconds) * time.Second
		if interval < 5*time.Second {
			interval = time.Duration(config.DefaultPollIntervalSeconds) * time.Second
		}
		if rem < interval {
			return rem
		}
		return interval
	}

	if ctrl != nil {
		ctrl.UpdateStatus(tray.Status{State: "syncing", Tooltip: "OpenTally Bridge — Syncing...", LocalUIURL: a.localUIURL()})
	}
	summary, err := a.runCycle(ctx, false, false, true, true)
	if err == nil && summary != nil && (summary.BackupRequested || len(summary.BackupRequestedCompanies) > 0) {
		a.runScheduledBackups(ctx, ctrl, summary)
	}
	if ctrl != nil {
		if err != nil {
			ctrl.UpdateStatus(tray.Status{State: "offline", Tooltip: "OpenTally Bridge — Waiting for Tally/Cloud", LocalUIURL: a.localUIURL()})
		} else if summary != nil && !summary.HeartbeatSent && summary.BootGraceWait > 0 {
			ctrl.UpdateStatus(tray.Status{
				State:      "online",
				Tooltip:    fmt.Sprintf("OpenTally Bridge — Tally starting (waiting %ds)...", int(summary.BootGraceWait.Seconds()+0.5)),
				LocalUIURL: a.localUIURL(),
			})
		} else {
			ctrl.UpdateStatus(tray.Status{State: "online", Tooltip: "OpenTally Bridge — Connected & Synced", LocalUIURL: a.localUIURL()})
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
				LocalUIURL: a.localUIURL(),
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
	return a.now().Sub(failedAt) < a.backupRetryCooldown
}

func (a *bridgeApp) markBackupFailed(companyGUID string) {
	a.backupMu.Lock()
	defer a.backupMu.Unlock()
	if a.backupFailedAt == nil {
		a.backupFailedAt = make(map[string]time.Time)
	}
	a.backupFailedAt[companyGUID] = a.now()
}

func (a *bridgeApp) clearBackupCooldown(companyGUID string) {
	a.backupMu.Lock()
	defer a.backupMu.Unlock()
	delete(a.backupFailedAt, companyGUID)
}

func nextPollDelay(pollIntervalSeconds int, summary *OnceCycleSummary) time.Duration {
	interval := time.Duration(pollIntervalSeconds) * time.Second
	if interval < 5*time.Second {
		interval = time.Duration(config.DefaultPollIntervalSeconds) * time.Second
	}
	if summary == nil {
		return interval
	}
	var shortest time.Duration
	if summary.BootGraceWait > 0 {
		shortest = summary.BootGraceWait
	}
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
