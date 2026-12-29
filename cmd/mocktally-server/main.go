package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/opentally/opentally-bridge/internal/config"
	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/mocktally"
)

const (
	defaultAddr          = "127.0.0.1:9000"
	defaultMode          = "prime"
	defaultCompanyName   = "Demo Hardware Pvt Ltd"
	defaultCompanyNumber = "100001"
	defaultCompanyGUID   = "b710994d-3517-4bd2-b235-df5b84310556"
	defaultEncoding      = string(mocktally.EncodingUTF16LEBOM)
)

type serverConfig struct {
	Addr          string
	Mode          string
	Company       string
	CompanyNumber string
	CompanyGUID   string
	Encoding      mocktally.WireEncoding
	Educational   bool
	DataDir       string
	Quiet         bool
	ShowVersion   bool
}

type runningServer struct {
	Addr       string
	Mock       *mocktally.Server
	DataRoot   string
	CompanyDir string
	HTTPServer *http.Server
	errCh      chan error
}

func (r *runningServer) Shutdown(ctx context.Context) error {
	if r == nil || r.HTTPServer == nil {
		return nil
	}
	return r.HTTPServer.Shutdown(ctx)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cfg, err := parseFlags(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if cfg.ShowVersion {
		_, _ = fmt.Fprintf(stdout, "mocktally-server %s (%s/%s)\n", config.AgentVersion, runtime.GOOS, runtime.GOARCH)
		return 0
	}

	srv, err := startServer(cfg, stdout)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		if !cfg.Quiet {
			_, _ = fmt.Fprintln(stdout, "mocktally-server stopped cleanly")
		}
		return 0
	case serveErr := <-srv.errCh:
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			_, _ = fmt.Fprintf(stderr, "server error: %v\n", serveErr)
			return 1
		}
		return 0
	}
}

func parseFlags(args []string, stderr io.Writer) (serverConfig, error) {
	var cfg serverConfig
	var encStr string

	fs := flag.NewFlagSet("mocktally-server", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.Addr, "addr", defaultAddr, "TCP address to listen on (e.g. 127.0.0.1:9000)")
	fs.StringVar(&cfg.Mode, "mode", defaultMode, "Tally compatibility mode: prime (TallyPrime 3.0+) or erp9 (Tally.ERP 9)")
	fs.StringVar(&cfg.Company, "company", defaultCompanyName, "Active Tally company display name")
	fs.StringVar(&cfg.CompanyNumber, "company-number", defaultCompanyNumber, "Tally 6-digit company folder number")
	fs.StringVar(&cfg.CompanyGUID, "company-guid", defaultCompanyGUID, "Tally company GUID")
	fs.StringVar(&encStr, "encoding", defaultEncoding, "Wire XML encoding: utf16le_bom, utf16be_bom, utf8_bom, bomless_utf16le, utf8_plain")
	fs.BoolVar(&cfg.Educational, "educational", false, "Simulate Tally Educational Mode (writes restricted to 1st, 2nd, 31st)")
	fs.StringVar(&cfg.DataDir, "data-dir", "", "Optional directory where synthetic Company.900/TranMgr.900 files are seeded for backup testing")
	fs.BoolVar(&cfg.Quiet, "quiet", false, "Suppress startup banner and per-request access logs")
	fs.BoolVar(&cfg.ShowVersion, "version", false, "Print version and exit")

	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if cfg.ShowVersion {
		return cfg, nil
	}

	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	switch mode {
	case "prime", "erp9":
		cfg.Mode = mode
	default:
		return cfg, fmt.Errorf("invalid --mode %q (expected prime or erp9)", cfg.Mode)
	}

	enc, err := parseWireEncoding(encStr)
	if err != nil {
		return cfg, err
	}
	cfg.Encoding = enc

	if strings.TrimSpace(cfg.Addr) == "" {
		return cfg, errors.New("--addr must not be empty")
	}
	if strings.TrimSpace(cfg.CompanyNumber) == "" {
		cfg.CompanyNumber = defaultCompanyNumber
	}
	if strings.TrimSpace(cfg.CompanyGUID) == "" {
		cfg.CompanyGUID = defaultCompanyGUID
	}
	return cfg, nil
}

func parseWireEncoding(raw string) (mocktally.WireEncoding, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(mocktally.EncodingUTF16LEBOM):
		return mocktally.EncodingUTF16LEBOM, nil
	case string(mocktally.EncodingUTF16BEBOM):
		return mocktally.EncodingUTF16BEBOM, nil
	case string(mocktally.EncodingUTF8BOM):
		return mocktally.EncodingUTF8BOM, nil
	case string(mocktally.EncodingBOMless16LE):
		return mocktally.EncodingBOMless16LE, nil
	case string(mocktally.EncodingUTF8Plain):
		return mocktally.EncodingUTF8Plain, nil
	default:
		return "", fmt.Errorf("invalid --encoding %q (expected utf16le_bom, utf16be_bom, utf8_bom, bomless_utf16le, or utf8_plain)", raw)
	}
}

func startServer(cfg serverConfig, stdout io.Writer) (*runningServer, error) {
	mockSrv := mocktally.NewUnstarted()
	if err := mockSrv.SetMode(cfg.Mode); err != nil {
		return nil, err
	}
	mockSrv.Encoding = cfg.Encoding
	mockSrv.EducationalMode = cfg.Educational
	mockSrv.SetCompany(cfg.Company, cfg.CompanyNumber, cfg.CompanyGUID)

	var dataRoot, companyDir string
	var seededFiles []string
	if strings.TrimSpace(cfg.DataDir) != "" {
		var err error
		dataRoot, companyDir, seededFiles, err = seedSyntheticDataDir(
			cfg.DataDir,
			mockSrv.Company.CompanyNumber,
			mockSrv.Company.Name,
			mockSrv.Company.GUID,
		)
		if err != nil {
			return nil, fmt.Errorf("seed --data-dir: %w", err)
		}
		mockSrv.DataPath = dataRoot
		mockSrv.Company.Directory = companyDir
	}

	ln, err := net.Listen("tcp4", cfg.Addr)
	if err != nil {
		ln, err = net.Listen("tcp", cfg.Addr)
		if err != nil {
			return nil, fmt.Errorf("listen %s: %w", cfg.Addr, err)
		}
	}

	var handler http.Handler = mockSrv
	if !cfg.Quiet {
		handler = withRequestLogging(mockSrv, stdout)
	}

	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	rs := &runningServer{
		Addr:       ln.Addr().String(),
		Mock:       mockSrv,
		DataRoot:   dataRoot,
		CompanyDir: companyDir,
		HTTPServer: httpSrv,
		errCh:      make(chan error, 1),
	}

	go func() {
		rs.errCh <- httpSrv.Serve(ln)
	}()

	if !cfg.Quiet {
		printStartupBanner(stdout, rs, cfg, seededFiles)
	}
	return rs, nil
}

func seedSyntheticDataDir(dataDir, companyNumber, companyName, companyGUID string) (string, string, []string, error) {
	absRoot, err := filepath.Abs(strings.TrimSpace(dataDir))
	if err != nil {
		return "", "", nil, err
	}
	companyDir := filepath.Join(absRoot, companyNumber)
	if err := os.MkdirAll(companyDir, 0o755); err != nil {
		return "", "", nil, err
	}

	type syntheticSpec struct {
		name  string
		size  int
		label string
	}
	specs := []syntheticSpec{
		{name: "Company.900", size: 4096, label: "OPENTALLY-SYNTHETIC-COMPANY-900"},
		{name: "TranMgr.900", size: 8192, label: "OPENTALLY-SYNTHETIC-TRANMGR-900"},
		{name: "Manager.900", size: 4096, label: "OPENTALLY-SYNTHETIC-MANAGER-900"},
		{name: "LinkMgr.900", size: 2048, label: "OPENTALLY-SYNTHETIC-LINKMGR-900"},
	}

	var seeded []string
	for _, sp := range specs {
		target := filepath.Join(companyDir, sp.name)
		if info, statErr := os.Stat(target); statErr == nil && !info.IsDir() && info.Size() > 1024 {
			seeded = append(seeded, sp.name)
			continue
		}
		payload := buildSyntheticPayload(sp.label, companyNumber, companyName, companyGUID, sp.size)
		if err := os.WriteFile(target, payload, 0o644); err != nil {
			return "", "", nil, fmt.Errorf("write %s: %w", target, err)
		}
		seeded = append(seeded, sp.name)
	}
	return absRoot, companyDir, seeded, nil
}

func buildSyntheticPayload(label, companyNumber, companyName, companyGUID string, totalSize int) []byte {
	header := fmt.Sprintf(
		"%s\ncompany_number=%s\ncompany_name=%s\ncompany_guid=%s\n",
		label, companyNumber, companyName, companyGUID,
	)
	buf := make([]byte, totalSize)
	n := copy(buf, header)
	pattern := []byte("OPENTALLY-MOCK-DATA-BLOCK-0123456789ABCDEF\n")
	for pos := n; pos < totalSize; {
		copied := copy(buf[pos:], pattern)
		pos += copied
	}
	return buf
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += n
	return n, err
}

func withRequestLogging(next http.Handler, out io.Writer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		op := "Ping"
		if r.Method == http.MethodPost && r.Body != nil {
			raw, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(raw))
			if decoded, err := tally.DecodeInboundXML(bytes.NewReader(raw), tally.DefaultMaxInboundBytes); err == nil {
				op = summarizeTallyRequest(string(decoded))
			} else {
				op = "POST"
			}
		}

		cw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(cw, r)
		_, _ = fmt.Fprintf(
			out,
			"[%s] %s %s op=%s status=%d bytes=%d dur=%s\n",
			time.Now().Format("15:04:05"),
			r.Method,
			r.URL.Path,
			op,
			cw.status,
			cw.bytes,
			time.Since(start).Round(time.Microsecond),
		)
	})
}

func summarizeTallyRequest(reqXML string) string {
	if strings.Contains(reqXML, "<TALLYREQUEST>Import Data</TALLYREQUEST>") ||
		strings.Contains(reqXML, "<TALLYREQUEST>Import</TALLYREQUEST>") {
		switch {
		case strings.Contains(reqXML, `ACTION="Cancel"`):
			return "Import:VoucherCancel"
		case strings.Contains(reqXML, "<VOUCHER "):
			return "Import:Voucher"
		case strings.Contains(reqXML, "<LEDGER "):
			return "Import:Ledger"
		case strings.Contains(reqXML, "<STOCKITEM "):
			return "Import:StockItem"
		default:
			return "Import"
		}
	}
	if id := extractTag(reqXML, "ID"); id != "" {
		return id
	}
	return "Export"
}

func extractTag(xmlStr, tag string) string {
	openTag := "<" + tag + ">"
	start := strings.Index(xmlStr, openTag)
	if start < 0 {
		return ""
	}
	valStart := start + len(openTag)
	end := strings.Index(xmlStr[valStart:], "</"+tag+">")
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(xmlStr[valStart : valStart+end])
}

func printStartupBanner(out io.Writer, rs *runningServer, cfg serverConfig, seededFiles []string) {
	_, _ = fmt.Fprintf(out, "OpenTally Mock Tally Server %s\n", config.AgentVersion)
	_, _ = fmt.Fprintf(out, "  Listen:       http://%s/\n", rs.Addr)
	_, _ = fmt.Fprintf(out, "  Mode:         %s (%s %s, profile=%s)\n", cfg.Mode, rs.Mock.AppName, rs.Mock.AppVersion, rs.Mock.Profile)
	_, _ = fmt.Fprintf(out, "  Encoding:     %s\n", rs.Mock.Encoding)
	_, _ = fmt.Fprintf(out, "  Educational:  %v\n", rs.Mock.EducationalMode)
	_, _ = fmt.Fprintf(out, "  Company:      %s (number=%s, guid=%s)\n", rs.Mock.Company.Name, rs.Mock.Company.CompanyNumber, rs.Mock.Company.GUID)
	_, _ = fmt.Fprintf(out, "  IdentityHash: %s\n", rs.Mock.Company.IdentityHash)
	if rs.CompanyDir != "" {
		_, _ = fmt.Fprintf(out, "  DataDir:      %s (seeded: %s)\n", rs.CompanyDir, strings.Join(seededFiles, ", "))
	}
	_, _ = fmt.Fprintln(out, "  Press Ctrl+C to stop.")
}
