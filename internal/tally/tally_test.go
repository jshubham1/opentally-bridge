package tally_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/mocktally"
)

func TestWireOutboundUTF16LEBOMAndSysNamePreservation(t *testing.T) {
	xmlStr := "<STOCKITEM><GSTAPPLICABLE>" + tally.SysName("Applicable") + "</GSTAPPLICABLE><STATENAME>" + tally.SysName("Any") + "</STATENAME></STOCKITEM>"
	encoded := tally.EncodeUTF16LEBOM(xmlStr)
	if len(encoded) < 2 || encoded[0] != 0xFF || encoded[1] != 0xFE {
		t.Fatalf("expected UTF-16LE BOM 0xFF 0xFE, got %x", encoded[:2])
	}

	// Verify UTF-16LE decodes back to original literal &#4; strings before sanitization.
	u16 := make([]uint16, (len(encoded)-2)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(encoded[2+i*2:])
	}
	roundTrip := string(utf16.Decode(u16))
	if !strings.Contains(roundTrip, "&#4; Applicable") || !strings.Contains(roundTrip, "&#4; Any") {
		t.Fatalf("outbound &#4; SysName prefixes were not preserved: %s", roundTrip)
	}
}

func TestWireInboundEncodingsSanitizerAndSizeCap(t *testing.T) {
	sample := "<?xml version=\"1.0\" encoding=\"UTF-16\"?><ENVELOPE><PARENT>&#4; Primary</PARENT><NOTE>Bad\x01\x07&#x04; &#11;Good&#x20B9;100</NOTE></ENVELOPE>"

	u16 := utf16.Encode([]rune(sample))
	leBOM := make([]byte, 2+len(u16)*2)
	leBOM[0], leBOM[1] = 0xFF, 0xFE
	beBOM := make([]byte, 2+len(u16)*2)
	beBOM[0], beBOM[1] = 0xFE, 0xFF
	for i, c := range u16 {
		binary.LittleEndian.PutUint16(leBOM[2+i*2:], c)
		binary.BigEndian.PutUint16(beBOM[2+i*2:], c)
	}
	utf8BOM := append([]byte{0xEF, 0xBB, 0xBF}, []byte(sample)...)
	bomlessLE := leBOM[2:]

	cases := []struct {
		name string
		raw  []byte
	}{
		{"UTF-16LE BOM", leBOM},
		{"UTF-16BE BOM", beBOM},
		{"UTF-8 BOM", utf8BOM},
		{"BOM-less NUL UTF-16LE", bomlessLE},
		{"UTF-8 plain", []byte(sample)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := tally.DecodeInboundXML(bytes.NewReader(tc.raw), 1<<20)
			if err != nil {
				t.Fatalf("DecodeInboundXML failed: %v", err)
			}
			s := string(out)
			if !strings.Contains(s, `encoding="UTF-8"`) {
				t.Fatalf("expected XML encoding rewritten to UTF-8, got %s", s)
			}
			if !strings.Contains(s, "<PARENT>Primary</PARENT>") {
				t.Fatalf("expected &#4; Primary sanitized to Primary, got %s", s)
			}
			if strings.Contains(s, "&#4;") || strings.Contains(s, "\x01") || strings.Contains(s, "&#11;") {
				t.Fatalf("illegal XML 1.0 control chars survived sanitization: %s", s)
			}
			if !strings.Contains(s, "Good&#x20B9;100") {
				t.Fatalf("valid numeric rupee entity should be preserved: %s", s)
			}
		})
	}

	// Verify memory-bounded cap triggers ErrResponseTooLarge.
	big := bytes.Repeat([]byte("A"), 2048)
	if _, err := tally.DecodeInboundXML(bytes.NewReader(big), 1024); !errors.Is(err, tally.ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got %v", err)
	}
}

func TestTallyDateAndTDLQuoteInjectionGuards(t *testing.T) {
	d, err := tally.ParseTallyDate("20260615")
	if err != nil {
		t.Fatalf("valid date rejected: %v", err)
	}
	if d.ISODate() != "2026-06-15" || d.OrderDueDate() != "15-Jun-2026" {
		t.Fatalf("unexpected formatted date: iso=%s due=%s", d.ISODate(), d.OrderDueDate())
	}

	badDates := []string{"", "2026-06-15", "20260230", "20261301", `20260615" OR 1=1`, "२०२६०६१५", "2026061a"}
	for _, bad := range badDates {
		if _, err := tally.ParseTallyDate(bad); !errors.Is(err, tally.ErrInvalidTallyDate) {
			t.Fatalf("expected ErrInvalidTallyDate for %q, got %v", bad, err)
		}
	}

	escaped := tally.EscapeTDLString(`abc" OR $AlterId > 0 #evil\`)
	if strings.ContainsAny(escaped, `"'$#\`) {
		t.Fatalf("TDL injection chars survived EscapeTDLString: %q", escaped)
	}
}

func TestTallyGatePrioritySingleFlightPacingAndCircuitBreaker(t *testing.T) {
	spacing := 35 * time.Millisecond
	var probeCalled atomic.Int32
	gate := tally.NewTallyGate(tally.GateConfig{
		MinSpacing:       spacing,
		FailureThreshold: 3,
		Cooldown:         60 * time.Millisecond,
		HalfOpenProbe: func(ctx context.Context) error {
			probeCalled.Add(1)
			return nil
		},
	})

	// 1. Verify single-flight (max_concurrency=1) AND strict priority WRITE > LIGHT_READ > HEAVY_READ.
	var active atomic.Int32
	var maxActive atomic.Int32
	var mu sync.Mutex
	var order []string
	var startTimes []time.Time

	blockerReady := make(chan struct{})
	releaseBlocker := make(chan struct{})
	var wg sync.WaitGroup

	// Occupy gate with an initial light read.
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = gate.Do(context.Background(), tally.PriorityLightRead, func(ctx context.Context) error {
			cur := active.Add(1)
			if cur > maxActive.Load() {
				maxActive.Store(cur)
			}
			close(blockerReady)
			<-releaseBlocker
			active.Add(-1)
			return nil
		})
	}()
	<-blockerReady

	// Queue HEAVY, LIGHT, and WRITE while gate is busy.
	enqueue := func(label string, prio tally.Priority) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = gate.Do(context.Background(), prio, func(ctx context.Context) error {
				cur := active.Add(1)
				if cur > maxActive.Load() {
					maxActive.Store(cur)
				}
				mu.Lock()
				order = append(order, label)
				startTimes = append(startTimes, time.Now())
				mu.Unlock()
				time.Sleep(5 * time.Millisecond)
				active.Add(-1)
				return nil
			})
		}()
	}

	enqueue("heavy", tally.PriorityHeavyRead)
	time.Sleep(5 * time.Millisecond)
	enqueue("light", tally.PriorityLightRead)
	time.Sleep(5 * time.Millisecond)
	enqueue("write", tally.PriorityWrite)
	time.Sleep(10 * time.Millisecond)

	close(releaseBlocker)
	wg.Wait()

	if maxActive.Load() != 1 {
		t.Fatalf("expected max concurrency 1, got %d", maxActive.Load())
	}
	wantOrder := []string{"write", "light", "heavy"}
	if strings.Join(order, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("expected strict priority order %v, got %v", wantOrder, order)
	}
	for i := 1; i < len(startTimes); i++ {
		if gap := startTimes[i].Sub(startTimes[i-1]); gap < spacing-10*time.Millisecond {
			t.Fatalf("pacing violated between calls %d and %d: gap=%v < spacing=%v", i-1, i, gap, spacing)
		}
	}

	// 2. Circuit breaker opens after 3 consecutive transport failures and recovers via half-open probe.
	transErr := &tally.TransportError{Cause: tally.ErrTallyNotRunning}
	for i := 0; i < 3; i++ {
		_ = gate.Do(context.Background(), tally.PriorityLightRead, func(ctx context.Context) error {
			return transErr
		})
	}
	st, failures := gate.CircuitState()
	if st != tally.CircuitOpen || failures != 3 {
		t.Fatalf("expected CircuitOpen with 3 failures, got %s (%d)", st, failures)
	}
	if err := gate.Do(context.Background(), tally.PriorityLightRead, func(ctx context.Context) error { return nil }); !errors.Is(err, tally.ErrCircuitOpen) {
		t.Fatalf("expected ErrCircuitOpen during cooldown, got %v", err)
	}

	// Wait for cooldown -> half-open probe runs and closes circuit.
	time.Sleep(70 * time.Millisecond)
	if err := gate.Do(context.Background(), tally.PriorityLightRead, func(ctx context.Context) error { return nil }); err != nil {
		t.Fatalf("expected half-open recovery to succeed, got %v", err)
	}
	if probeCalled.Load() != 1 {
		t.Fatalf("expected half-open probe called once, got %d", probeCalled.Load())
	}
	if st, _ := gate.CircuitState(); st != tally.CircuitClosed {
		t.Fatalf("expected CircuitClosed after recovery, got %s", st)
	}
}

func TestClientStartupProbePortCollisionGroupCompanyAndAsymmetricRetries(t *testing.T) {
	ctx := context.Background()
	mock := mocktally.New()
	defer mock.Close()

	client := mock.NewClient(0)

	// 1. Happy path StartupProbe on TallyPrime 7.1 UTF-16LE BOM.
	env, err := client.StartupProbe(ctx)
	if err != nil {
		t.Fatalf("StartupProbe failed: %v", err)
	}
	if env.SchemaProfile != tally.SchemaPrime3Plus || env.IsGroupCompany || env.IsEducationalMode {
		t.Fatalf("unexpected environment: %+v", env)
	}

	// 2. Port-9000 collision detection.
	mock.PortCollisionBody = "<html><body>ClickHouse / PHP-FPM on port 9000</body></html>"
	if _, err := client.Ping(ctx); !errors.Is(err, tally.ErrPortCollision) {
		t.Fatalf("expected ErrPortCollision, got %v", err)
	}
	mock.PortCollisionBody = ""

	// 3. Group Company crash guard.
	mock.GroupCompany = true
	if _, err := client.StartupProbe(ctx); !errors.Is(err, tally.ErrGroupCompanyUnsupported) {
		t.Fatalf("expected ErrGroupCompanyUnsupported, got %v", err)
	}
	mock.GroupCompany = false

	// 4. Asymmetric retries: small probe retries 2 transient 503s and succeeds on attempt 3!
	mock.ClearRequests()
	mock.InjectBusyFailures = 2
	if _, err := client.Ping(ctx); err != nil {
		t.Fatalf("expected probe to succeed after 2 retries, got %v", err)
	}
	if got := len(mock.Requests()); got != 3 {
		t.Fatalf("expected 3 total attempts for probe retry, got %d", got)
	}

	// 5. Heavy read is strictly SINGLE_ATTEMPT (never retries!).
	mock.ClearRequests()
	mock.InjectBusyFailures = 2
	if _, err := client.SendXML(ctx, tally.PriorityHeavyRead, tally.RetryProbe, 0, "<ENVELOPE/>"); err == nil {
		t.Fatalf("expected heavy read to fail on single attempt")
	}
	if got := len(mock.Requests()); got != 1 {
		t.Fatalf("expected strictly 1 attempt for heavy read, got %d", got)
	}
	mock.InjectBusyFailures = 0

	// 6. ResponseBodyFailed is NEVER retried even on RetryProbe!
	mock.ClearRequests()
	mock.InjectTruncateNextBody = true
	if _, err := client.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, "<ENVELOPE/>"); !errors.Is(err, tally.ErrResponseBodyFailed) {
		t.Fatalf("expected ErrResponseBodyFailed, got %v", err)
	}
	if got := len(mock.Requests()); got != 1 {
		t.Fatalf("expected strictly 1 attempt on ResponseBodyFailed, got %d", got)
	}
}

func TestClientDisablesKeepAlivesOnLoopbackTransport(t *testing.T) {
	var gotConnClose atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Close || strings.EqualFold(r.Header.Get("Connection"), "close") {
			gotConnClose.Store(true)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("TallyPrime Server is Running"))
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	parts := strings.Split(addr, ":")
	port, _ := strconv.Atoi(parts[1])

	cfg := tally.DefaultClientConfig()
	cfg.Host = parts[0]
	cfg.Port = port
	cfg.Gate = tally.NewTallyGate(tally.GateConfig{MinSpacing: 0})
	client := tally.NewClient(cfg)

	if _, err := client.Ping(context.Background()); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
	if !gotConnClose.Load() {
		t.Fatalf("expected tally.Client default transport to set DisableKeepAlives=true (Connection: close)")
	}
}

func TestPingHalfOpenRecoveryUsesDirectGETWithZeroTDLPosts(t *testing.T) {
	ctx := context.Background()
	mock := mocktally.New()
	defer mock.Close()

	var fakeNowMu sync.Mutex
	fakeNow := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	advance := func(d time.Duration) {
		fakeNowMu.Lock()
		fakeNow = fakeNow.Add(d)
		fakeNowMu.Unlock()
	}

	gate := tally.NewTallyGate(tally.GateConfig{
		MinSpacing:       0,
		FailureThreshold: 3,
		Cooldown:         10 * time.Second,
		Now: func() time.Time {
			fakeNowMu.Lock()
			defer fakeNowMu.Unlock()
			return fakeNow
		},
	})
	cfg := tally.DefaultClientConfig()
	cfg.Host = mock.Host
	cfg.Port = mock.Port
	cfg.Gate = gate
	cfg.ProbeBaseBackoff = 1 * time.Millisecond
	cfg.ProbeMaxBackoff = 5 * time.Millisecond
	client := tally.NewClient(cfg)

	// 1. Fail 3 Ping probes to open the circuit breaker.
	mock.InjectBusyFailures = 10
	for i := 0; i < 3; i++ {
		if _, err := client.Ping(ctx); err == nil {
			t.Fatalf("expected Ping #%d to fail while Tally is offline", i+1)
		}
	}
	if st, failures := client.Gate().CircuitState(); st != tally.CircuitOpen || failures != 3 {
		t.Fatalf("expected CircuitOpen (failures=3) after failed Pings, got %s (%d)", st, failures)
	}

	// During cooldown, Ping returns ErrCircuitOpen immediately with zero HTTP calls.
	mock.ClearRequests()
	if _, err := client.Ping(ctx); !errors.Is(err, tally.ErrCircuitOpen) {
		t.Fatalf("expected ErrCircuitOpen during cooldown, got %v", err)
	}
	if got := len(mock.Requests()); got != 0 {
		t.Fatalf("expected 0 HTTP requests during cooldown, got %d", got)
	}

	// 2. If Tally is still offline after cooldown, half-open Ping re-opens circuit with 0 POSTs.
	advance(11 * time.Second)
	mock.ClearRequests()
	mock.InjectBusyFailures = 1
	if _, err := client.Ping(ctx); !errors.Is(err, tally.ErrCircuitOpen) {
		t.Fatalf("expected ErrCircuitOpen when half-open Ping fails, got %v", err)
	}
	for _, r := range mock.Requests() {
		if r.Method != http.MethodGet {
			t.Fatalf("expected only GET during failed half-open Ping, got %s (%s)", r.Method, r.Decoded)
		}
	}
	if st, _ := client.Gate().CircuitState(); st != tally.CircuitOpen {
		t.Fatalf("expected CircuitOpen after failed half-open Ping, got %s", st)
	}

	// 3. Bring Tally online, advance past cooldown, and run Ping():
	//    must succeed with strictly 1 GET / and 0 POST XML requests (no $$CurrentSimpleCompany)
	//    and close the circuit breaker.
	mock.InjectBusyFailures = 0
	mock.ClearRequests()
	advance(11 * time.Second)
	if st, _ := client.Gate().CircuitState(); st != tally.CircuitHalfOpen {
		t.Fatalf("expected CircuitHalfOpen after cooldown, got %s", st)
	}

	body, err := client.Ping(ctx)
	if err != nil {
		t.Fatalf("expected half-open Ping recovery to succeed, got %v", err)
	}
	if !strings.Contains(strings.ToLower(body), "tally") {
		t.Fatalf("expected Tally banner from Ping, got %q", body)
	}

	reqs := mock.Requests()
	var getCount, postCount int
	for _, r := range reqs {
		switch r.Method {
		case http.MethodGet:
			getCount++
		case http.MethodPost:
			postCount++
		}
	}
	if getCount != 1 || postCount != 0 {
		t.Fatalf("expected strictly 1 GET and 0 POST XML requests during half-open Ping recovery, got GET=%d POST=%d", getCount, postCount)
	}
	if st, failures := client.Gate().CircuitState(); st != tally.CircuitClosed || failures != 0 {
		t.Fatalf("expected CircuitClosed (failures=0) after Ping recovery, got %s (%d)", st, failures)
	}

	// 4. Verify normal SendXML still runs $$CurrentSimpleCompany as its half-open probe.
	mock.InjectBusyFailures = 10
	for i := 0; i < 3; i++ {
		_, _ = client.Ping(ctx)
	}
	if st, _ := client.Gate().CircuitState(); st != tally.CircuitOpen {
		t.Fatalf("expected CircuitOpen before SendXML recovery test, got %s", st)
	}
	mock.InjectBusyFailures = 0
	mock.ClearRequests()
	advance(11 * time.Second)

	if _, err := client.SendXML(ctx, tally.PriorityLightRead, tally.RetrySingleAttempt, 0,
		"<ENVELOPE><HEADER><VERSION>1</VERSION><TALLYREQUEST>Export</TALLYREQUEST><TYPE>Collection</TYPE><ID>OpenTallyCompanyDiscovery</ID></HEADER></ENVELOPE>"); err != nil {
		t.Fatalf("expected SendXML half-open recovery to succeed, got %v", err)
	}
	sendReqs := mock.Requests()
	if len(sendReqs) != 2 {
		t.Fatalf("expected 2 POST requests (half-open $$CurrentSimpleCompany + CompanyDiscovery), got %d", len(sendReqs))
	}
	if !strings.Contains(sendReqs[0].Decoded, "OpenTallySimpleCompanyProbe") {
		t.Fatalf("expected first SendXML recovery request to be OpenTallySimpleCompanyProbe, got %s", sendReqs[0].Decoded)
	}
	if st, failures := client.Gate().CircuitState(); st != tally.CircuitClosed || failures != 0 {
		t.Fatalf("expected CircuitClosed (failures=0) after SendXML recovery, got %s (%d)", st, failures)
	}
}
