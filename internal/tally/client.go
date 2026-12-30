package tally

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"time"
)

// RetryPolicy controls whether a Tally request may retry on transient transport failures.
type RetryPolicy int

const (
	// RetrySingleAttempt executes strictly once (mandatory for heavy exports and writes).
	RetrySingleAttempt RetryPolicy = iota
	// RetryProbe retries up to 3 times with backoff+jitter for small read-only probes.
	RetryProbe
)

const (
	DefaultPingTimeout      = 3 * time.Second
	DefaultLightReadTimeout = 15 * time.Second
	DefaultWriteTimeout     = 30 * time.Second
	DefaultHeavyReadTimeout = 180 * time.Second
)

// ClientConfig configures the local Tally XML-over-HTTP client.
type ClientConfig struct {
	Host             string
	Port             int
	MaxInboundBytes  int64
	PingTimeout      time.Duration
	LightReadTimeout time.Duration
	WriteTimeout     time.Duration
	HeavyReadTimeout time.Duration
	ProbeBaseBackoff time.Duration
	ProbeMaxBackoff  time.Duration
	Gate             *TallyGate
	HTTPClient       *http.Client
}

// DefaultClientConfig returns explicit IPv4 loopback defaults (127.0.0.1:9000).
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:             "127.0.0.1",
		Port:             9000,
		MaxInboundBytes:  DefaultMaxInboundBytes,
		PingTimeout:      DefaultPingTimeout,
		LightReadTimeout: DefaultLightReadTimeout,
		WriteTimeout:     DefaultWriteTimeout,
		HeavyReadTimeout: DefaultHeavyReadTimeout,
		ProbeBaseBackoff: 250 * time.Millisecond,
		ProbeMaxBackoff:  2 * time.Second,
	}
}

// Client communicates with TallyPrime / Tally.ERP 9 strictly over explicit IPv4 HTTP
// serialized through TallyGate.
type Client struct {
	host             string
	port             int
	endpoint         string
	maxInboundBytes  int64
	pingTimeout      time.Duration
	lightReadTimeout time.Duration
	writeTimeout     time.Duration
	heavyReadTimeout time.Duration
	probeBaseBackoff time.Duration
	probeMaxBackoff  time.Duration
	gate             *TallyGate
	httpClient       *http.Client
}

// NewClient initializes a Tally XML-over-HTTP client forcing IPv4 tcp4 loopback dialing.
func NewClient(cfg ClientConfig) *Client {
	if strings.TrimSpace(cfg.Host) == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Port <= 0 {
		cfg.Port = 9000
	}
	if cfg.MaxInboundBytes <= 0 {
		cfg.MaxInboundBytes = DefaultMaxInboundBytes
	}
	if cfg.PingTimeout <= 0 {
		cfg.PingTimeout = DefaultPingTimeout
	}
	if cfg.LightReadTimeout <= 0 {
		cfg.LightReadTimeout = DefaultLightReadTimeout
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = DefaultWriteTimeout
	}
	if cfg.HeavyReadTimeout <= 0 {
		cfg.HeavyReadTimeout = DefaultHeavyReadTimeout
	}
	if cfg.ProbeBaseBackoff <= 0 {
		cfg.ProbeBaseBackoff = 250 * time.Millisecond
	}
	if cfg.ProbeMaxBackoff <= 0 {
		cfg.ProbeMaxBackoff = 2 * time.Second
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		dialer := &net.Dialer{
			Timeout:   3 * time.Second,
			KeepAlive: -1,
		}
		transport := &http.Transport{
			Proxy: nil, // Never route loopback Tally traffic through system HTTP proxies.
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				// Force explicit IPv4 (tcp4) to avoid Windows ::1 2-second fallback delay.
				return dialer.DialContext(ctx, "tcp4", addr)
			},
			// Close loopback TCP sockets immediately after each short XML call so Tally's
			// single-threaded HTTP listener (or a second Tally instance) never stalls on idle keep-alives.
			DisableKeepAlives: true,
		}
		httpClient = &http.Client{Transport: transport}
	}

	gate := cfg.Gate
	if gate == nil {
		gate = NewTallyGate(DefaultGateConfig())
	}

	c := &Client{
		host:             cfg.Host,
		port:             cfg.Port,
		endpoint:         fmt.Sprintf("http://%s:%d/", cfg.Host, cfg.Port),
		maxInboundBytes:  cfg.MaxInboundBytes,
		pingTimeout:      cfg.PingTimeout,
		lightReadTimeout: cfg.LightReadTimeout,
		writeTimeout:     cfg.WriteTimeout,
		heavyReadTimeout: cfg.HeavyReadTimeout,
		probeBaseBackoff: cfg.ProbeBaseBackoff,
		probeMaxBackoff:  cfg.ProbeMaxBackoff,
		gate:             gate,
		httpClient:       httpClient,
	}

	// Wire $$CurrentSimpleCompany as TallyGate's half-open circuit recovery probe.
	gate.SetHalfOpenProbe(func(ctx context.Context) error {
		_, err := c.probeCurrentSimpleCompanyDirect(ctx)
		return err
	})

	return c
}

// Gate returns the underlying TallyGate bulkhead (for write pausing or state inspection).
func (c *Client) Gate() *TallyGate {
	return c.gate
}

// Endpoint returns the configured Tally HTTP base URL.
func (c *Client) Endpoint() string {
	return c.endpoint
}

// Host returns the configured Tally loopback host.
func (c *Client) Host() string {
	return c.host
}

// Port returns the configured Tally HTTP port.
func (c *Client) Port() int {
	return c.port
}

// Ping executes GET http://127.0.0.1:<port>/ and verifies "Tally" in the response body
// to catch non-Tally port-9000 collisions (PHP-FPM, ClickHouse, SonarQube, etc.).
// When TallyGate's circuit breaker is open and cooldown has elapsed, Ping acts directly
// as the lightweight HTTP GET half-open recovery probe (bypassing $$CurrentSimpleCompany)
// so zero TDL XML calls hit Tally before BootGraceSeconds elapses.
func (c *Client) Ping(ctx context.Context) (string, error) {
	var bodyStr string
	err := c.doWithRetry(ctx, PriorityLightRead, RetryProbe, true, func(attemptCtx context.Context) error {
		reqCtx, cancel := context.WithTimeout(attemptCtx, c.pingTimeout)
		defer cancel()

		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.endpoint, nil)
		if err != nil {
			return err
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return classifyDialError(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode >= 500 {
			return &TransportError{Cause: fmt.Errorf("HTTP %d from Tally ping", resp.StatusCode)}
		}
		decoded, err := DecodeInboundXML(resp.Body, 64*1024)
		if err != nil {
			return err
		}
		bodyStr = strings.TrimSpace(string(decoded))
		if resp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(bodyStr), "tally") {
			return fmt.Errorf("%w: status=%d body=%q", ErrPortCollision, resp.StatusCode, truncateForErr(bodyStr, 120))
		}
		return nil
	})
	return bodyStr, err
}

// StartupProbe verifies Tally liveness (catching port collisions), fetches application version,
// license/educational flags, and $$CurrentSimpleCompany to guard against Group Companies.
func (c *Client) StartupProbe(ctx context.Context) (*Environment, error) {
	if _, err := c.Ping(ctx); err != nil {
		return nil, err
	}
	raw, err := c.SendXML(ctx, PriorityLightRead, RetryProbe, c.lightReadTimeout, startupEnvProbeXML)
	if err != nil {
		return nil, err
	}
	env, err := parseStartupEnvironmentXML(raw)
	if err != nil {
		return nil, err
	}
	if env.IsGroupCompany {
		return env, fmt.Errorf("%w: active=%q", ErrGroupCompanyUnsupported, env.ActiveCompany)
	}
	return env, nil
}

// CheckCurrentSimpleCompany queries $$CurrentSimpleCompany through TallyGate.
func (c *Client) CheckCurrentSimpleCompany(ctx context.Context) (string, error) {
	raw, err := c.SendXML(ctx, PriorityLightRead, RetryProbe, c.lightReadTimeout, currentSimpleCompanyProbeXML)
	if err != nil {
		return "", err
	}
	return parseCurrentSimpleCompanyXML(raw)
}

// probeCurrentSimpleCompanyDirect executes $$CurrentSimpleCompany directly (called from inside TallyGate's half-open check).
func (c *Client) probeCurrentSimpleCompanyDirect(ctx context.Context) (string, error) {
	raw, err := c.sendOnceDirect(ctx, c.pingTimeout, currentSimpleCompanyProbeXML)
	if err != nil {
		return "", err
	}
	return parseCurrentSimpleCompanyXML(raw)
}

// SendXML sends an XML envelope encoded as UTF-16LE BOM through TallyGate, enforces asymmetric
// retries (never retrying heavy reads or ResponseBodyFailed), and returns sanitized UTF-8 XML.
func (c *Client) SendXML(ctx context.Context, priority Priority, policy RetryPolicy, timeout time.Duration, payloadXML string) ([]byte, error) {
	if timeout <= 0 {
		switch priority {
		case PriorityWrite:
			timeout = c.writeTimeout
		case PriorityLightRead:
			timeout = c.lightReadTimeout
		default:
			timeout = c.heavyReadTimeout
		}
	}
	// Heavy reads and writes are strictly SINGLE_ATTEMPT.
	if priority == PriorityHeavyRead || priority == PriorityWrite {
		policy = RetrySingleAttempt
	}

	var result []byte
	err := c.doWithRetry(ctx, priority, policy, false, func(attemptCtx context.Context) error {
		b, err := c.sendOnceDirect(attemptCtx, timeout, payloadXML)
		if err != nil {
			return err
		}
		result = b
		return nil
	})
	return result, err
}

func (c *Client) sendOnceDirect(ctx context.Context, timeout time.Duration, payloadXML string) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	wireBytes := EncodeUTF16LEBOM(payloadXML)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.endpoint, bytes.NewReader(wireBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/xml; charset=utf-16")
	req.ContentLength = int64(len(wireBytes))

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, classifyDialError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 500 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, &TransportError{Cause: fmt.Errorf("HTTP %d from Tally", resp.StatusCode)}
	}
	if resp.StatusCode != http.StatusOK {
		bodySnippet, _ := DecodeInboundXML(resp.Body, 4096)
		return nil, fmt.Errorf("tally: unexpected HTTP %d: %s", resp.StatusCode, truncateForErr(string(bodySnippet), 200))
	}

	decoded, err := DecodeInboundXML(resp.Body, c.maxInboundBytes)
	if err != nil {
		return nil, err
	}
	return decoded, nil
}

func (c *Client) doWithRetry(ctx context.Context, priority Priority, policy RetryPolicy, directProbe bool, fn func(ctx context.Context) error) error {
	maxAttempts := 1
	if policy == RetryProbe {
		maxAttempts = 3
	}

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			backoff := c.computeBackoff(attempt - 1)
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
		}

		var err error
		if directProbe {
			err = c.gate.DoDirectProbe(ctx, priority, fn)
		} else {
			err = c.gate.Do(ctx, priority, fn)
		}
		if err == nil {
			return nil
		}
		lastErr = err

		// Asymmetric retry rule: NEVER retry ResponseBodyFailed, non-transport errors,
		// circuit open, port collision, or context cancellation.
		if errors.Is(err, ErrResponseBodyFailed) ||
			errors.Is(err, ErrCircuitOpen) ||
			errors.Is(err, ErrPortCollision) ||
			errors.Is(err, context.Canceled) ||
			errors.Is(err, context.DeadlineExceeded) ||
			!IsTransportError(err) {
			return err
		}
	}
	return lastErr
}

func (c *Client) computeBackoff(retryIdx int) time.Duration {
	delay := c.probeBaseBackoff << retryIdx
	if delay > c.probeMaxBackoff {
		delay = c.probeMaxBackoff
	}
	// +/- 20% jitter.
	jitterSpan := float64(delay) * 0.2
	jitter := (rand.Float64()*2 - 1) * jitterSpan
	out := time.Duration(float64(delay) + jitter)
	if out < 0 {
		return 0
	}
	return out
}

func classifyDialError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return &TransportError{Cause: fmt.Errorf("%w: %v", ErrTallyBusy, err)}
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return &TransportError{Cause: fmt.Errorf("%w: %v", ErrTallyBusy, err)}
	}
	return &TransportError{Cause: fmt.Errorf("%w: %v", ErrTallyNotRunning, err)}
}

func truncateForErr(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

const startupEnvProbeXML = `<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallyEnvironmentProbe</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <OBJECT NAME="OpenTallyEnvObj">
            <LOCALFORMULA>AppName: $$SysInfo:ApplicationName</LOCALFORMULA>
            <LOCALFORMULA>AppVersion: $$SysInfo:ApplicationVersion</LOCALFORMULA>
            <LOCALFORMULA>SerialNumber: $$LicenseInfo:SerialNumber</LOCALFORMULA>
            <LOCALFORMULA>IsEducationalMode: $$LicenseInfo:IsEducationalMode</LOCALFORMULA>
            <LOCALFORMULA>IsSilver: $$LicenseInfo:IsSilver</LOCALFORMULA>
            <LOCALFORMULA>IsGold: $$LicenseInfo:IsGold</LOCALFORMULA>
            <LOCALFORMULA>ActiveCompany: ##SVCurrentCompany</LOCALFORMULA>
            <LOCALFORMULA>CurrentSimpleCompany: $$CurrentSimpleCompany</LOCALFORMULA>
          </OBJECT>
          <COLLECTION NAME="OpenTallyEnvironmentProbe" ISINITIALIZE="Yes">
            <OBJECTS>OpenTallyEnvObj</OBJECTS>
          </COLLECTION>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`

const currentSimpleCompanyProbeXML = `<ENVELOPE>
  <HEADER>
    <VERSION>1</VERSION>
    <TALLYREQUEST>Export</TALLYREQUEST>
    <TYPE>Collection</TYPE>
    <ID>OpenTallySimpleCompanyProbe</ID>
  </HEADER>
  <BODY>
    <DESC>
      <STATICVARIABLES>
        <SVEXPORTFORMAT>$$SysName:XML</SVEXPORTFORMAT>
      </STATICVARIABLES>
      <TDL>
        <TDLMESSAGE>
          <OBJECT NAME="OpenTallySimpleCompanyObj">
            <LOCALFORMULA>CurrentSimpleCompany: $$CurrentSimpleCompany</LOCALFORMULA>
          </OBJECT>
          <COLLECTION NAME="OpenTallySimpleCompanyProbe" ISINITIALIZE="Yes">
            <OBJECTS>OpenTallySimpleCompanyObj</OBJECTS>
          </COLLECTION>
        </TDLMESSAGE>
      </TDL>
    </DESC>
  </BODY>
</ENVELOPE>`

type envProbeXMLResp struct {
	LineError string `xml:"LINEERROR"`
	Body      struct {
		Data struct {
			Collection struct {
				Objects []struct {
					AppName              string `xml:"APPNAME"`
					AppVersion           string `xml:"APPVERSION"`
					SerialNumber         string `xml:"SERIALNUMBER"`
					IsEducationalMode    string `xml:"ISEDUCATIONALMODE"`
					IsSilver             string `xml:"ISSILVER"`
					IsGold               string `xml:"ISGOLD"`
					ActiveCompany        string `xml:"ACTIVECOMPANY"`
					CurrentSimpleCompany string `xml:"CURRENTSIMPLECOMPANY"`
				} `xml:"OPENTALLYENVOBJ"`
				SimpleObjects []struct {
					CurrentSimpleCompany string `xml:"CURRENTSIMPLECOMPANY"`
				} `xml:"OPENTALLYSIMPLECOMPANYOBJ"`
			} `xml:"COLLECTION"`
		} `xml:"DATA"`
	} `xml:"BODY"`
}

func parseStartupEnvironmentXML(raw []byte) (*Environment, error) {
	var parsed envProbeXMLResp
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("tally: parse startup probe XML: %w", err)
	}
	if strings.TrimSpace(parsed.LineError) != "" {
		return nil, fmt.Errorf("tally: startup probe error: %s", strings.TrimSpace(parsed.LineError))
	}
	if len(parsed.Body.Data.Collection.Objects) == 0 {
		return nil, errors.New("tally: startup probe returned empty environment object")
	}
	o := parsed.Body.Data.Collection.Objects[0]
	env := &Environment{
		AppName:              strings.TrimSpace(o.AppName),
		AppVersion:           strings.TrimSpace(o.AppVersion),
		SerialNumber:         strings.TrimSpace(o.SerialNumber),
		IsEducationalMode:    parseYesNo(o.IsEducationalMode),
		IsSilver:             parseYesNo(o.IsSilver),
		IsGold:               parseYesNo(o.IsGold),
		ActiveCompany:        strings.TrimSpace(o.ActiveCompany),
		CurrentSimpleCompany: strings.TrimSpace(o.CurrentSimpleCompany),
	}
	switch {
	case env.IsEducationalMode:
		env.Edition = "Educational"
	case env.IsGold:
		env.Edition = "Gold"
	case env.IsSilver:
		env.Edition = "Silver"
	default:
		env.Edition = "Unknown"
	}
	// Group Company guard: ActiveCompany is loaded in Tally UI, yet $$CurrentSimpleCompany is empty.
	if env.ActiveCompany != "" && env.CurrentSimpleCompany == "" {
		env.IsGroupCompany = true
	}
	env.SchemaProfile = DetectSchemaProfile(env.AppName, env.AppVersion)
	return env, nil
}

func parseCurrentSimpleCompanyXML(raw []byte) (string, error) {
	var parsed envProbeXMLResp
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("tally: parse simple company probe XML: %w", err)
	}
	if strings.TrimSpace(parsed.LineError) != "" {
		return "", fmt.Errorf("tally: simple company probe error: %s", strings.TrimSpace(parsed.LineError))
	}
	if len(parsed.Body.Data.Collection.SimpleObjects) > 0 {
		return strings.TrimSpace(parsed.Body.Data.Collection.SimpleObjects[0].CurrentSimpleCompany), nil
	}
	if len(parsed.Body.Data.Collection.Objects) > 0 {
		return strings.TrimSpace(parsed.Body.Data.Collection.Objects[0].CurrentSimpleCompany), nil
	}
	return "", nil
}

func parseYesNo(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "yes", "true", "1":
		return true
	default:
		return false
	}
}
