package tally

import (
	"context"
	"sync"
	"time"
)

// Priority defines TallyGate's strict single-flight queue priority tiers.
// Lower numeric values execute first: WRITE (0) > LIGHT_READ (1) > HEAVY_READ (2).
type Priority int

const (
	PriorityWrite     Priority = 0
	PriorityLightRead Priority = 1
	PriorityHeavyRead Priority = 2
)

// CircuitState tracks TallyGate's failure breaker state.
type CircuitState string

const (
	CircuitClosed   CircuitState = "closed"
	CircuitOpen     CircuitState = "open"
	CircuitHalfOpen CircuitState = "half_open"
)

// GateConfig configures TallyGate single-flight pacing and circuit breaking.
type GateConfig struct {
	MinSpacing       time.Duration
	FailureThreshold int
	Cooldown         time.Duration
	Now              func() time.Time
	HalfOpenProbe    func(ctx context.Context) error
}

// DefaultGateConfig returns production-hardened defaults (500ms pacing, 3 failures / 10s cooldown).
func DefaultGateConfig() GateConfig {
	return GateConfig{
		MinSpacing:       500 * time.Millisecond,
		FailureThreshold: 3,
		Cooldown:         10 * time.Second,
		Now:              time.Now,
	}
}

type gateWaiter struct {
	priority Priority
	seq      uint64
	grant    chan struct{}
	canceled bool
}

// TallyGate enforces max_concurrency=1 against Tally's single-threaded HTTP listener,
// strict priority scheduling (WRITE > LIGHT_READ > HEAVY_READ), minimum inter-request spacing,
// write pausing for quiescent backups, and a 3-failure / 10s cooldown circuit breaker.
type TallyGate struct {
	mu               sync.Mutex
	minSpacing       time.Duration
	failureThreshold int
	cooldown         time.Duration
	nowFn            func() time.Time
	halfOpenProbe    func(ctx context.Context) error

	busy          bool
	writesPaused  bool
	lastFinished  time.Time
	seqCounter    uint64
	queues        [3][]*gateWaiter
	state         CircuitState
	failures      int
	openedAt      time.Time
	probing       bool
}

// NewTallyGate creates a single-flight priority bulkhead with the supplied configuration.
func NewTallyGate(cfg GateConfig) *TallyGate {
	if cfg.MinSpacing < 0 {
		cfg.MinSpacing = 500 * time.Millisecond
	}
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = 3
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = 10 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &TallyGate{
		minSpacing:       cfg.MinSpacing,
		failureThreshold: cfg.FailureThreshold,
		cooldown:         cfg.Cooldown,
		nowFn:            cfg.Now,
		halfOpenProbe:    cfg.HalfOpenProbe,
		state:            CircuitClosed,
	}
}

// SetHalfOpenProbe configures the $$CurrentSimpleCompany recovery probe invoked when half-open.
func (g *TallyGate) SetHalfOpenProbe(fn func(ctx context.Context) error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.halfOpenProbe = fn
}

// PauseWrites holds PriorityWrite operations while allowing read probes (e.g., backup quiescence).
func (g *TallyGate) PauseWrites() {
	g.mu.Lock()
	g.writesPaused = true
	g.mu.Unlock()
}

// ResumeWrites re-enables PriorityWrite operations and wakes queued writers if idle.
func (g *TallyGate) ResumeWrites() {
	g.mu.Lock()
	g.writesPaused = false
	if !g.busy {
		g.dispatchLocked()
	}
	g.mu.Unlock()
}

// CircuitState returns the current circuit breaker state and consecutive failure count.
func (g *TallyGate) CircuitState() (CircuitState, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state == CircuitOpen && g.nowFn().Sub(g.openedAt) >= g.cooldown {
		return CircuitHalfOpen, g.failures
	}
	return g.state, g.failures
}

// Do executes op exclusively under TallyGate's single-flight bulkhead, priority queue,
// pacing window, and circuit breaker. When the circuit is open and cooldown has elapsed,
// the configured HalfOpenProbe ($$CurrentSimpleCompany) runs before op.
func (g *TallyGate) Do(ctx context.Context, priority Priority, op func(ctx context.Context) error) error {
	return g.do(ctx, priority, false, op)
}

// DoDirectProbe executes op under TallyGate's single-flight bulkhead, priority queue,
// pacing window, and circuit breaker, using op itself as the half-open recovery probe
// when cooldown has elapsed (bypassing HalfOpenProbe). Used by Client.Ping so offline->online
// recovery fires zero TDL XML calls before BootGraceSeconds elapses.
func (g *TallyGate) DoDirectProbe(ctx context.Context, priority Priority, op func(ctx context.Context) error) error {
	return g.do(ctx, priority, true, op)
}

func (g *TallyGate) do(ctx context.Context, priority Priority, selfProbe bool, op func(ctx context.Context) error) error {
	if priority < PriorityWrite || priority > PriorityHeavyRead {
		priority = PriorityHeavyRead
	}
	if err := g.acquire(ctx, priority); err != nil {
		return err
	}
	defer g.release()

	// Enforce minimum spacing between consecutive Tally HTTP calls.
	if err := g.waitForSpacing(ctx); err != nil {
		return err
	}

	if selfProbe {
		return g.runSelfProbe(ctx, op)
	}

	// Enforce circuit breaker and half-open recovery probe.
	if err := g.checkCircuitAndProbe(ctx); err != nil {
		return err
	}

	err := op(ctx)
	g.recordOutcome(err)
	return err
}

func (g *TallyGate) runSelfProbe(ctx context.Context, op func(ctx context.Context) error) error {
	g.mu.Lock()
	state := g.state
	openedAt := g.openedAt
	cooldown := g.cooldown
	now := g.nowFn()

	if state == CircuitOpen {
		if now.Sub(openedAt) < cooldown {
			g.mu.Unlock()
			return ErrCircuitOpen
		}
		g.state = CircuitHalfOpen
		g.probing = true
		g.mu.Unlock()

		err := op(ctx)
		if err != nil {
			g.mu.Lock()
			g.state = CircuitOpen
			g.openedAt = g.nowFn()
			g.probing = false
			g.mu.Unlock()
			if IsTransportError(err) {
				return ErrCircuitOpen
			}
			return err
		}

		g.mu.Lock()
		g.state = CircuitClosed
		g.failures = 0
		g.probing = false
		g.mu.Unlock()
		return nil
	}
	g.mu.Unlock()

	err := op(ctx)
	g.recordOutcome(err)
	return err
}

func (g *TallyGate) acquire(ctx context.Context, priority Priority) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	g.mu.Lock()
	if !g.busy && !(priority == PriorityWrite && g.writesPaused) {
		g.busy = true
		g.mu.Unlock()
		return nil
	}

	g.seqCounter++
	w := &gateWaiter{
		priority: priority,
		seq:      g.seqCounter,
		grant:    make(chan struct{}),
	}
	g.queues[priority] = append(g.queues[priority], w)
	g.mu.Unlock()

	select {
	case <-w.grant:
		return nil
	case <-ctx.Done():
		g.mu.Lock()
		select {
		case <-w.grant:
			// We were granted right as ctx cancelled; pass slot to next waiter.
			g.dispatchLocked()
		default:
			w.canceled = true
		}
		g.mu.Unlock()
		return ctx.Err()
	}
}

func (g *TallyGate) release() {
	g.mu.Lock()
	g.lastFinished = g.nowFn()
	g.dispatchLocked()
	g.mu.Unlock()
}

func (g *TallyGate) dispatchLocked() {
	for prio := PriorityWrite; prio <= PriorityHeavyRead; prio++ {
		if prio == PriorityWrite && g.writesPaused {
			continue
		}
		q := g.queues[prio]
		for len(q) > 0 {
			w := q[0]
			q = q[1:]
			if w.canceled {
				continue
			}
			g.queues[prio] = q
			g.busy = true
			close(w.grant)
			return
		}
		g.queues[prio] = q
	}
	g.busy = false
}

func (g *TallyGate) waitForSpacing(ctx context.Context) error {
	g.mu.Lock()
	spacing := g.minSpacing
	last := g.lastFinished
	now := g.nowFn()
	g.mu.Unlock()

	if spacing <= 0 || last.IsZero() {
		return nil
	}
	elapsed := now.Sub(last)
	if elapsed >= spacing {
		return nil
	}
	remaining := spacing - elapsed
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g *TallyGate) checkCircuitAndProbe(ctx context.Context) error {
	g.mu.Lock()
	state := g.state
	openedAt := g.openedAt
	cooldown := g.cooldown
	probe := g.halfOpenProbe
	now := g.nowFn()

	if state == CircuitOpen {
		if now.Sub(openedAt) < cooldown {
			g.mu.Unlock()
			return ErrCircuitOpen
		}
		g.state = CircuitHalfOpen
		g.probing = true
		g.mu.Unlock()

		if probe != nil {
			if err := probe(ctx); err != nil {
				g.mu.Lock()
				g.state = CircuitOpen
				g.openedAt = g.nowFn()
				g.probing = false
				g.mu.Unlock()
				return ErrCircuitOpen
			}
			// Recovery probe succeeded: close circuit and respect pacing before the actual operation.
			g.mu.Lock()
			g.state = CircuitClosed
			g.failures = 0
			g.probing = false
			g.lastFinished = g.nowFn()
			g.mu.Unlock()
			if err := g.waitForSpacing(ctx); err != nil {
				return err
			}
			return nil
		}

		g.mu.Lock()
		g.state = CircuitClosed
		g.failures = 0
		g.probing = false
		g.mu.Unlock()
		return nil
	}

	g.mu.Unlock()
	return nil
}

func (g *TallyGate) recordOutcome(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if err == nil {
		g.failures = 0
		g.state = CircuitClosed
		return
	}
	if !IsTransportError(err) {
		// Logical XML / Tally business errors do not trip the transport circuit breaker.
		return
	}
	g.failures++
	if g.failures >= g.failureThreshold {
		g.state = CircuitOpen
		g.openedAt = g.nowFn()
	}
}
