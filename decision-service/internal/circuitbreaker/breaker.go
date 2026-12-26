package circuitbreaker

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"fastgate/decision-service/internal/metrics"

	"github.com/rs/zerolog/log"
)

var (
	// ErrCircuitOpen is returned when requests are rejected because the circuit is open.
	ErrCircuitOpen = errors.New("circuit breaker open")
	// ErrHalfOpenProbeLimit is returned when concurrent half-open probes reach SuccessThreshold.
	ErrHalfOpenProbeLimit = errors.New("circuit breaker half-open probe limit reached")
)

// State represents the circuit breaker state
type State int32

const (
	// StateClosed - normal operation, requests flow through
	StateClosed State = iota
	// StateOpen - circuit is open, requests fail fast
	StateOpen
	// StateHalfOpen - testing if backend recovered
	StateHalfOpen
)

func (s State) String() string {
	switch s {
	case StateClosed:
		return "closed"
	case StateOpen:
		return "open"
	case StateHalfOpen:
		return "half-open"
	default:
		return "unknown"
	}
}

// Config holds circuit breaker configuration.
// Failures are tracked consecutively until a success resets the failure count
// or FailureThreshold is reached with at least MinimumRequestThreshold requests seen.
type Config struct {
	// FailureThreshold is the number of consecutive failures before opening
	FailureThreshold int
	// SuccessThreshold is the number of consecutive successes in half-open before closing
	SuccessThreshold int
	// Timeout is how long to wait in open state before attempting half-open
	Timeout time.Duration
	// MinimumRequestThreshold is minimum requests seen in closed state before tripping
	MinimumRequestThreshold int
}

// DefaultConfig returns sensible defaults for a circuit breaker
func DefaultConfig() Config {
	return Config{
		FailureThreshold:        5,                // Open after 5 consecutive failures
		SuccessThreshold:        2,                // Close after 2 consecutive successes
		Timeout:                 30 * time.Second, // Try recovery after 30s
		MinimumRequestThreshold: 3,                // Need at least 3 requests to trip
	}
}

// CircuitBreaker implements the circuit breaker pattern for a single backend
type CircuitBreaker struct {
	name   string
	config Config

	state         atomic.Int32  // State (using atomic for lock-free reads)
	failures      atomic.Int64  // Consecutive failure count (Int64 to prevent overflow)
	successes     atomic.Int64  // Consecutive success count (in half-open)
	requests      atomic.Int64  // Total requests in closed state; active probes in half-open
	lastFailTime  atomic.Int64  // Unix nano timestamp of last failure
	lastStateTime atomic.Int64  // Unix nano timestamp of last state change
	generation    atomic.Uint64 // Monotonic generation incremented on every state transition and Reset

	mu sync.RWMutex // Protects state transitions and half-open probe reservations
}

// New creates a new circuit breaker for a backend
func New(name string, config Config) *CircuitBreaker {
	now := time.Now()
	cb := &CircuitBreaker{
		name:   name,
		config: config,
	}
	cb.state.Store(int32(StateClosed))
	cb.lastStateTime.Store(now.UnixNano())
	cb.lastFailTime.Store(now.UnixNano()) // Initialize to prevent edge case on first failure

	// Initialize Prometheus metric
	metrics.ProxyCircuitState.WithLabelValues(name).Set(float64(StateClosed))

	return cb
}

// Allow checks if a request is allowed to proceed.
// Returns needsRelease=true if the caller must call Release() when done.
func (cb *CircuitBreaker) Allow() (needsRelease bool, err error) {
	_, needsRelease, err = cb.AllowWithGen()
	return needsRelease, err
}

// AllowWithGen checks if a request is allowed to proceed and returns the breaker generation
// so ReleaseGen/RecordSuccessGen/RecordFailureGen ignore stale completions across transitions.
func (cb *CircuitBreaker) AllowWithGen() (gen uint64, needsRelease bool, err error) {
	cb.mu.RLock()
	if State(cb.state.Load()) == StateClosed {
		gen = cb.generation.Load()
		cb.requests.Add(1)
		cb.mu.RUnlock()
		return gen, false, nil
	}
	cb.mu.RUnlock()

	cb.mu.Lock()
	switch State(cb.state.Load()) {
	case StateClosed:
		gen = cb.generation.Load()
		cb.requests.Add(1)
		cb.mu.Unlock()
		return gen, false, nil

	case StateOpen:
		now := time.Now()
		lastFail := time.Unix(0, cb.lastFailTime.Load())
		if now.Sub(lastFail) >= cb.config.Timeout {
			cb.transitionTo(StateHalfOpen)
			cb.requests.Store(1)
			gen = cb.generation.Load()
			cb.mu.Unlock()
			metrics.ProxyCircuitHalfOpenProbes.WithLabelValues(cb.name).Inc()
			return gen, true, nil
		}
		cb.mu.Unlock()
		return 0, false, ErrCircuitOpen

	case StateHalfOpen:
		limit := cb.config.SuccessThreshold
		if limit <= 0 {
			limit = 1
		}
		cur := cb.requests.Load()
		if int(cur) >= limit {
			cb.mu.Unlock()
			return 0, false, ErrHalfOpenProbeLimit
		}
		cb.requests.Store(cur + 1)
		gen = cb.generation.Load()
		cb.mu.Unlock()
		metrics.ProxyCircuitHalfOpenProbes.WithLabelValues(cb.name).Inc()
		return gen, true, nil

	default:
		cb.mu.Unlock()
		return 0, false, ErrCircuitOpen
	}
}

// Release decrements the active half-open probe counter.
// Prefer ReleaseGen so stale probes from prior generations cannot decrement a new generation.
func (cb *CircuitBreaker) Release() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if State(cb.state.Load()) == StateHalfOpen {
		if cb.requests.Load() > 0 {
			cb.requests.Add(-1)
		}
	}
}

// ReleaseGen decrements the active half-open probe counter only if gen matches
// the current breaker generation.
func (cb *CircuitBreaker) ReleaseGen(gen uint64) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.generation.Load() != gen {
		return
	}
	if State(cb.state.Load()) == StateHalfOpen {
		if cb.requests.Load() > 0 {
			cb.requests.Add(-1)
		}
	}
}

// RecordSuccess records a successful request.
func (cb *CircuitBreaker) RecordSuccess() {
	cb.mu.RLock()
	if State(cb.state.Load()) == StateClosed {
		if cb.failures.Load() != 0 {
			cb.failures.Store(0)
		}
		cb.mu.RUnlock()
		return
	}
	cb.mu.RUnlock()

	cb.mu.Lock()
	cb.recordSuccessLocked()
	cb.mu.Unlock()
}

// RecordSuccessGen records a successful request only if gen matches the current generation.
func (cb *CircuitBreaker) RecordSuccessGen(gen uint64) {
	cb.mu.RLock()
	if cb.generation.Load() != gen {
		cb.mu.RUnlock()
		return
	}
	if State(cb.state.Load()) == StateClosed {
		if cb.failures.Load() != 0 {
			cb.failures.Store(0)
		}
		cb.mu.RUnlock()
		return
	}
	cb.mu.RUnlock()

	cb.mu.Lock()
	if cb.generation.Load() == gen {
		cb.recordSuccessLocked()
	}
	cb.mu.Unlock()
}

func (cb *CircuitBreaker) recordSuccessLocked() {
	switch State(cb.state.Load()) {
	case StateClosed:
		cb.failures.Store(0)

	case StateHalfOpen:
		successes := cb.successes.Add(1)
		if int(successes) >= cb.config.SuccessThreshold {
			cb.transitionTo(StateClosed)
			log.Info().
				Str("backend", cb.name).
				Int("successes", int(successes)).
				Msg("circuit breaker recovered")
		}

	case StateOpen:
		log.Warn().
			Str("backend", cb.name).
			Msg("received success while circuit breaker open")
	}
}

// RecordFailure records a failed request.
func (cb *CircuitBreaker) RecordFailure() {
	cb.mu.Lock()
	cb.recordFailureLocked()
	cb.mu.Unlock()
}

// RecordFailureGen records a failed request only if gen matches the current generation.
func (cb *CircuitBreaker) RecordFailureGen(gen uint64) {
	cb.mu.Lock()
	if cb.generation.Load() == gen {
		cb.recordFailureLocked()
	}
	cb.mu.Unlock()
}

func (cb *CircuitBreaker) recordFailureLocked() {
	cb.lastFailTime.Store(time.Now().UnixNano())

	switch State(cb.state.Load()) {
	case StateClosed:
		failures := cb.failures.Add(1)
		requests := cb.requests.Load()
		if int(failures) >= cb.config.FailureThreshold &&
			int(requests) >= cb.config.MinimumRequestThreshold {
			cb.transitionTo(StateOpen)
			log.Error().
				Str("backend", cb.name).
				Int("failures", int(failures)).
				Int("requests", int(requests)).
				Msg("circuit breaker opened")
		}

	case StateHalfOpen:
		cb.transitionTo(StateOpen)
		log.Warn().
			Str("backend", cb.name).
			Msg("circuit breaker reopened after half-open failure")

	case StateOpen:
		failures := cb.failures.Add(1)
		log.Debug().
			Str("backend", cb.name).
			Int("failures", int(failures)).
			Msg("circuit breaker remains open")
	}
}

// transitionTo changes the circuit breaker state (caller must hold cb.mu lock).
// Counters are reset and generation incremented before publishing the new state.
func (cb *CircuitBreaker) transitionTo(newState State) {
	oldState := State(cb.state.Load())

	// Reset counters and advance generation before publishing new state.
	cb.requests.Store(0)
	if newState == StateHalfOpen || newState == StateClosed {
		cb.successes.Store(0)
	}
	if newState == StateClosed {
		cb.failures.Store(0)
	}
	cb.generation.Add(1)
	cb.lastStateTime.Store(time.Now().UnixNano())
	cb.state.Store(int32(newState))

	// Update Prometheus metrics
	metrics.ProxyCircuitState.WithLabelValues(cb.name).Set(float64(newState))
	metrics.ProxyCircuitTransitions.WithLabelValues(cb.name, oldState.String(), newState.String()).Inc()

	if newState == StateOpen {
		metrics.ProxyCircuitOpens.WithLabelValues(cb.name).Inc()
	}

	log.Info().
		Str("backend", cb.name).
		Str("old_state", oldState.String()).
		Str("new_state", newState.String()).
		Msg("circuit breaker state transition")
}

// State returns the current circuit breaker state
func (cb *CircuitBreaker) State() State {
	return State(cb.state.Load())
}

// ReadyToProbe reports whether the breaker is not open or its open timeout has
// elapsed so a probe may be attempted without waiting for prior visitor traffic.
func (cb *CircuitBreaker) ReadyToProbe(now time.Time) bool {
	if State(cb.state.Load()) != StateOpen {
		return true
	}
	lastFail := time.Unix(0, cb.lastFailTime.Load())
	return now.Sub(lastFail) >= cb.config.Timeout
}

// Stats returns current circuit breaker statistics
func (cb *CircuitBreaker) Stats() Stats {
	return Stats{
		Name:             cb.name,
		State:            State(cb.state.Load()),
		Failures:         int(cb.failures.Load()),
		Successes:        int(cb.successes.Load()),
		Requests:         int(cb.requests.Load()),
		LastFailTime:     time.Unix(0, cb.lastFailTime.Load()),
		LastStateTime:    time.Unix(0, cb.lastStateTime.Load()),
		FailureThreshold: cb.config.FailureThreshold,
		SuccessThreshold: cb.config.SuccessThreshold,
		Timeout:          cb.config.Timeout,
	}
}

// Stats holds circuit breaker statistics
type Stats struct {
	Name             string
	State            State
	Failures         int
	Successes        int
	Requests         int
	LastFailTime     time.Time
	LastStateTime    time.Time
	FailureThreshold int
	SuccessThreshold int
	Timeout          time.Duration
}

// Reset resets the circuit breaker to closed state (for testing/admin)
func (cb *CircuitBreaker) Reset() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	now := time.Now().UnixNano()
	cb.failures.Store(0)
	cb.successes.Store(0)
	cb.requests.Store(0)
	cb.generation.Add(1)
	cb.lastStateTime.Store(now)
	cb.lastFailTime.Store(now) // Reset to prevent stale timestamps
	cb.state.Store(int32(StateClosed))

	metrics.ProxyCircuitState.WithLabelValues(cb.name).Set(float64(StateClosed))

	log.Info().
		Str("backend", cb.name).
		Msg("circuit breaker manually reset")
}

// Manager manages multiple circuit breakers (one per backend)
type Manager struct {
	config   Config
	breakers sync.Map // map[string]*CircuitBreaker
}

// NewManager creates a new circuit breaker manager
func NewManager(config Config) *Manager {
	return &Manager{
		config: config,
	}
}

// GetOrCreate returns the circuit breaker for a backend, creating if needed
func (m *Manager) GetOrCreate(backend string) *CircuitBreaker {
	// Fast path: breaker exists
	if val, ok := m.breakers.Load(backend); ok {
		return val.(*CircuitBreaker)
	}

	// Slow path: create new breaker
	cb := New(backend, m.config)
	actual, loaded := m.breakers.LoadOrStore(backend, cb)

	if !loaded {
		log.Info().
			Str("backend", backend).
			Int("failure_threshold", m.config.FailureThreshold).
			Int("success_threshold", m.config.SuccessThreshold).
			Dur("timeout", m.config.Timeout).
			Msg("created circuit breaker")
	}

	return actual.(*CircuitBreaker)
}

// GetAll returns all circuit breakers
func (m *Manager) GetAll() map[string]*CircuitBreaker {
	result := make(map[string]*CircuitBreaker)
	m.breakers.Range(func(key, value interface{}) bool {
		result[key.(string)] = value.(*CircuitBreaker)
		return true
	})
	return result
}

// Reset resets all circuit breakers
func (m *Manager) Reset() {
	m.breakers.Range(func(key, value interface{}) bool {
		value.(*CircuitBreaker).Reset()
		return true
	})
}
