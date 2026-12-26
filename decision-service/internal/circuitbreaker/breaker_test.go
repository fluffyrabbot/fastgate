package circuitbreaker

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Test circuit breaker starts in closed state
func TestNew_InitialState(t *testing.T) {
	config := DefaultConfig()
	cb := New("test-backend", config)

	if cb.State() != StateClosed {
		t.Errorf("expected initial state to be closed, got %v", cb.State())
	}

	stats := cb.Stats()
	if stats.Failures != 0 || stats.Successes != 0 || stats.Requests != 0 {
		t.Errorf("expected zero counters, got failures=%d, successes=%d, requests=%d",
			stats.Failures, stats.Successes, stats.Requests)
	}
}

// Test circuit breaker allows requests in closed state
func TestAllow_ClosedState(t *testing.T) {
	config := DefaultConfig()
	cb := New("test-backend", config)

	if _, err := cb.Allow(); err != nil {
		t.Errorf("expected closed circuit to allow request, got error: %v", err)
	}

	if cb.requests.Load() != 1 {
		t.Errorf("expected request count to be 1, got %d", cb.requests.Load())
	}
}

// Test circuit breaker opens after failure threshold
func TestCircuitOpens_AfterFailures(t *testing.T) {
	config := Config{
		FailureThreshold:        3,
		SuccessThreshold:        2,
		Timeout:                 5 * time.Second,
		MinimumRequestThreshold: 3,
	}
	cb := New("test-backend", config)

	for i := 0; i < 3; i++ {
		if _, err := cb.Allow(); err != nil {
			t.Fatalf("unexpected error on request %d: %v", i, err)
		}
	}

	for i := 0; i < 3; i++ {
		cb.RecordFailure()
	}

	if cb.State() != StateOpen {
		t.Errorf("expected circuit to be open after %d failures, got state: %v",
			config.FailureThreshold, cb.State())
	}

	if _, err := cb.Allow(); !errors.Is(err, ErrCircuitOpen) {
		t.Errorf("expected ErrCircuitOpen, got: %v", err)
	}
}

// Test circuit breaker doesn't open with insufficient requests
func TestCircuitDoesNotOpen_InsufficientRequests(t *testing.T) {
	config := Config{
		FailureThreshold:        3,
		SuccessThreshold:        2,
		Timeout:                 5 * time.Second,
		MinimumRequestThreshold: 10,
	}
	cb := New("test-backend", config)

	for i := 0; i < 3; i++ {
		cb.Allow()
		cb.RecordFailure()
	}

	if cb.State() != StateClosed {
		t.Errorf("expected circuit to remain closed with insufficient requests, got: %v", cb.State())
	}
}

// Test circuit breaker transitions to half-open after timeout
func TestCircuitHalfOpen_AfterTimeout(t *testing.T) {
	config := Config{
		FailureThreshold:        2,
		SuccessThreshold:        2,
		Timeout:                 100 * time.Millisecond,
		MinimumRequestThreshold: 2,
	}
	cb := New("test-backend", config)

	for i := 0; i < 2; i++ {
		cb.Allow()
	}
	cb.RecordFailure()
	cb.RecordFailure()

	if cb.State() != StateOpen {
		t.Fatal("circuit should be open")
	}

	time.Sleep(150 * time.Millisecond)

	if _, err := cb.Allow(); err != nil {
		t.Errorf("expected circuit to allow request after timeout, got error: %v", err)
	}

	if cb.State() != StateHalfOpen {
		t.Errorf("expected circuit to be half-open after timeout, got: %v", cb.State())
	}
}

// Test circuit breaker closes after success threshold in half-open
func TestCircuitCloses_AfterSuccesses(t *testing.T) {
	config := Config{
		FailureThreshold:        2,
		SuccessThreshold:        2,
		Timeout:                 50 * time.Millisecond,
		MinimumRequestThreshold: 2,
	}
	cb := New("test-backend", config)

	for i := 0; i < 2; i++ {
		cb.Allow()
	}
	cb.RecordFailure()
	cb.RecordFailure()

	time.Sleep(100 * time.Millisecond)
	cb.Allow()

	if cb.State() != StateHalfOpen {
		t.Fatalf("expected half-open state, got: %v", cb.State())
	}

	cb.RecordSuccess()
	if cb.State() != StateHalfOpen {
		t.Error("circuit should remain half-open after first success")
	}

	cb.RecordSuccess()
	if cb.State() != StateClosed {
		t.Errorf("expected circuit to close after %d successes, got: %v",
			config.SuccessThreshold, cb.State())
	}

	if _, err := cb.Allow(); err != nil {
		t.Errorf("closed circuit should allow requests, got error: %v", err)
	}
}

// Test circuit breaker reopens on failure in half-open
func TestCircuitReopens_OnHalfOpenFailure(t *testing.T) {
	config := Config{
		FailureThreshold:        2,
		SuccessThreshold:        2,
		Timeout:                 50 * time.Millisecond,
		MinimumRequestThreshold: 2,
	}
	cb := New("test-backend", config)

	for i := 0; i < 2; i++ {
		cb.Allow()
	}
	cb.RecordFailure()
	cb.RecordFailure()

	time.Sleep(100 * time.Millisecond)
	cb.Allow()

	if cb.State() != StateHalfOpen {
		t.Fatalf("expected half-open state, got: %v", cb.State())
	}

	cb.RecordFailure()

	if cb.State() != StateOpen {
		t.Errorf("expected circuit to reopen on half-open failure, got: %v", cb.State())
	}
}

// Test success resets failure counter in closed state
func TestSuccess_ResetsFailures(t *testing.T) {
	config := Config{
		FailureThreshold:        3,
		SuccessThreshold:        2,
		Timeout:                 5 * time.Second,
		MinimumRequestThreshold: 3,
	}
	cb := New("test-backend", config)

	for i := 0; i < 3; i++ {
		cb.Allow()
	}
	cb.RecordFailure()
	cb.RecordFailure()

	if cb.failures.Load() != 2 {
		t.Errorf("expected 2 failures, got %d", cb.failures.Load())
	}

	cb.RecordSuccess()

	if cb.failures.Load() != 0 {
		t.Errorf("expected failures to be reset to 0, got %d", cb.failures.Load())
	}

	if cb.State() != StateClosed {
		t.Errorf("expected circuit to remain closed, got: %v", cb.State())
	}
}

// Test Half-Open probe limit strictly enforced across concurrent open->half-open transition
func TestHalfOpen_ConcurrentProbeLimitAndStaleRelease(t *testing.T) {
	const successThreshold = 2
	cb := New("race-backend", Config{
		FailureThreshold:        2,
		SuccessThreshold:        successThreshold,
		Timeout:                 25 * time.Millisecond,
		MinimumRequestThreshold: 2,
	})

	// Open the circuit.
	cb.Allow()
	cb.Allow()
	cb.RecordFailure()
	cb.RecordFailure()
	if cb.State() != StateOpen {
		t.Fatalf("expected open, got %v", cb.State())
	}

	time.Sleep(40 * time.Millisecond)

	// Hammer AllowWithGen concurrently across open -> half-open transition without releasing yet.
	const workers = 64
	var wg sync.WaitGroup
	start := make(chan struct{})
	var admitted atomic.Int64
	var probeLimitErrs atomic.Int64
	gens := make(chan uint64, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			gen, needsRelease, err := cb.AllowWithGen()
			if err != nil {
				if errors.Is(err, ErrHalfOpenProbeLimit) {
					probeLimitErrs.Add(1)
				}
				return
			}
			if !needsRelease {
				t.Errorf("expected needsRelease=true during half-open transition")
				return
			}
			admitted.Add(1)
			gens <- gen
		}()
	}
	close(start)
	wg.Wait()
	close(gens)

	if admitted.Load() != successThreshold {
		t.Fatalf("admitted %d concurrent half-open probes, want strictly %d", admitted.Load(), successThreshold)
	}
	if probeLimitErrs.Load() != workers-successThreshold {
		t.Fatalf("got %d ErrHalfOpenProbeLimit, want %d", probeLimitErrs.Load(), workers-successThreshold)
	}

	var staleGen uint64
	for g := range gens {
		staleGen = g
	}

	// Reopen and advance into a brand-new half-open generation.
	cb.RecordFailureGen(staleGen)
	if cb.State() != StateOpen {
		t.Fatalf("expected reopened state, got %v", cb.State())
	}
	time.Sleep(40 * time.Millisecond)

	newGen, needsRelease, err := cb.AllowWithGen()
	if err != nil || !needsRelease {
		t.Fatalf("expected new half-open probe, got gen=%d needsRelease=%v err=%v", newGen, needsRelease, err)
	}
	if newGen == staleGen {
		t.Fatalf("expected generation to advance beyond %d", staleGen)
	}

	// Stale ReleaseGen/RecordFailureGen/RecordSuccessGen must all be no-ops.
	cb.ReleaseGen(staleGen)
	cb.RecordFailureGen(staleGen)
	cb.RecordSuccessGen(staleGen)
	if cb.State() != StateHalfOpen {
		t.Fatalf("stale call mutated state to %v", cb.State())
	}
	if got := cb.requests.Load(); got != 1 {
		t.Fatalf("stale ReleaseGen changed active probe count to %d, want 1", got)
	}
	if got := cb.successes.Load(); got != 0 {
		t.Fatalf("stale RecordSuccessGen changed successes to %d, want 0", got)
	}

	cb.ReleaseGen(newGen)
	if got := cb.requests.Load(); got != 0 {
		t.Fatalf("matching ReleaseGen left active probe count %d, want 0", got)
	}
}

// Test ReadyToProbe reports readiness accurately without mutating state.
func TestReadyToProbe(t *testing.T) {
	cb := New("ready-backend", Config{
		FailureThreshold:        2,
		SuccessThreshold:        1,
		Timeout:                 100 * time.Millisecond,
		MinimumRequestThreshold: 2,
	})

	if !cb.ReadyToProbe(time.Now()) {
		t.Fatal("closed circuit must be ready to probe")
	}

	cb.Allow()
	cb.Allow()
	cb.RecordFailure()
	cb.RecordFailure()
	if cb.State() != StateOpen {
		t.Fatalf("expected open, got %v", cb.State())
	}

	lastFail := cb.Stats().LastFailTime
	if cb.ReadyToProbe(lastFail.Add(50 * time.Millisecond)) {
		t.Fatal("open circuit before timeout must not be ready to probe")
	}
	if !cb.ReadyToProbe(lastFail.Add(100 * time.Millisecond)) {
		t.Fatal("open circuit at timeout must be ready to probe")
	}
	if cb.State() != StateOpen {
		t.Fatalf("ReadyToProbe must be side-effect free, got state %v", cb.State())
	}
}

// Test concurrent access safety
func TestConcurrentAccess(t *testing.T) {
	config := Config{
		FailureThreshold:        10,
		SuccessThreshold:        5,
		Timeout:                 100 * time.Millisecond,
		MinimumRequestThreshold: 5,
	}
	cb := New("test-backend", config)

	var wg sync.WaitGroup
	concurrency := 100

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gen, needsRelease, err := cb.AllowWithGen()
			if err == nil && needsRelease {
				defer cb.ReleaseGen(gen)
			}
		}()
	}

	for i := 0; i < concurrency/2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cb.RecordSuccess()
		}()
	}

	for i := 0; i < concurrency/2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cb.RecordFailure()
		}()
	}

	wg.Wait()

	state := cb.State()
	if state != StateClosed && state != StateOpen && state != StateHalfOpen {
		t.Errorf("invalid circuit state after concurrent access: %v", state)
	}
}

// Test Manager GetOrCreate
func TestManager_GetOrCreate(t *testing.T) {
	config := DefaultConfig()
	manager := NewManager(config)

	cb1 := manager.GetOrCreate("backend-1")
	cb2 := manager.GetOrCreate("backend-1")

	if cb1 != cb2 {
		t.Error("expected GetOrCreate to return same instance for same backend")
	}

	cb3 := manager.GetOrCreate("backend-2")
	if cb3 == cb1 {
		t.Error("expected GetOrCreate to return different instances for different backends")
	}
}

// Test Manager GetAll
func TestManager_GetAll(t *testing.T) {
	config := DefaultConfig()
	manager := NewManager(config)

	backends := []string{"backend-1", "backend-2", "backend-3"}
	for _, backend := range backends {
		manager.GetOrCreate(backend)
	}

	all := manager.GetAll()
	if len(all) != len(backends) {
		t.Errorf("expected %d circuit breakers, got %d", len(backends), len(all))
	}

	for _, backend := range backends {
		if _, ok := all[backend]; !ok {
			t.Errorf("missing circuit breaker for backend: %s", backend)
		}
	}
}

// Test Manager Reset
func TestManager_Reset(t *testing.T) {
	config := Config{
		FailureThreshold:        2,
		SuccessThreshold:        2,
		Timeout:                 5 * time.Second,
		MinimumRequestThreshold: 2,
	}
	manager := NewManager(config)

	cb := manager.GetOrCreate("backend-1")
	for i := 0; i < 2; i++ {
		cb.Allow()
	}
	cb.RecordFailure()
	cb.RecordFailure()

	if cb.State() != StateOpen {
		t.Fatal("circuit should be open")
	}

	manager.Reset()

	if cb.State() != StateClosed {
		t.Errorf("expected circuit to be closed after reset, got: %v", cb.State())
	}
}

// Test Reset method
func TestReset(t *testing.T) {
	config := Config{
		FailureThreshold:        2,
		SuccessThreshold:        2,
		Timeout:                 5 * time.Second,
		MinimumRequestThreshold: 2,
	}
	cb := New("test-backend", config)

	for i := 0; i < 2; i++ {
		cb.Allow()
	}
	cb.RecordFailure()
	cb.RecordFailure()

	if cb.State() != StateOpen {
		t.Fatal("circuit should be open")
	}

	cb.Reset()

	if cb.State() != StateClosed {
		t.Errorf("expected state to be closed after reset, got: %v", cb.State())
	}

	stats := cb.Stats()
	if stats.Failures != 0 || stats.Successes != 0 || stats.Requests != 0 {
		t.Errorf("expected zero counters after reset, got failures=%d, successes=%d, requests=%d",
			stats.Failures, stats.Successes, stats.Requests)
	}
}

// Test Stats method
func TestStats(t *testing.T) {
	config := DefaultConfig()
	cb := New("test-backend", config)

	cb.Allow()
	cb.Allow()
	cb.RecordFailure()

	stats := cb.Stats()

	if stats.Name != "test-backend" {
		t.Errorf("expected name='test-backend', got: %s", stats.Name)
	}

	if stats.State != StateClosed {
		t.Errorf("expected state=closed, got: %v", stats.State)
	}

	if stats.Failures != 1 {
		t.Errorf("expected failures=1, got: %d", stats.Failures)
	}

	if stats.Requests != 2 {
		t.Errorf("expected requests=2, got: %d", stats.Requests)
	}

	if stats.FailureThreshold != config.FailureThreshold {
		t.Errorf("expected failure threshold=%d, got: %d", config.FailureThreshold, stats.FailureThreshold)
	}
}

// Test State.String()
func TestStateString(t *testing.T) {
	tests := []struct {
		state    State
		expected string
	}{
		{StateClosed, "closed"},
		{StateOpen, "open"},
		{StateHalfOpen, "half-open"},
		{State(99), "unknown"},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("state_%d", tt.state), func(t *testing.T) {
			if got := tt.state.String(); got != tt.expected {
				t.Errorf("expected %q, got %q", tt.expected, got)
			}
		})
	}
}

// Test DefaultConfig
func TestDefaultConfig(t *testing.T) {
	config := DefaultConfig()

	if config.FailureThreshold != 5 {
		t.Errorf("expected failure threshold=5, got: %d", config.FailureThreshold)
	}

	if config.SuccessThreshold != 2 {
		t.Errorf("expected success threshold=2, got: %d", config.SuccessThreshold)
	}

	if config.Timeout != 30*time.Second {
		t.Errorf("expected timeout=30s, got: %v", config.Timeout)
	}

	if config.MinimumRequestThreshold != 3 {
		t.Errorf("expected minimum request threshold=3, got: %d", config.MinimumRequestThreshold)
	}
}

// Test zero/invalid config values
func TestZeroConfigValues(t *testing.T) {
	t.Run("zero failure threshold opens immediately", func(t *testing.T) {
		config := Config{
			FailureThreshold:        0,
			SuccessThreshold:        2,
			Timeout:                 5 * time.Second,
			MinimumRequestThreshold: 0,
		}
		cb := New("test-backend", config)

		cb.Allow()
		cb.RecordFailure()

		if cb.State() != StateOpen {
			t.Errorf("expected circuit to open with zero threshold, got: %v", cb.State())
		}
	})

	t.Run("zero success threshold closes immediately", func(t *testing.T) {
		config := Config{
			FailureThreshold:        2,
			SuccessThreshold:        0,
			Timeout:                 50 * time.Millisecond,
			MinimumRequestThreshold: 1,
		}
		cb := New("test-backend", config)

		cb.Allow()
		cb.Allow()
		cb.RecordFailure()
		cb.RecordFailure()

		if cb.State() != StateOpen {
			t.Fatal("circuit should be open")
		}

		time.Sleep(100 * time.Millisecond)
		cb.Allow()

		cb.RecordSuccess()

		if cb.State() != StateClosed {
			t.Errorf("expected circuit to close with zero success threshold, got: %v", cb.State())
		}
	})

	t.Run("negative thresholds are undefined behavior", func(t *testing.T) {
		config := Config{
			FailureThreshold:        -1,
			SuccessThreshold:        2,
			Timeout:                 5 * time.Second,
			MinimumRequestThreshold: 1,
		}
		cb := New("test-backend", config)

		for i := 0; i < 10; i++ {
			cb.Allow()
			cb.RecordFailure()
		}

		if cb.State() != StateClosed {
			t.Logf("Note: negative threshold behavior is undefined, got: %v", cb.State())
		}
	})
}

func BenchmarkAllow(b *testing.B) {
	config := DefaultConfig()
	cb := New("test-backend", config)

	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			cb.Allow()
		}
	})
}

func BenchmarkRecordSuccess(b *testing.B) {
	config := DefaultConfig()
	cb := New("test-backend", config)

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			cb.RecordSuccess()
		}
	})
}

func BenchmarkRecordFailure(b *testing.B) {
	config := DefaultConfig()
	cb := New("test-backend", config)

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			cb.RecordFailure()
		}
	})
}
