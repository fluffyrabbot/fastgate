package rate

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"
)

// ---- SlidingRPS Tests ----

func TestSlidingRPS_Basic(t *testing.T) {
	// 10 second window
	rps := NewSlidingRPS(10)
	
	// Mock time: Start at T=100
	now := int64(100)
	rps.nowFunc = func() int64 { return now }

	// Add 5 requests at T=100
	for i := 0; i < 5; i++ {
		val := rps.Add("ip1")
		// 1st req: 1 req / 1 sec = 1.0
		// 5th req: 5 req / 1 sec = 5.0
		if i == 4 && val != 5.0 {
			t.Errorf("expected 5.0, got %f", val)
		}
	}

	// Move to T=101 (1 second later)
	now = 101
	// Add 5 more
	for i := 0; i < 5; i++ {
		rps.Add("ip1")
	}
	
	// Total: 10 requests over 2 seconds (100, 101)
	// RPS = 10 / 2 = 5.0
	// Wait, let's check the math. 
	// Buckets: [5, 5, 0...]
	// Sum = 10. Span = 101 - 100 + 1 = 2.
	// 10/2 = 5.0. Correct.
	
	val := rps.Add("ip1") // 11th request at T=101
	// Total 11 / 2 = 5.5
	if val != 5.5 {
		t.Errorf("expected 5.5, got %f", val)
	}
}

func TestSlidingRPS_Window(t *testing.T) {
	rps := NewSlidingRPS(2) // 2 second window
	now := int64(100)
	rps.nowFunc = func() int64 { return now }

	rps.Add("key") // T=100: 1. RPS=1/1=1
	rps.Add("key") // T=100: 2. RPS=2/1=2

	// Move to T=102 (2 seconds later). Window is [101, 102].
	// T=100 is now OUT of window.
	now = 102
	
	val := rps.Add("key") 
	// T=102: 1 new req.
	// Bucket T=100 (2 reqs) is gone.
	// Bucket T=101 (0 reqs).
	// Bucket T=102 (1 req).
	// Sum = 1. Span = 2 (101, 102).
	// RPS = 1 / 2 = 0.5?
	// Let's check logic: `span := int(now - en.startSec + 1)`. 
	// If advanced > window, startSec moves.
	// advance(102): diff=2. >= window(2). 
	// Reset buckets. startSec=102.
	// Add(102) -> bucket[0]=1.
	// Estimate: Sum=1. Span=102-102+1 = 1.
	// RPS = 1/1 = 1.0.
	
	if val != 1.0 {
		t.Errorf("expected 1.0 after window reset, got %f", val)
	}
}

// ---- Concurrency Tests ----

func TestConcurrency_Acquire(t *testing.T) {
	c := NewConcurrency(10)
	key := "user1"
	limit := 2

	// 1. Acquire 1 (OK)
	ok, cur := c.Acquire(key, limit)
	if !ok || cur != 1 {
		t.Errorf("1st acquire failed: ok=%v, cur=%d", ok, cur)
	}

	// 2. Acquire 2 (OK)
	ok, cur = c.Acquire(key, limit)
	if !ok || cur != 2 {
		t.Errorf("2nd acquire failed: ok=%v, cur=%d", ok, cur)
	}

	// 3. Acquire 3 (Fail - Max 2)
	ok, cur = c.Acquire(key, limit)
	if ok {
		t.Error("3rd acquire should fail")
	}
	if cur != 2 {
		t.Errorf("expected cur=2, got %d", cur)
	}
}

func TestConcurrency_Release(t *testing.T) {
	c := NewConcurrency(10)
	key := "user1"
	
	c.Acquire(key, 10) // 1
	c.Acquire(key, 10) // 2

	c.Release(key) // -> 1
	
	ok, cur := c.Acquire(key, 2) // -> 2 (OK)
	if !ok || cur != 2 {
		t.Errorf("re-acquire failed: ok=%v, cur=%d", ok, cur)
	}
}

func TestConcurrency_LRU(t *testing.T) {
	c := NewConcurrency(2) // Capacity 2
	
	c.Acquire("k1", 10)
	c.Acquire("k2", 10)
	
	// Both exist
	// Add k3 -> Should evict k1?
	// But k1 has count > 0. Concurrency limiters usually shouldn't evict ACTIVE keys?
	// The code says: `evictIdleZeros`. 
	// If no idle zeros, and capacity full: `return false, 0`.
	// So active keys prevent new keys if capacity is full.
	
	ok, _ := c.Acquire("k3", 10)
	if ok {
		t.Error("should fail to acquire new key when capacity full of active keys")
	}
	
	// Release k1 to 0
	c.Release("k1") 
	
	// Now k1 is idle zero. k3 should be able to evict it.
	// Wait, Release sets count=0. evictIdleZeros checks `now.Sub(lastSeen) >= idleTTL`.
	// So it won't evict immediately unless we mock time or wait.
	
	// Mock time
	mockTime := time.Now()
	c.nowFunc = func() time.Time { return mockTime }
	
	// Release k1 again to set lastSeen to mockTime
	c.Release("k1") // count is 0. lastSeen = mockTime.
	
	// Move time forward > idleTTL (120s)
	mockTime = mockTime.Add(130 * time.Second)
	c.nowFunc = func() time.Time { return mockTime }
	
	// Now acquire k3. It should trigger evictIdleZeros -> remove k1 -> success.
	ok, _ = c.Acquire("k3", 10)
	if !ok {
		t.Error("should acquire k3 after k1 expired")
	}
}

func TestConcurrency_FIFOIdleEviction_NotHiddenByRecentRelease(t *testing.T) {
	c := NewConcurrency(2)
	mockTime := time.Unix(1000, 0)
	c.nowFunc = func() time.Time { return mockTime }

	if ok, cur := c.Acquire("k1", 1); !ok || cur != 1 {
		t.Fatalf("acquire k1 failed: ok=%v cur=%d", ok, cur)
	}
	if ok, cur := c.Acquire("k2", 1); !ok || cur != 1 {
		t.Fatalf("acquire k2 failed: ok=%v cur=%d", ok, cur)
	}

	// Release k1 at t=0 (becomes oldest idle).
	c.Release("k1")

	// Advance 130s (> 120s idleTTL) and release k2 at t=130s (newer idle).
	mockTime = mockTime.Add(130 * time.Second)
	c.Release("k2")

	// k3 must evict k1 even though k2 was released more recently.
	if ok, cur := c.Acquire("k3", 1); !ok || cur != 1 {
		t.Fatalf("expected k3 to evict expired k1, got ok=%v cur=%d", ok, cur)
	}

	c.mu.Lock()
	_, hasK1 := c.items["k1"]
	_, hasK2 := c.items["k2"]
	_, hasK3 := c.items["k3"]
	idleLen := c.idleList.Len()
	c.mu.Unlock()

	if hasK1 {
		t.Fatal("expected k1 to be evicted")
	}
	if !hasK2 || !hasK3 {
		t.Fatalf("expected k2 and k3 to remain tracked (hasK2=%v hasK3=%v)", hasK2, hasK3)
	}
	if idleLen != 1 {
		t.Fatalf("expected 1 idle entry (k2), got %d", idleLen)
	}

	// Re-acquiring k2 must detach it from idleList so it cannot be evicted while active.
	if ok, cur := c.Acquire("k2", 1); !ok || cur != 1 {
		t.Fatalf("re-acquire k2 failed: ok=%v cur=%d", ok, cur)
	}
	c.mu.Lock()
	idleLen = c.idleList.Len()
	c.mu.Unlock()
	if idleLen != 0 {
		t.Fatalf("expected 0 idle entries after k2 re-acquired, got %d", idleLen)
	}
}

func TestSlidingRPS_SaturationWarningBoundedAndAccurate(t *testing.T) {
	var buf bytes.Buffer
	origOut := log.Writer()
	origFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(origOut)
		log.SetFlags(origFlags)
	})

	rps := NewSlidingRPSWithCapacity(10, 10000)
	now := int64(1000)
	rps.nowFunc = func() int64 { return now }

	var sizeUpdates int
	rps.OnSizeChange = func(n int) {
		sizeUpdates = n
	}

	// Fill 10,000 distinct keys at t=1000.
	for i := 0; i < 10000; i++ {
		got := rps.Add("k" + string(rune('a'+(i%26))) + "-" + itoa(i))
		if got != 1.0 {
			t.Fatalf("key %d first Add: got rps %f, want 1.0", i, got)
		}
	}
	if rps.Len() != 10000 {
		t.Fatalf("Len() = %d, want 10000", rps.Len())
	}
	if sizeUpdates != 10000 {
		t.Fatalf("OnSizeChange last value = %d, want 10000", sizeUpdates)
	}

	// Run 10,000 additional Add calls while saturated at the same second.
	for i := 0; i < 10000; i++ {
		got := rps.Add("extra-" + itoa(i))
		if got != 1.0 {
			t.Fatalf("extra %d Add: got rps %f, want 1.0", i, got)
		}
	}
	// Verify repeated hit on hot key still returns exact RPS.
	if got := rps.Add("hot"); got != 1.0 {
		t.Fatalf("hot 1st Add: got %f, want 1.0", got)
	}
	if got := rps.Add("hot"); got != 2.0 {
		t.Fatalf("hot 2nd Add: got %f, want 2.0", got)
	}

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 warning emission within 60s window, got %d:\n%s", len(lines), buf.String())
	}

	// Advance 60s and confirm a single summary warning with suppressed count is emitted.
	now += 60
	rps.Add("after-60s")
	lines = strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 warnings after 60s, got %d:\n%s", len(lines), buf.String())
	}
	if !strings.Contains(lines[1], "suppressed") {
		t.Fatalf("expected suppressed count in summary warning, got %q", lines[1])
	}

	// Further calls within the next 60s remain suppressed.
	now += 59
	rps.Add("still-suppressed")
	lines = strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected warning to remain suppressed at +59s, got %d:\n%s", len(lines), buf.String())
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
