package rate

import (
	"container/list"
	"log"
	"sync"
	"time"
)

/*
Package rate provides:
  1) SlidingRPS — bounded-memory, per-key sliding window RPS estimator
  2) Concurrency — bounded per-key concurrency gauge (for WS caps later)

Defaults are safe for MVP. You can tune capacities at construction time.
*/

// =========================
// Sliding RPS (bounded LRU)
// =========================

type SlidingRPS struct {
	mu              sync.Mutex
	window          int          // seconds
	cap             int          // max keys to retain
	items           map[string]*list.Element
	lru             *list.List   // front = most recently used
	nowFunc         func() int64 // for tests; defaults to time.Now().Unix()
	warnedHigh      bool
	lastWarnSec     int64
	suppressedWarns uint64
	OnSizeChange    func(int) // optional observer called outside s.mu
}

type rpsEntry struct {
	key      string
	startSec int64    // first second seen (for span calculation)
	lastSec  int64    // last updated second
	buckets  []uint16 // len == window; counts per second bucket
}

// NewSlidingRPS creates a 10k-capacity RPS estimator with a given window (seconds).
func NewSlidingRPS(window int) *SlidingRPS {
	return NewSlidingRPSWithCapacity(window, 10000)
}

// NewSlidingRPSWithCapacity creates a bounded RPS estimator.
func NewSlidingRPSWithCapacity(window, capacity int) *SlidingRPS {
	if window <= 0 {
		window = 10
	}
	if capacity <= 0 {
		capacity = 10000
	}
	return &SlidingRPS{
		window:  window,
		cap:     capacity,
		items:   make(map[string]*list.Element),
		lru:     list.New(),
		nowFunc: func() int64 { return time.Now().Unix() },
	}
}

// Len returns the current number of tracked keys.
func (s *SlidingRPS) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lru.Len()
}

// Add records an event for key and returns the estimated RPS across the recent window.
// It is O(window) per call (window is small, e.g., 10).
func (s *SlidingRPS) Add(key string) float64 {
	now := s.nowFunc()
	s.mu.Lock()

	var rps float64
	sizeChanged := false
	if el, ok := s.items[key]; ok {
		// Fast path: update existing entry
		en := el.Value.(*rpsEntry)
		s.advance(en, now)
		s.incrementTail(en)
		s.lru.MoveToFront(el)
		rps = s.estimate(en, now)
	} else {
		// New key
		if s.lru.Len() >= s.cap {
			// Evict LRU
			back := s.lru.Back()
			if back != nil {
				del := back.Value.(*rpsEntry)
				delete(s.items, del.key)
				s.lru.Remove(back)
			}
		} else {
			sizeChanged = true
		}
		en := &rpsEntry{
			key:      key,
			startSec: now,
			lastSec:  now,
			buckets:  make([]uint16, s.window),
		}
		en.buckets[s.window-1] = 1
		el := s.lru.PushFront(en)
		s.items[key] = el
		rps = s.estimate(en, now)
	}

	// SECURITY: Monitor capacity to detect DoS attacks via key explosion.
	// Emit warnings on threshold crossing and at most once per 60s thereafter,
	// always outside s.mu so logging cannot stall hot-path contenders.
	currentSize := s.lru.Len()
	highWater := s.cap * 90 / 100
	lowWater := s.cap * 80 / 100
	emitWarn := false
	var warnSuppressed uint64
	if currentSize > highWater {
		if !s.warnedHigh || now-s.lastWarnSec >= 60 {
			s.warnedHigh = true
			s.lastWarnSec = now
			warnSuppressed = s.suppressedWarns
			s.suppressedWarns = 0
			emitWarn = true
		} else {
			s.suppressedWarns++
		}
	} else if currentSize < lowWater {
		s.warnedHigh = false
		s.suppressedWarns = 0
	}
	onSizeChange := s.OnSizeChange
	capLimit := s.cap
	s.mu.Unlock()

	if emitWarn {
		if warnSuppressed > 0 {
			log.Printf("SECURITY WARNING: rate limiter approaching capacity (%d/%d entries; %d suppressed)", currentSize, capLimit, warnSuppressed)
		} else {
			log.Printf("SECURITY WARNING: rate limiter approaching capacity (%d/%d entries)", currentSize, capLimit)
		}
	}
	if sizeChanged && onSizeChange != nil {
		onSizeChange(currentSize)
	}
	return rps
}

// advance shifts the second-buckets forward to catch up with now.
func (s *SlidingRPS) advance(en *rpsEntry, now int64) {
	if now <= en.lastSec {
		return
	}
	diff := now - en.lastSec
	if diff >= int64(s.window) {
		// Too much time elapsed — zero everything
		for i := range en.buckets {
			en.buckets[i] = 0
		}
		en.startSec = now
		en.lastSec = now
		return
	}
	// Shift left by diff, zero-fill tail
	shift := int(diff)
	copy(en.buckets, en.buckets[shift:])
	for i := s.window - shift; i < s.window; i++ {
		en.buckets[i] = 0
	}
	en.lastSec = now
	// keep startSec as-is; span calc will clamp to window
}

func (s *SlidingRPS) incrementTail(en *rpsEntry) {
	// Saturate (uint16) to avoid overflow during extreme bursts
	if en.buckets[s.window-1] < 65535 {
		en.buckets[s.window-1]++
	}
}

func (s *SlidingRPS) estimate(en *rpsEntry, now int64) float64 {
	// Compute sum across window
	sum := 0
	for i := 0; i < s.window; i++ {
		sum += int(en.buckets[i])
	}
	// Compute effective span of seconds we actually covered:
	span := int(now - en.startSec + 1)
	if span < 1 {
		span = 1
	}
	if span > s.window {
		span = s.window
	}
	return float64(sum) / float64(span)
}

// ============================
// Concurrency gauge (bounded)
// ============================

type Concurrency struct {
	mu       sync.Mutex
	cap      int
	items    map[string]*list.Element
	lru      *list.List
	idleList *list.List // FIFO ordered by idle timestamp: front = oldest idle, back = newest idle
	idleTTL  time.Duration
	nowFunc  func() time.Time
}

type concEntry struct {
	key      string
	count    int
	lastSeen time.Time
	idleElem *list.Element // element in idleList when count == 0
}

// NewConcurrency creates a bounded per-key concurrency gauge.
// Keys with zero count are eligible for FIFO idle eviction; active keys are retained.
func NewConcurrency(capacity int) *Concurrency {
	if capacity <= 0 {
		capacity = 50000
	}
	return &Concurrency{
		cap:      capacity,
		items:    make(map[string]*list.Element),
		lru:      list.New(),
		idleList: list.New(),
		idleTTL:  120 * time.Second,
		nowFunc:  time.Now,
	}
}

// Acquire increments the counter for key if strictly below max.
// Returns (ok, current). If !ok, current is the existing count and caller should deny/queue.
func (c *Concurrency) Acquire(key string, max int) (bool, int) {
	if max <= 0 {
		return false, 0
	}
	now := c.nowFunc()
	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.items[key]; ok {
		en := el.Value.(*concEntry)
		if en.count >= max {
			en.lastSeen = now
			c.lru.MoveToFront(el)
			return false, en.count
		}
		if en.count == 0 && en.idleElem != nil {
			c.idleList.Remove(en.idleElem)
			en.idleElem = nil
		}
		en.count++
		en.lastSeen = now
		c.lru.MoveToFront(el)
		return true, en.count
	}

	// New key: ensure capacity, evict idle zeros if needed
	c.evictIdleZeros(now)
	if c.lru.Len() >= c.cap {
		// If still full, refuse to track new key to remain bounded
		return false, 0
	}
	en := &concEntry{key: key, count: 1, lastSeen: now}
	el := c.lru.PushFront(en)
	c.items[key] = el
	return true, 1
}

// Release decrements the counter for key; no-op if missing.
func (c *Concurrency) Release(key string) {
	now := c.nowFunc()
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		en := el.Value.(*concEntry)
		if en.count > 0 {
			en.count--
		}
		en.lastSeen = now
		if en.count == 0 {
			c.lru.MoveToBack(el)
			if en.idleElem != nil {
				c.idleList.MoveToBack(en.idleElem)
			} else {
				en.idleElem = c.idleList.PushBack(el)
			}
		} else {
			c.lru.MoveToFront(el)
		}
	}
}

// evictIdleZeros drops zero-count keys that haven't been seen recently in FIFO idle order.
func (c *Concurrency) evictIdleZeros(now time.Time) {
	for c.idleList.Len() > 0 {
		front := c.idleList.Front()
		lruEl := front.Value.(*list.Element)
		en := lruEl.Value.(*concEntry)
		if en.count != 0 {
			en.idleElem = nil
			c.idleList.Remove(front)
			continue
		}
		if now.Sub(en.lastSeen) < c.idleTTL {
			// Oldest idle entry is not yet expired.
			break
		}
		en.idleElem = nil
		c.idleList.Remove(front)
		delete(c.items, en.key)
		c.lru.Remove(lruEl)
	}
}
