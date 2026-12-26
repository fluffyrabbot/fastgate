package intel

import (
	"container/list"
	"slices"
	"strings"
	"sync"
	"time"
)

const defaultRevocationTombstoneTTL = 24 * time.Hour

// Store is a thread-safe LRU cache for threat indicators keyed per source with TTL-based expiration.
type Store struct {
	mu        sync.RWMutex
	byType    map[IndicatorType]map[string]map[string]*list.Element // type -> canonical value -> source -> entry
	lru       *list.List
	cap       int
	gcTicker  *time.Ticker
	stopCh    chan struct{}
	closeOnce sync.Once
}

type entry struct {
	indicator *Indicator
}

// NewStore creates a new indicator store with the given capacity
func NewStore(capacity int) *Store {
	if capacity <= 0 {
		capacity = 50000
	}

	s := &Store{
		byType:   make(map[IndicatorType]map[string]map[string]*list.Element),
		lru:      list.New(),
		cap:      capacity,
		gcTicker: time.NewTicker(5 * time.Minute),
		stopCh:   make(chan struct{}),
	}

	go s.gcLoop()

	return s
}

func cloneIndicator(ind *Indicator) *Indicator {
	c := *ind
	c.Labels = slices.Clone(ind.Labels)
	return &c
}

func shouldReplace(existing, incoming *Indicator) bool {
	if !existing.Modified.IsZero() && !incoming.Modified.IsZero() {
		if incoming.Modified.Before(existing.Modified) {
			return false
		}
		if incoming.Modified.Equal(existing.Modified) && existing.Revoked && !incoming.Revoked {
			return false
		}
		return true
	}
	if !existing.Modified.IsZero() && incoming.Modified.IsZero() && existing.Revoked && !incoming.Revoked {
		return false
	}
	if existing.Modified.IsZero() && incoming.Modified.IsZero() && existing.Revoked && !incoming.Revoked {
		return false
	}
	return true
}

// Add adds or updates a source-scoped indicator assertion in the store.
func (s *Store) Add(ind *Indicator) {
	if ind == nil {
		return
	}

	copied := cloneIndicator(ind)
	if copied.Type == IndicatorIPv4 || copied.Type == IndicatorIPv6 {
		typ, canonical, ok := ClassifyIP(copied.Value)
		if !ok {
			return
		}
		copied.Type = typ
		copied.Value = canonical
	}
	copied.Source = strings.TrimSpace(copied.Source)
	if copied.Source == "" {
		copied.Source = "local"
	}

	now := time.Now()
	if !copied.Revoked && !now.Before(copied.ValidUntil) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	typeMap := s.byType[copied.Type]
	var sources map[string]*list.Element
	var existingEl *list.Element
	if typeMap != nil {
		sources = typeMap[copied.Value]
		if sources != nil {
			existingEl = sources[copied.Source]
		}
	}

	if existingEl != nil {
		existing := existingEl.Value.(*entry).indicator
		if !shouldReplace(existing, copied) {
			return
		}
		if copied.Revoked && existing.ValidUntil.After(copied.ValidUntil) {
			copied.ValidUntil = existing.ValidUntil
		}
		if copied.Revoked && !now.Before(copied.ValidUntil) {
			// Retain a bounded tombstone only if the previous assertion had not expired.
			copied.ValidUntil = now.Add(defaultRevocationTombstoneTTL)
		}
		existingEl.Value.(*entry).indicator = copied
		s.lru.MoveToFront(existingEl)
		return
	}

	if copied.Revoked {
		if copied.ValidUntil.IsZero() {
			copied.ValidUntil = now.Add(defaultRevocationTombstoneTTL)
		} else if !now.Before(copied.ValidUntil) {
			return
		}
	}

	if s.lru.Len() >= s.cap {
		s.evictLRU()
	}

	if s.byType[copied.Type] == nil {
		s.byType[copied.Type] = make(map[string]map[string]*list.Element)
	}
	if s.byType[copied.Type][copied.Value] == nil {
		s.byType[copied.Type][copied.Value] = make(map[string]*list.Element)
	}

	el := s.lru.PushFront(&entry{indicator: copied})
	s.byType[copied.Type][copied.Value][copied.Source] = el
}

// Check returns the highest-confidence active non-revoked indicator across all sources.
func (s *Store) Check(typ IndicatorType, value string) (*Indicator, bool) {
	if typ == IndicatorIPv4 || typ == IndicatorIPv6 {
		ct, canonical, ok := ClassifyIP(value)
		if !ok {
			return nil, false
		}
		typ, value = ct, canonical
	}

	now := time.Now()

	s.mu.RLock()
	defer s.mu.RUnlock()

	typeMap := s.byType[typ]
	if typeMap == nil {
		return nil, false
	}
	sources := typeMap[value]
	if len(sources) == 0 {
		return nil, false
	}

	var best *Indicator
	for _, el := range sources {
		ind := el.Value.(*entry).indicator
		if !ind.IsActive(now) {
			continue
		}
		if best == nil ||
			ind.Confidence > best.Confidence ||
			(ind.Confidence == best.Confidence && ind.ValidUntil.After(best.ValidUntil)) ||
			(ind.Confidence == best.Confidence && ind.ValidUntil.Equal(best.ValidUntil) && ind.Source < best.Source) {
			best = ind
		}
	}
	if best == nil {
		return nil, false
	}
	return cloneIndicator(best), true
}

// CheckIP classifies rawIP and checks the store using the canonical family and value.
func (s *Store) CheckIP(rawIP string) (*Indicator, bool) {
	typ, canonical, ok := ClassifyIP(rawIP)
	if !ok {
		return nil, false
	}
	return s.Check(typ, canonical)
}

// Close stops the background GC loop (idempotent).
func (s *Store) Close() {
	s.closeOnce.Do(func() {
		close(s.stopCh)
		s.gcTicker.Stop()
	})
}

func (s *Store) removeEntry(el *list.Element) {
	ind := el.Value.(*entry).indicator
	if typeMap := s.byType[ind.Type]; typeMap != nil {
		if sources := typeMap[ind.Value]; sources != nil {
			delete(sources, ind.Source)
			if len(sources) == 0 {
				delete(typeMap, ind.Value)
			}
		}
		if len(typeMap) == 0 {
			delete(s.byType, ind.Type)
		}
	}
	s.lru.Remove(el)
}

// evictLRU evicts the least recently used indicator (caller must hold lock)
func (s *Store) evictLRU() {
	back := s.lru.Back()
	if back == nil {
		return
	}
	s.removeEntry(back)
}

// gcLoop runs periodic garbage collection
func (s *Store) gcLoop() {
	for {
		select {
		case <-s.gcTicker.C:
			s.gc()
		case <-s.stopCh:
			return
		}
	}
}

// gc removes expired indicators
func (s *Store) gc() {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for el := s.lru.Front(); el != nil; {
		next := el.Next()
		en := el.Value.(*entry)
		if !now.Before(en.indicator.ValidUntil) {
			s.removeEntry(el)
		}
		el = next
	}
}
