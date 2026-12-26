package webauthn

import (
	"container/list"
	"crypto/rand"
	"encoding/base64"
	"log"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// SessionStore abstracts single-use WebAuthn challenge session storage so
// multi-replica deployments can plug in a shared store (e.g., Redis/cluster).
type SessionStore interface {
	Put(session *webauthn.SessionData, userID []byte, returnURL string) string
	Take(id string) (*webauthn.SessionData, []byte, string, bool)
	Close()
}

// Store manages WebAuthn challenge sessions with LRU eviction and TTL.
type Store struct {
	mu       sync.Mutex
	data     map[string]*list.Element
	lru      *list.List
	ttl      time.Duration
	cap      int
	stopCh   chan struct{}
	stopOnce sync.Once
}

type entry struct {
	id        string
	session   *webauthn.SessionData
	userID    []byte
	returnURL string
	expiresAt time.Time
}

// NewStore creates a new Store with the specified TTL and default capacity (10,000).
// SECURITY: Starts background cleanup goroutine stopped by Close().
func NewStore(ttl time.Duration) *Store {
	s := NewStoreWithCapacity(ttl, 10000)
	go s.backgroundCleanup()
	return s
}

// NewStoreWithCapacity creates a new Store with custom capacity.
func NewStoreWithCapacity(ttl time.Duration, capacity int) *Store {
	if capacity <= 0 {
		capacity = 10000
	}

	return &Store{
		data:   make(map[string]*list.Element),
		lru:    list.New(),
		ttl:    ttl,
		cap:    capacity,
		stopCh: make(chan struct{}),
	}
}

// Close stops the background cleanup goroutine if running. Safe to call multiple times.
func (s *Store) Close() {
	if s == nil {
		return
	}
	s.stopOnce.Do(func() {
		if s.stopCh != nil {
			close(s.stopCh)
		}
	})
}

// Put stores a WebAuthn session and returns a unique challenge ID.
// Returns empty string if random generation fails.
func (s *Store) Put(session *webauthn.SessionData, userID []byte, returnURL string) string {
	s.mu.Lock()
	defer s.mu.Unlock()

	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return ""
	}
	id := base64.RawURLEncoding.EncodeToString(idBytes)

	if s.lru.Len() >= s.cap {
		back := s.lru.Back()
		if back != nil {
			old := back.Value.(*entry)
			delete(s.data, old.id)
			s.lru.Remove(back)
		}
	}

	en := &entry{
		id:        id,
		session:   session,
		userID:    userID,
		returnURL: returnURL,
		expiresAt: time.Now().Add(s.ttl),
	}

	el := s.lru.PushFront(en)
	s.data[id] = el

	return id
}

// Take atomically removes and returns an unexpired challenge session.
// A challenge is consumed before verification, including when verification fails.
func (s *Store) Take(id string) (*webauthn.SessionData, []byte, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	el, ok := s.data[id]
	if !ok {
		return nil, nil, "", false
	}
	en := el.Value.(*entry)
	delete(s.data, id)
	s.lru.Remove(el)
	if !time.Now().Before(en.expiresAt) {
		return nil, nil, "", false
	}
	return en.session, en.userID, en.returnURL, true
}

func (s *Store) backgroundCleanup() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			s.cleanupExpired()
		case <-s.stopCh:
			return
		}
	}
}

// cleanupExpired performs an O(E+1) tail sweep from the oldest LRU entry,
// stopping at the first unexpired entry.
func (s *Store) cleanupExpired() {
	s.mu.Lock()
	now := time.Now()
	removed := 0
	for el := s.lru.Back(); el != nil; {
		prev := el.Prev()
		en := el.Value.(*entry)
		if !now.After(en.expiresAt) {
			break
		}
		delete(s.data, en.id)
		s.lru.Remove(el)
		removed++
		el = prev
	}
	s.mu.Unlock()

	if removed > 10 {
		log.Printf("webauthn store: cleaned up %d expired entries", removed)
	}
}
