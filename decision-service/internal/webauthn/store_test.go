package webauthn

import (
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

func TestStoreTakeConcurrentSingleWinner(t *testing.T) {
	s := NewStoreWithCapacity(time.Minute, 10)
	id := s.Put(&webauthn.SessionData{Challenge: "synthetic"}, []byte("user"), "/")
	const attempts = 16
	var ready, done sync.WaitGroup
	ready.Add(attempts)
	done.Add(attempts)
	results := make(chan bool, attempts)
	for i := 0; i < attempts; i++ {
		go func() {
			defer done.Done()
			ready.Done()
			ready.Wait() // Release all contenders together.
			_, _, _, ok := s.Take(id)
			results <- ok
		}()
	}
	done.Wait()
	close(results)
	winners := 0
	for ok := range results {
		if ok {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("single-use violation: got %d winners, want 1", winners)
	}
}

func TestStoreTakeExpiredAndMissing(t *testing.T) {
	s := NewStoreWithCapacity(-time.Second, 1)
	id := s.Put(&webauthn.SessionData{Challenge: "expired"}, []byte("user"), "/")
	for _, key := range []string{id, id, "missing"} {
		session, user, url, ok := s.Take(key)
		if ok || session != nil || user != nil || url != "" {
			t.Fatalf("Take(%q) returned unavailable session", key)
		}
	}
	if len(s.data) != 0 || s.lru.Len() != 0 {
		t.Fatal("expired entry still occupies storage")
	}
}

func TestStoreCloseIdempotentAndTailSweep(t *testing.T) {
	s := NewStore(time.Minute)
	s.Close()
	s.Close()

	oldID := s.Put(&webauthn.SessionData{Challenge: "old"}, []byte("user"), "/")
	freshID := s.Put(&webauthn.SessionData{Challenge: "fresh"}, []byte("user"), "/")
	s.mu.Lock()
	s.data[oldID].Value.(*entry).expiresAt = time.Now().Add(-time.Second)
	s.mu.Unlock()

	s.cleanupExpired()

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.data[oldID]; ok {
		t.Error("expected expired tail entry to be swept")
	}
	if _, ok := s.data[freshID]; !ok {
		t.Error("expected unexpired entry to remain")
	}
}
