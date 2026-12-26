package intel

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxTAXIIIndicators = 1000
	maxObjectsPerResponse     = 10000
)

// TAXIIServer implements a TAXII 2.1 server for publishing indicators.
type TAXIIServer struct {
	mu            sync.RWMutex
	indicators    []indicatorEntry
	collections   map[string]*Collection
	maxIndicators int
	authUser      string
	authPass      string
	authToken     string
}

type indicatorEntry struct {
	indicator SimpleSTIXIndicator
	created   time.Time
}

// NewTAXIIServer creates a new TAXII server.
func NewTAXIIServer() *TAXIIServer {
	return &TAXIIServer{
		indicators:    make([]indicatorEntry, 0, defaultMaxTAXIIIndicators),
		collections:   make(map[string]*Collection),
		maxIndicators: defaultMaxTAXIIIndicators,
	}
}

// SetAuth configures peer authentication credentials for TAXII endpoints.
// If neither username+password nor bearerToken is configured, endpoints fail closed with 403.
func (s *TAXIIServer) SetAuth(username, password, bearerToken string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.authUser = username
	s.authPass = password
	s.authToken = bearerToken
}

func (s *TAXIIServer) authenticate(r *http.Request) (int, bool) {
	s.mu.RLock()
	user := s.authUser
	pass := s.authPass
	token := s.authToken
	s.mu.RUnlock()

	hasBasic := user != "" && pass != ""
	hasBearer := token != ""
	if !hasBasic && !hasBearer {
		return http.StatusForbidden, false
	}

	if hasBasic {
		if u, p, ok := r.BasicAuth(); ok {
			uMatch := subtle.ConstantTimeCompare([]byte(u), []byte(user)) == 1
			pMatch := subtle.ConstantTimeCompare([]byte(p), []byte(pass)) == 1
			if uMatch && pMatch {
				return http.StatusOK, true
			}
		}
	}

	if hasBearer {
		authHeader := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if len(authHeader) > len(prefix) && strings.EqualFold(authHeader[:len(prefix)], prefix) {
			provided := authHeader[len(prefix):]
			if subtle.ConstantTimeCompare([]byte(provided), []byte(token)) == 1 {
				return http.StatusOK, true
			}
		}
	}

	return http.StatusUnauthorized, false
}

func writeAuthError(w http.ResponseWriter, status int) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="fastgate-taxii"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	http.Error(w, "TAXII authentication not configured", http.StatusForbidden)
}

// RegisterCollection registers a new TAXII collection.
func (s *TAXIIServer) RegisterCollection(id, title, description string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.collections[id] = &Collection{
		ID:          id,
		Title:       title,
		Description: description,
		CanRead:     true,
		CanWrite:    true,
	}
}

// PublishIndicator publishes an indicator to the TAXII server.
func (s *TAXIIServer) PublishIndicator(ind *Indicator) error {
	if ind == nil {
		return nil
	}

	entry := indicatorEntry{
		indicator: toSimpleSTIXIndicator(ind),
		created:   time.Now().UTC(),
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.indicators = append(s.indicators, entry)

	// Limit indicator history and shift in place so the backing array stays bounded.
	if len(s.indicators) > s.maxIndicators {
		drop := len(s.indicators) - s.maxIndicators
		copy(s.indicators, s.indicators[drop:])
		clear(s.indicators[s.maxIndicators:])
		s.indicators = s.indicators[:s.maxIndicators]
	}

	return nil
}

// HandleCollections handles GET /taxii2/collections/.
func (s *TAXIIServer) HandleCollections(w http.ResponseWriter, r *http.Request) {
	if status, ok := s.authenticate(r); !ok {
		writeAuthError(w, status)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.mu.RLock()
	collections := make([]Collection, 0, len(s.collections))
	for _, c := range s.collections {
		collections = append(collections, *c)
	}
	s.mu.RUnlock()

	resp := struct {
		Collections []Collection `json:"collections"`
	}{
		Collections: collections,
	}

	w.Header().Set("Content-Type", "application/taxii+json;version=2.1")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("ERROR: JSON encode failed in HandleCollections: %v", err)
	}
}

// HandleObjects handles GET /taxii2/collections/{id}/objects/.
func (s *TAXIIServer) HandleObjects(w http.ResponseWriter, r *http.Request) {
	if status, ok := s.authenticate(r); !ok {
		writeAuthError(w, status)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var hasAddedAfter bool
	var addedAfter time.Time
	if addedAfterStr := r.URL.Query().Get("added_after"); addedAfterStr != "" {
		t, err := time.Parse(time.RFC3339Nano, addedAfterStr)
		if err != nil {
			http.Error(w, "Invalid added_after parameter", http.StatusBadRequest)
			return
		}
		hasAddedAfter = true
		addedAfter = t
	}

	s.mu.RLock()
	matchCount := 0
	for i := range s.indicators {
		if !hasAddedAfter || s.indicators[i].created.After(addedAfter) {
			matchCount++
			if matchCount >= maxObjectsPerResponse {
				break
			}
		}
	}

	objects := make([]SimpleSTIXIndicator, 0, matchCount)
	for i := range s.indicators {
		if len(objects) >= maxObjectsPerResponse {
			break
		}
		if hasAddedAfter && !s.indicators[i].created.After(addedAfter) {
			continue
		}
		obj := s.indicators[i].indicator
		obj.Labels = slices.Clone(obj.Labels)
		if obj.Confidence != nil {
			c := *obj.Confidence
			obj.Confidence = &c
		}
		objects = append(objects, obj)
	}
	s.mu.RUnlock()

	responseBundle := &SimpleSTIXBundle{
		Type:    "bundle",
		ID:      fmt.Sprintf("bundle--%d", time.Now().UnixNano()),
		Objects: objects,
	}

	w.Header().Set("Content-Type", "application/taxii+json;version=2.1")
	if err := json.NewEncoder(w).Encode(responseBundle); err != nil {
		log.Printf("ERROR: JSON encode failed in HandleObjects: %v", err)
	}
}
