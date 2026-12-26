package intel

import (
	"context"
	"log"
	"strings"
	"sync"
	"time"
)

const pollWatermarkOverlap = 5 * time.Second

// PollerStatus reports the health and sync state of a TAXII feed poller.
type PollerStatus struct {
	PeerName            string    `json:"peer_name"`
	Healthy             bool      `json:"healthy"`
	InitialSynced       bool      `json:"initial_synced"`
	LastSuccess         time.Time `json:"last_success,omitempty"`
	LastError           string    `json:"last_error,omitempty"`
	ConsecutiveFailures int       `json:"consecutive_failures"`
}

// Poller polls a TAXII feed for indicators and adds them to the store
type Poller struct {
	PeerName     string
	Client       *TAXIIClient
	Store        *Store
	Parser       *STIXParser
	CollectionID string
	Interval     time.Duration

	mu                  sync.RWMutex
	watermark           time.Time
	initialSynced       bool
	lastSuccess         time.Time
	lastError           string
	consecutiveFailures int

	stopCh   chan struct{}
	stopOnce sync.Once
}

// NewPoller creates a new TAXII poller keyed by client.BaseURL.
func NewPoller(client *TAXIIClient, store *Store, collectionID string, interval time.Duration) *Poller {
	peerName := ""
	if client != nil {
		peerName = client.BaseURL
	}
	return NewPollerWithName(peerName, client, store, collectionID, interval)
}

// NewPollerWithName creates a new TAXII poller tagging ingested indicators with peerName.
func NewPollerWithName(peerName string, client *TAXIIClient, store *Store, collectionID string, interval time.Duration) *Poller {
	peerName = strings.TrimSpace(peerName)
	if peerName == "" && client != nil {
		peerName = client.BaseURL
	}
	return &Poller{
		PeerName:     peerName,
		Client:       client,
		Store:        store,
		Parser:       NewSTIXParser(),
		CollectionID: collectionID,
		Interval:     interval,
		stopCh:       make(chan struct{}),
	}
}

// Status returns the current health and watermark sync status of this poller.
func (p *Poller) Status() PollerStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()

	healthy := p.initialSynced && p.consecutiveFailures == 0
	if healthy && p.Interval > 0 && time.Since(p.lastSuccess) > 3*p.Interval {
		healthy = false
	}

	return PollerStatus{
		PeerName:            p.PeerName,
		Healthy:             healthy,
		InitialSynced:       p.initialSynced,
		LastSuccess:         p.lastSuccess,
		LastError:           p.lastError,
		ConsecutiveFailures: p.consecutiveFailures,
	}
}

// Start starts the polling loop
func (p *Poller) Start() {
	interval := p.Interval
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// Initial full active-indicator sync
	p.poll()

	for {
		select {
		case <-ticker.C:
			p.poll()
		case <-p.stopCh:
			return
		}
	}
}

// Stop stops the polling loop (idempotent - safe to call multiple times)
func (p *Poller) Stop() {
	p.stopOnce.Do(func() {
		close(p.stopCh)
	})
}

func (p *Poller) recordFailure(err error) {
	p.mu.Lock()
	p.consecutiveFailures++
	p.lastError = err.Error()
	p.mu.Unlock()
}

// poll fetches and processes indicators, advancing the watermark only on success.
func (p *Poller) poll() {
	p.mu.RLock()
	var addedAfter time.Time
	if p.initialSynced && !p.watermark.IsZero() {
		addedAfter = p.watermark.Add(-pollWatermarkOverlap)
	}
	p.mu.RUnlock()

	pollStart := time.Now().UTC()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	data, err := p.Client.FetchIndicators(ctx, p.CollectionID, addedAfter)
	if err != nil {
		p.recordFailure(err)
		log.Printf("TAXII fetch error (%s): %v", p.PeerName, err)
		return
	}

	indicators, err := p.Parser.ParseBundleForSource(data, p.PeerName)
	if err != nil {
		p.recordFailure(err)
		log.Printf("STIX parse error (%s): %v", p.PeerName, err)
		return
	}

	for _, ind := range indicators {
		p.Store.Add(ind)
	}

	p.mu.Lock()
	p.watermark = pollStart
	p.initialSynced = true
	p.lastSuccess = time.Now().UTC()
	p.lastError = ""
	p.consecutiveFailures = 0
	p.mu.Unlock()

	if len(indicators) > 0 {
		log.Printf("Fetched %d indicators from TAXII feed (%s)", len(indicators), p.PeerName)
	}
}
