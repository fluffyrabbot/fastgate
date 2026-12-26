package intel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func intPtr(v int) *int { return &v }

func TestFG17_STIXConfidenceValidation(t *testing.T) {
	p := NewSTIXParser()
	now := time.Now().UTC()

	cases := []struct {
		name     string
		rawJSON  string
		wantLen  int
		wantConf int
	}{
		{
			name: "omitted defaults to 50",
			rawJSON: `{"type":"bundle","objects":[{"type":"indicator","id":"i-1","pattern":"[ipv4-addr:value = '192.0.2.1']","valid_from":"` +
				now.Format(time.RFC3339) + `"}]}`,
			wantLen:  1,
			wantConf: 50,
		},
		{
			name: "explicit zero preserved",
			rawJSON: `{"type":"bundle","objects":[{"type":"indicator","id":"i-2","pattern":"[ipv4-addr:value = '192.0.2.2']","confidence":0,"valid_from":"` +
				now.Format(time.RFC3339) + `"}]}`,
			wantLen:  1,
			wantConf: 0,
		},
		{
			name: "explicit 100 accepted",
			rawJSON: `{"type":"bundle","objects":[{"type":"indicator","id":"i-3","pattern":"[ipv4-addr:value = '192.0.2.3']","confidence":100,"valid_from":"` +
				now.Format(time.RFC3339) + `"}]}`,
			wantLen:  1,
			wantConf: 100,
		},
		{
			name: "negative rejected fail closed",
			rawJSON: `{"type":"bundle","objects":[{"type":"indicator","id":"i-4","pattern":"[ipv4-addr:value = '192.0.2.4']","confidence":-1,"valid_from":"` +
				now.Format(time.RFC3339) + `"}]}`,
			wantLen: 0,
		},
		{
			name: "above 100 rejected fail closed",
			rawJSON: `{"type":"bundle","objects":[{"type":"indicator","id":"i-5","pattern":"[ipv4-addr:value = '192.0.2.5']","confidence":101,"valid_from":"` +
				now.Format(time.RFC3339) + `"}]}`,
			wantLen: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inds, err := p.ParseBundle([]byte(tc.rawJSON))
			if err != nil {
				t.Fatalf("ParseBundle unexpected error: %v", err)
			}
			if len(inds) != tc.wantLen {
				t.Fatalf("got %d indicators, want %d", len(inds), tc.wantLen)
			}
			if tc.wantLen == 1 && inds[0].Confidence != tc.wantConf {
				t.Fatalf("got confidence %d, want %d", inds[0].Confidence, tc.wantConf)
			}
		})
	}
}

func TestFG29_TAXIIServerAuth(t *testing.T) {
	srv := NewTAXIIServer()
	srv.RegisterCollection("fastgate", "FastGate", "Threat indicators")
	if err := srv.PublishIndicator(&Indicator{
		ID:         "ind-1",
		Type:       IndicatorIPv4,
		Value:      "192.0.2.10",
		Confidence: 80,
		ValidFrom:  time.Now().UTC(),
		ValidUntil: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("PublishIndicator: %v", err)
	}

	endpoints := []struct {
		name    string
		path    string
		handler http.HandlerFunc
	}{
		{"collections", "/taxii2/collections/", srv.HandleCollections},
		{"objects", "/taxii2/collections/fastgate/objects/", srv.HandleObjects},
	}

	// Unconfigured auth fails closed with 403.
	for _, ep := range endpoints {
		req := httptest.NewRequest(http.MethodGet, ep.path, nil)
		rec := httptest.NewRecorder()
		ep.handler(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s without configured auth: got %d, want 403", ep.name, rec.Code)
		}
	}

	// Half-configured Basic auth (missing password) still fails closed with 403.
	srv.SetAuth("peer", "", "")
	{
		req := httptest.NewRequest(http.MethodGet, "/taxii2/collections/", nil)
		req.SetBasicAuth("peer", "")
		rec := httptest.NewRecorder()
		srv.HandleCollections(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("half-configured basic auth: got %d, want 403", rec.Code)
		}
	}

	srv.SetAuth("peer-user", "peer-pass", "secret-bearer-token")

	for _, ep := range endpoints {
		// Missing credentials -> 401 with WWW-Authenticate.
		req := httptest.NewRequest(http.MethodGet, ep.path, nil)
		rec := httptest.NewRecorder()
		ep.handler(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s unauthenticated: got %d, want 401", ep.name, rec.Code)
		}
		if got := rec.Header().Get("WWW-Authenticate"); got != `Basic realm="fastgate-taxii"` {
			t.Fatalf("%s WWW-Authenticate = %q", ep.name, got)
		}

		// Wrong Basic password -> 401.
		req = httptest.NewRequest(http.MethodGet, ep.path, nil)
		req.SetBasicAuth("peer-user", "wrong")
		rec = httptest.NewRecorder()
		ep.handler(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s wrong basic auth: got %d, want 401", ep.name, rec.Code)
		}

		// Wrong Bearer token -> 401.
		req = httptest.NewRequest(http.MethodGet, ep.path, nil)
		req.Header.Set("Authorization", "Bearer wrong-token")
		rec = httptest.NewRecorder()
		ep.handler(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s wrong bearer auth: got %d, want 401", ep.name, rec.Code)
		}

		// Valid Basic Auth -> 200.
		req = httptest.NewRequest(http.MethodGet, ep.path, nil)
		req.SetBasicAuth("peer-user", "peer-pass")
		rec = httptest.NewRecorder()
		ep.handler(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s valid basic auth: got %d, want 200", ep.name, rec.Code)
		}

		// Valid Bearer Auth -> 200.
		req = httptest.NewRequest(http.MethodGet, ep.path, nil)
		req.Header.Set("Authorization", "Bearer secret-bearer-token")
		rec = httptest.NewRecorder()
		ep.handler(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s valid bearer auth: got %d, want 200", ep.name, rec.Code)
		}
	}

	// Invalid added_after returns 400.
	req := httptest.NewRequest(http.MethodGet, "/taxii2/collections/fastgate/objects/?added_after=not-a-time", nil)
	req.Header.Set("Authorization", "Bearer secret-bearer-token")
	rec := httptest.NewRecorder()
	srv.HandleObjects(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid added_after: got %d, want 400", rec.Code)
	}
}

type blockingResponseWriter struct {
	header         http.Header
	body           strings.Builder
	status         int
	writingStarted chan struct{}
	releaseWrite   chan struct{}
	once           atomic.Bool
}

func (b *blockingResponseWriter) Header() http.Header { return b.header }
func (b *blockingResponseWriter) WriteHeader(code int) {
	b.status = code
}
func (b *blockingResponseWriter) Write(p []byte) (int, error) {
	if b.once.CompareAndSwap(false, true) {
		close(b.writingStarted)
		<-b.releaseWrite
	}
	return b.body.Write(p)
}

func TestFG31_H11_TAXIIServerReleasesLockBeforeEncode(t *testing.T) {
	srv := NewTAXIIServer()
	srv.SetAuth("", "", "tok")
	srv.RegisterCollection("fastgate", "FastGate", "Indicators")

	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		if err := srv.PublishIndicator(&Indicator{
			ID:         "ind-" + string(rune('a'+i)),
			Type:       IndicatorIPv4,
			Value:      "192.0.2." + string(rune('1'+i)),
			Confidence: 0,
			ValidFrom:  now,
			ValidUntil: now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("PublishIndicator: %v", err)
		}
	}

	bw := &blockingResponseWriter{
		header:         make(http.Header),
		writingStarted: make(chan struct{}),
		releaseWrite:   make(chan struct{}),
	}
	done := make(chan struct{})
	go func() {
		req := httptest.NewRequest(http.MethodGet, "/taxii2/collections/fastgate/objects/", nil)
		req.Header.Set("Authorization", "Bearer tok")
		srv.HandleObjects(bw, req)
		close(done)
	}()

	select {
	case <-bw.writingStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for HandleObjects write")
	}

	// PublishIndicator must succeed without waiting for the blocked HTTP encode.
	pubDone := make(chan struct{})
	go func() {
		_ = srv.PublishIndicator(&Indicator{
			ID:         "ind-during-write",
			Type:       IndicatorIPv4,
			Value:      "198.51.100.7",
			Confidence: 90,
			ValidFrom:  now,
			ValidUntil: now.Add(time.Hour),
		})
		close(pubDone)
	}()
	select {
	case <-pubDone:
	case <-time.After(2 * time.Second):
		t.Fatal("PublishIndicator blocked behind HandleObjects JSON encoding")
	}

	close(bw.releaseWrite)
	<-done

	var bundle SimpleSTIXBundle
	if err := json.Unmarshal([]byte(bw.body.String()), &bundle); err != nil {
		t.Fatalf("unmarshal bundle: %v", err)
	}
	if len(bundle.Objects) != 5 {
		t.Fatalf("got %d snapshot objects, want 5", len(bundle.Objects))
	}
	for _, obj := range bundle.Objects {
		if obj.Confidence == nil || *obj.Confidence != 0 {
			t.Fatalf("expected explicit 0 confidence pointer, got %v", obj.Confidence)
		}
	}

	// Verify bounded history retains only newest maxIndicators entries.
	for i := 0; i < srv.maxIndicators+25; i++ {
		_ = srv.PublishIndicator(&Indicator{
			ID:         "cap-test",
			Type:       IndicatorIPv4,
			Value:      "192.0.2.99",
			Confidence: 50,
			ValidFrom:  now,
			ValidUntil: now.Add(time.Hour),
		})
	}
	srv.mu.RLock()
	gotLen := len(srv.indicators)
	srv.mu.RUnlock()
	if gotLen != srv.maxIndicators {
		t.Fatalf("got %d retained indicators, want %d", gotLen, srv.maxIndicators)
	}
}

func TestFG32_CanonicalIPv4AndIPv6(t *testing.T) {
	classifyCases := []struct {
		raw      string
		wantType IndicatorType
		wantVal  string
		wantOK   bool
	}{
		{" 192.0.2.1 ", IndicatorIPv4, "192.0.2.1", true},
		{"::ffff:192.0.2.1", IndicatorIPv4, "192.0.2.1", true},
		{"2001:0db8:0000:0000:0000:0000:0000:0001", IndicatorIPv6, "2001:db8::1", true},
		{"fe80::1%eth0", "", "", false},
		{"not-an-ip", "", "", false},
	}
	for _, tc := range classifyCases {
		typ, val, ok := ClassifyIP(tc.raw)
		if ok != tc.wantOK || typ != tc.wantType || val != tc.wantVal {
			t.Fatalf("ClassifyIP(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.raw, typ, val, ok, tc.wantType, tc.wantVal, tc.wantOK)
		}
	}

	p := NewSTIXParser()
	now := time.Now().UTC()
	validIPv6Bundle := `{"type":"bundle","objects":[` +
		`{"type":"indicator","id":"v6-ok","pattern":"[ipv6-addr:value = '2001:0db8:0000:0000::0001']","valid_from":"` + now.Format(time.RFC3339) + `"},` +
		`{"type":"indicator","id":"v6-mapped","pattern":"[ipv6-addr:value = '::ffff:192.0.2.1']","valid_from":"` + now.Format(time.RFC3339) + `"},` +
		`{"type":"indicator","id":"v6-is-v4","pattern":"[ipv6-addr:value = '192.0.2.1']","valid_from":"` + now.Format(time.RFC3339) + `"},` +
		`{"type":"indicator","id":"v4-is-v6","pattern":"[ipv4-addr:value = '2001:db8::1']","valid_from":"` + now.Format(time.RFC3339) + `"}` +
		`]}`
	inds, err := p.ParseBundle([]byte(validIPv6Bundle))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	if len(inds) != 1 || inds[0].Type != IndicatorIPv6 || inds[0].Value != "2001:db8::1" {
		t.Fatalf("unexpected parsed indicators: %+v", inds)
	}

	store := NewStore(10)
	defer store.Close()
	store.Close() // Verify idempotent Close.

	store.Add(&Indicator{Type: IndicatorIPv4, Value: "::ffff:192.0.2.5", Confidence: 70, ValidUntil: now.Add(time.Hour)})
	store.Add(inds[0])
	store.Add(&Indicator{Type: IndicatorIPv4, Value: "invalid-ip", Confidence: 90, ValidUntil: now.Add(time.Hour)})

	if got, ok := store.CheckIP("192.0.2.5"); !ok || got.Type != IndicatorIPv4 || got.Value != "192.0.2.5" {
		t.Fatalf("CheckIP(192.0.2.5) = (%+v, %v)", got, ok)
	}
	if got, ok := store.CheckIP("::ffff:192.0.2.5"); !ok || got.Value != "192.0.2.5" {
		t.Fatalf("CheckIP(::ffff:192.0.2.5) = (%+v, %v)", got, ok)
	}
	if got, ok := store.CheckIP("2001:0db8::0001"); !ok || got.Type != IndicatorIPv6 || got.Value != "2001:db8::1" {
		t.Fatalf("CheckIP(non-canonical v6) = (%+v, %v)", got, ok)
	}
}

func TestFG33_AnchoredSTIXPatternsOnly(t *testing.T) {
	p := NewSTIXParser()
	now := time.Now().UTC().Format(time.RFC3339)
	patterns := []struct {
		pattern string
		wantOK  bool
	}{
		{"[ipv4-addr:value = '192.0.2.1']", true},
		{"  [ipv4-addr:value='192.0.2.1']  ", true},
		{"[ipv6-addr:value = '2001:db8::1']", true},
		{"[ipv4-addr:value = '192.0.2.1'] AND [user-agent:value = 'bot']", false},
		{"[ipv4-addr:value = '192.0.2.1'] OR [ipv4-addr:value = '192.0.2.2']", false},
		{"[ipv4-addr:value = '192.0.2.1' AND ipv4-addr:value = '192.0.2.2']", false},
		{"NOT [ipv4-addr:value = '192.0.2.1']", false},
		{"[ipv4-addr:value = '192.0.2.1'] FOLLOWEDBY [ipv4-addr:value = '192.0.2.2']", false},
		{"[ipv4-addr:value = '192.0.2.1'] START t'2026-01-01T00:00:00Z' STOP t'2026-01-02T00:00:00Z'", false},
		{"[ipv4-addr:value = '999.999.999.999']", false},
		{"[ipv4-addr:value = '192.0.2.1/24']", false},
		{"[ipv4-addr:value = ' 192.0.2.1 ']", false},
	}

	for _, tc := range patterns {
		raw := `{"type":"bundle","objects":[{"type":"indicator","id":"p","pattern":` + mustJSON(tc.pattern) + `,"valid_from":"` + now + `"}]}`
		inds, err := p.ParseBundle([]byte(raw))
		if err != nil {
			t.Fatalf("ParseBundle(%q): %v", tc.pattern, err)
		}
		gotOK := len(inds) == 1
		if gotOK != tc.wantOK {
			t.Fatalf("pattern %q: gotOK=%v wantOK=%v (inds=%+v)", tc.pattern, gotOK, tc.wantOK, inds)
		}
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestFG34_PerSourceIsolationAndMaxConfidence(t *testing.T) {
	p := NewSTIXParser()
	now := time.Now().UTC()
	bundle := `{"type":"bundle","objects":[{"type":"indicator","id":"x","pattern":"[ipv4-addr:value = '192.0.2.40']","confidence":20,"valid_from":"` + now.Format(time.RFC3339) + `"}]}`

	peerInds, err := p.ParseBundleForSource([]byte(bundle), "peer-a")
	if err != nil || len(peerInds) != 1 || peerInds[0].Source != "peer-a" {
		t.Fatalf("ParseBundleForSource failed: inds=%+v err=%v", peerInds, err)
	}
	extInds, err := p.ParseBundle([]byte(bundle))
	if err != nil || len(extInds) != 1 || extInds[0].Source != "external" {
		t.Fatalf("ParseBundle default source failed: inds=%+v err=%v", extInds, err)
	}

	store := NewStore(10)
	defer store.Close()

	store.Add(&Indicator{Type: IndicatorIPv4, Value: "192.0.2.40", Confidence: 90, Source: "fastgate", ValidUntil: now.Add(time.Hour)})
	store.Add(peerInds[0])

	// Local 90 must not be overwritten by peer-a 20.
	got, ok := store.CheckIP("192.0.2.40")
	if !ok || got.Source != "fastgate" || got.Confidence != 90 {
		t.Fatalf("expected fastgate/90, got %+v (ok=%v)", got, ok)
	}

	// peer-a revoking its assertion must not affect fastgate.
	store.Add(&Indicator{
		Type:       IndicatorIPv4,
		Value:      "192.0.2.40",
		Confidence: 20,
		Source:     "peer-a",
		Revoked:    true,
		Modified:   now.Add(time.Second),
		ValidUntil: now.Add(time.Hour),
	})
	got, ok = store.CheckIP("192.0.2.40")
	if !ok || got.Source != "fastgate" || got.Confidence != 90 {
		t.Fatalf("peer-a revoke affected fastgate: %+v (ok=%v)", got, ok)
	}

	// Higher peer-b confidence wins aggregation.
	store.Add(&Indicator{
		Type:       IndicatorIPv4,
		Value:      "192.0.2.40",
		Confidence: 95,
		Source:     "peer-b",
		Modified:   now,
		ValidUntil: now.Add(time.Hour),
	})
	got, ok = store.CheckIP("192.0.2.40")
	if !ok || got.Source != "peer-b" || got.Confidence != 95 {
		t.Fatalf("expected peer-b/95, got %+v (ok=%v)", got, ok)
	}

	// peer-b lowering its own entry falls back to fastgate/90.
	store.Add(&Indicator{
		Type:       IndicatorIPv4,
		Value:      "192.0.2.40",
		Confidence: 10,
		Source:     "peer-b",
		Modified:   now.Add(time.Minute),
		ValidUntil: now.Add(time.Hour),
	})
	got, ok = store.CheckIP("192.0.2.40")
	if !ok || got.Source != "fastgate" || got.Confidence != 90 {
		t.Fatalf("expected fallback to fastgate/90, got %+v (ok=%v)", got, ok)
	}

	// Empty source defaults to "local".
	store.Add(&Indicator{Type: IndicatorIPv4, Value: "192.0.2.41", Confidence: 55, ValidUntil: now.Add(time.Hour)})
	got, ok = store.CheckIP("192.0.2.41")
	if !ok || got.Source != "local" {
		t.Fatalf("expected empty source -> local, got %+v (ok=%v)", got, ok)
	}
}

func TestFG35_IsActiveValidFromAndRevocationOrdering(t *testing.T) {
	now := time.Now().UTC()

	future := &Indicator{
		Type:       IndicatorIPv4,
		Value:      "192.0.2.50",
		Confidence: 80,
		ValidFrom:  now.Add(10 * time.Minute),
		ValidUntil: now.Add(1 * time.Hour),
	}
	if future.IsActive(now) {
		t.Fatal("future indicator must not be active")
	}
	if !future.IsActive(now.Add(10 * time.Minute)) {
		t.Fatal("indicator must be active at ValidFrom")
	}
	if future.IsActive(now.Add(1 * time.Hour)) {
		t.Fatal("indicator must not be active at ValidUntil")
	}

	store := NewStore(10)
	defer store.Close()

	store.Add(future)
	if _, ok := store.CheckIP("192.0.2.50"); ok {
		t.Fatal("store returned indicator before ValidFrom")
	}

	t1 := now.Add(1 * time.Second)
	t2 := now.Add(2 * time.Second)
	t3 := now.Add(3 * time.Second)

	// Revoke at t2 via STIX round-trip.
	orig := &Indicator{
		ID:         "rev-1",
		Type:       IndicatorIPv4,
		Value:      "192.0.2.51",
		Confidence: 80,
		ValidFrom:  now.Add(-time.Minute),
		ValidUntil: now.Add(time.Hour),
		Revoked:    true,
		Modified:   t2,
		Source:     "peer-a",
	}
	stixInd := toSimpleSTIXIndicator(orig)
	if !stixInd.Revoked || !stixInd.Modified.Equal(t2) {
		t.Fatalf("toSimpleSTIXIndicator lost revoked/modified: %+v", stixInd)
	}
	payload, err := json.Marshal(SimpleSTIXBundle{Type: "bundle", Objects: []SimpleSTIXIndicator{stixInd}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	parsed, err := NewSTIXParser().ParseBundleForSource(payload, "peer-a")
	if err != nil || len(parsed) != 1 || !parsed[0].Revoked || !parsed[0].Modified.Equal(t2) {
		t.Fatalf("ParseBundleForSource lost revoked/modified: %+v err=%v", parsed, err)
	}

	store.Add(parsed[0])
	if _, ok := store.CheckIP("192.0.2.51"); ok {
		t.Fatal("revoked indicator must not be active")
	}

	// Older non-revoked assertion (t1 < t2) must not resurrect revocation.
	store.Add(&Indicator{
		ID:         "old-active",
		Type:       IndicatorIPv4,
		Value:      "192.0.2.51",
		Confidence: 90,
		ValidFrom:  now.Add(-time.Minute),
		ValidUntil: now.Add(time.Hour),
		Modified:   t1,
		Source:     "peer-a",
	})
	if _, ok := store.CheckIP("192.0.2.51"); ok {
		t.Fatal("older non-revoked indicator resurrected a newer revocation")
	}

	// Unversioned non-revoked assertion must not resurrect a versioned revocation.
	store.Add(&Indicator{
		ID:         "unversioned-active",
		Type:       IndicatorIPv4,
		Value:      "192.0.2.51",
		Confidence: 90,
		ValidFrom:  now.Add(-time.Minute),
		ValidUntil: now.Add(time.Hour),
		Source:     "peer-a",
	})
	if _, ok := store.CheckIP("192.0.2.51"); ok {
		t.Fatal("unversioned non-revoked indicator resurrected a versioned revocation")
	}

	// Newer non-revoked assertion (t3 > t2) replaces older revocation.
	store.Add(&Indicator{
		ID:         "new-active",
		Type:       IndicatorIPv4,
		Value:      "192.0.2.51",
		Confidence: 85,
		ValidFrom:  now.Add(-time.Minute),
		ValidUntil: now.Add(time.Hour),
		Modified:   t3,
		Source:     "peer-a",
	})
	if got, ok := store.CheckIP("192.0.2.51"); !ok || got.Confidence != 85 {
		t.Fatalf("expected newer assertion to reactivate, got %+v (ok=%v)", got, ok)
	}
}

func TestFG36_PollerInitialSyncWatermarkAndStatus(t *testing.T) {
	var call atomic.Int32
	var addedAfters []string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := call.Add(1)
		addedAfters = append(addedAfters, r.URL.Query().Get("added_after"))
		now := time.Now().UTC()

		switch n {
		case 1:
			bundle := SimpleSTIXBundle{
				Type: "bundle",
				Objects: []SimpleSTIXIndicator{{
					Type:       "indicator",
					ID:         "ind-1",
					Pattern:    "[ipv4-addr:value = '192.0.2.60']",
					ValidFrom:  now.Add(-time.Hour),
					ValidUntil: now.Add(time.Hour),
					Confidence: intPtr(75),
				}},
			}
			_ = json.NewEncoder(w).Encode(bundle)
		case 2:
			http.Error(w, "temporary outage", http.StatusInternalServerError)
		case 3:
			bundle := SimpleSTIXBundle{
				Type: "bundle",
				Objects: []SimpleSTIXIndicator{{
					Type:       "indicator",
					ID:         "ind-2",
					Pattern:    "[ipv4-addr:value = '192.0.2.61']",
					ValidFrom:  now.Add(-time.Minute),
					ValidUntil: now.Add(time.Hour),
					Confidence: intPtr(85),
				}},
			}
			_ = json.NewEncoder(w).Encode(bundle)
		}
	}))
	defer ts.Close()

	store := NewStore(10)
	defer store.Close()

	client := NewTAXIIClient(ts.URL, "", "")
	poller := NewPollerWithName("peer-alpha", client, store, "fastgate", 5*time.Second)

	if st := poller.Status(); st.Healthy || st.InitialSynced {
		t.Fatalf("expected unhealthy before initial sync, got %+v", st)
	}

	beforeFirst := time.Now().UTC()
	poller.poll()
	if addedAfters[0] != "" {
		t.Fatalf("initial poll must not send added_after, got %q", addedAfters[0])
	}
	if ind, ok := store.CheckIP("192.0.2.60"); !ok || ind.Source != "peer-alpha" {
		t.Fatalf("expected initial indicator tagged peer-alpha, got %+v (ok=%v)", ind, ok)
	}
	if st := poller.Status(); !st.Healthy || !st.InitialSynced || st.ConsecutiveFailures != 0 || st.PeerName != "peer-alpha" {
		t.Fatalf("unexpected status after success: %+v", st)
	}

	// Second poll fails; watermark must stay pinned.
	poller.poll()
	if st := poller.Status(); st.Healthy || !st.InitialSynced || st.ConsecutiveFailures != 1 || st.LastError == "" {
		t.Fatalf("unexpected status after failure: %+v", st)
	}

	// Third poll queries from beforeFirst - overlap (retained watermark).
	time.Sleep(20 * time.Millisecond)
	poller.poll()
	if addedAfters[2] == "" {
		t.Fatal("expected added_after on recovery poll")
	}
	parsedAA, err := time.Parse(time.RFC3339Nano, addedAfters[2])
	if err != nil {
		t.Fatalf("invalid added_after %q: %v", addedAfters[2], err)
	}
	if !parsedAA.Before(beforeFirst.Add(-4 * time.Second)) {
		t.Fatalf("expected watermark overlap before %v, got %v", beforeFirst.Add(-4*time.Second), parsedAA)
	}
	if _, ok := store.CheckIP("192.0.2.61"); !ok {
		t.Fatal("expected recovery indicator to be ingested")
	}
	if st := poller.Status(); !st.Healthy || st.ConsecutiveFailures != 0 || st.LastError != "" {
		t.Fatalf("unexpected status after recovery: %+v", st)
	}
}

func TestFG37_TAXIIClientBlocksRedirectsAndPrivateDial(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_, _ = w.Write([]byte(`{"type":"bundle","objects":[]}`))
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	client := NewTAXIIClient(redirector.URL, "", "")
	if _, err := client.FetchIndicators(context.Background(), "fastgate", time.Time{}); err == nil {
		t.Fatal("expected redirect to fail closed")
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target was contacted %d times", targetHits.Load())
	}

	guarded := NewTAXIIClientWithDialGuard(target.URL, "", "", true)
	if _, err := guarded.FetchIndicators(context.Background(), "fastgate", time.Time{}); err == nil {
		t.Fatal("expected dial guard to block loopback target")
	}
	if targetHits.Load() != 0 {
		t.Fatalf("guarded loopback target was contacted %d times", targetHits.Load())
	}

	disallowed := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"169.254.169.254",
		"fe80::1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"fd00:ec2::254",
		"0.0.0.0",
		"::",
		"100.64.0.1",
	}
	for _, raw := range disallowed {
		addr := netip.MustParseAddr(raw)
		if !isDisallowedTAXIIAddr(addr) {
			t.Fatalf("expected %s to be disallowed", raw)
		}
	}
	for _, raw := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		addr := netip.MustParseAddr(raw)
		if isDisallowedTAXIIAddr(addr) {
			t.Fatalf("expected public %s to be allowed", raw)
		}
	}
}
