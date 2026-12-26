package challenge

import (
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"time"

	"fastgate/decision-service/internal/token"

	"github.com/golang-jwt/jwt/v5"
)

const defaultConsumedCapacity = 100000

type consumedEntry struct {
	jti       string
	expiresAt time.Time
}

// StatelessIssuer manages the lifecycle of crypto-signed challenges with
// bounded single-use jti replay tracking.
type StatelessIssuer struct {
	secret   []byte
	parser   *jwt.Parser
	mu       sync.Mutex
	consumed map[string]*list.Element
	lru      *list.List
	cap      int
}

type ChallengeClaims struct {
	Nonce string `json:"n"`
	Bits  int    `json:"d"`
	IP    string `json:"ip,omitempty"`
	jwt.RegisteredClaims
}

// NewIssuer creates a new challenge issuer using the provided secret (HS256).
// Accepts all four base64 encodings via token.DecodeSecret and requires >= 32 bytes.
func NewIssuer(secret string) (*StatelessIssuer, error) {
	decoded, err := token.DecodeSecret(secret)
	if err != nil {
		return nil, err
	}
	if len(decoded) < 32 {
		return nil, errors.New("secret must be at least 32 bytes")
	}
	return &StatelessIssuer{
		secret: decoded,
		parser: jwt.NewParser(
			jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
			jwt.WithStrictDecoding(),
		),
		consumed: make(map[string]*list.Element),
		lru:      list.New(),
		cap:      defaultConsumedCapacity,
	}, nil
}

// Issue mints a signed challenge token (JWS) with a unique nonce and jti.
// Returns (token_string, nonce_string, error).
func (i *StatelessIssuer) Issue(bits int, ttl time.Duration, clientIP string) (string, string, error) {
	if bits < 12 || bits > 26 {
		bits = 16
	}

	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return "", "", err
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)

	jtiBytes := make([]byte, 16)
	if _, err := rand.Read(jtiBytes); err != nil {
		return "", "", err
	}
	jti := base64.RawURLEncoding.EncodeToString(jtiBytes)

	now := time.Now()
	claims := ChallengeClaims{
		Nonce: nonce,
		Bits:  bits,
		IP:    clientIP,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}

	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(i.secret)
	if err != nil {
		return "", "", err
	}

	return signed, nonce, nil
}

// Verify checks the JWS signature, expiry, IP binding, atomically consumes the
// challenge jti before PoW checking (single-use), and verifies the PoW solution.
// Returns (ok, reason, error).
func (i *StatelessIssuer) Verify(tokenStr string, solution uint32, clientIP string) (bool, string, error) {
	if i.parser == nil {
		return false, "invalid_token", errors.New("challenge parser not initialized")
	}

	// 1. Parse & Verify Signature (HS256 pinned + strict decoding)
	var claims ChallengeClaims
	tok, err := i.parser.ParseWithClaims(tokenStr, &claims, func(t *jwt.Token) (interface{}, error) {
		return i.secret, nil
	})
	if err != nil || !tok.Valid {
		return false, "invalid_token", nil
	}
	if claims.ID == "" || claims.ExpiresAt == nil {
		return false, "invalid_claims", nil
	}

	// 2. Verify IP Binding (before consumption so wrong IPs cannot burn a victim's challenge)
	if claims.IP != "" && claims.IP != clientIP {
		return false, "ip_mismatch", nil
	}

	// 3. Atomically consume challenge jti before PoW verification (SECURITY.md)
	if !i.consumeJTI(claims.ID, claims.ExpiresAt.Time) {
		return false, "challenge_replayed", nil
	}

	// 4. Verify PoW
	nonceBytes, err := base64.RawURLEncoding.DecodeString(claims.Nonce)
	if err != nil {
		return false, "invalid_nonce", nil
	}

	if validateSolution(nonceBytes, claims.Bits, solution) {
		return true, "ok", nil
	}

	return false, "invalid_solution", nil
}

func (i *StatelessIssuer) consumeJTI(jti string, expiresAt time.Time) bool {
	i.mu.Lock()
	defer i.mu.Unlock()

	if _, exists := i.consumed[jti]; exists {
		return false
	}

	now := time.Now()
	if i.cap <= 0 {
		i.cap = defaultConsumedCapacity
	}

	// Evict expired entries from the oldest tail first.
	for el := i.lru.Back(); el != nil; {
		prev := el.Prev()
		en := el.Value.(*consumedEntry)
		if !now.After(en.expiresAt) {
			break
		}
		delete(i.consumed, en.jti)
		i.lru.Remove(el)
		el = prev
	}

	// If still at capacity (e.g., mixed TTLs), sweep remaining expired entries before LRU eviction.
	if i.lru.Len() >= i.cap {
		for el := i.lru.Back(); el != nil; {
			prev := el.Prev()
			en := el.Value.(*consumedEntry)
			if now.After(en.expiresAt) {
				delete(i.consumed, en.jti)
				i.lru.Remove(el)
			}
			el = prev
		}
	}
	for i.lru.Len() >= i.cap {
		back := i.lru.Back()
		if back == nil {
			break
		}
		old := back.Value.(*consumedEntry)
		delete(i.consumed, old.jti)
		i.lru.Remove(back)
	}

	el := i.lru.PushFront(&consumedEntry{
		jti:       jti,
		expiresAt: expiresAt,
	})
	i.consumed[jti] = el
	return true
}

func validateSolution(nonce []byte, bits int, solution uint32) bool {
	data := make([]byte, len(nonce)+4)
	copy(data, nonce)
	data[len(nonce)] = byte(solution >> 24)
	data[len(nonce)+1] = byte(solution >> 16)
	data[len(nonce)+2] = byte(solution >> 8)
	data[len(nonce)+3] = byte(solution)
	h := sha256.Sum256(data)
	return LeadingZeroBitsConstantTime(h[:], bits)
}

// LeadingZeroBitsConstantTime returns true if b has at least minBits leading zero bits.
// SECURITY: Uses constant-time comparison to prevent timing side-channel attacks.
func LeadingZeroBitsConstantTime(b []byte, minBits int) bool {
	const maxBitsToCheck = 32
	count := 0

	bytesToCheck := (maxBitsToCheck + 7) / 8
	if bytesToCheck > len(b) {
		bytesToCheck = len(b)
	}

	stopped := false
	for i := 0; i < bytesToCheck; i++ {
		by := b[i]
		for bit := 7; bit >= 0; bit-- {
			isZero := ((by >> uint(bit)) & 1) == 0
			if isZero && !stopped {
				count++
			}
			if !isZero {
				stopped = true
			}
			if count >= maxBitsToCheck {
				stopped = true
			}
		}
	}

	return count >= minBits
}
