package tls13

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"paqet/internal/stealth/record"
)

const (
	// PSKLen is the exact required length of stealth.psk in bytes.
	PSKLen = 32
	// SessionIDLen is the TLS 1.3 legacy_session_id length carrying the masked auth token.
	SessionIDLen = 32
	// SaltLen is the random prefix length inside SessionID.
	SaltLen = 16
	// DefaultReplayWindow is the default ±timestamp tolerance for ClientHello authentication.
	DefaultReplayWindow = 60 * time.Second
	// ExporterLabel is the RFC 5705 / TLS 1.3 exporter label for deriving Data Mode AEAD keys.
	ExporterLabel = "EXPERIMENTAL-paqet-ir-v1-aead"
	// ExporterKeyBytes is 32B client->server + 32B server->client ChaCha20-Poly1305 keys.
	ExporterKeyBytes = 64

	maskDomain = "paqet-ir-v1-mask"
	authDomain = "paqet-ir-v1-auth"

	defaultMaxReplayEntries = 65536
)

var (
	ErrInvalidPSK          = errors.New("tls13: PSK must be exactly 32 bytes")
	ErrInvalidClientRandom = errors.New("tls13: client_random must be exactly 32 bytes")
	ErrZeroClientRandom    = errors.New("tls13: client_random is all zeros")
)

// SessionKeys holds the directional 32-byte AEAD keys and negotiated cipher exported from
// a completed authenticated TLS 1.3 or stateless_psk handshake.
type SessionKeys struct {
	ClientToServer [32]byte
	ServerToClient [32]byte
	Cipher         string // record.CipherAES128GCM or record.CipherChaCha20Poly1305
}

// ResolveTLS13Cipher deterministically selects the Data Mode AEAD cipher for tls13_real:
//   - Explicit "aes128gcm" or "chacha20poly1305" uses that cipher directly.
//   - "auto" (or empty) derives deterministically from the mutually negotiated TLS 1.3
//     cipher suite so both peers always agree without extra wire metadata.
func ResolveTLS13Cipher(configCipher string, tlsCipherSuite uint16) string {
	switch strings.ToLower(strings.TrimSpace(configCipher)) {
	case record.CipherAES128GCM:
		return record.CipherAES128GCM
	case record.CipherChaCha20Poly1305:
		return record.CipherChaCha20Poly1305
	default:
		switch tlsCipherSuite {
		case tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384:
			return record.CipherAES128GCM
		default:
			return record.CipherChaCha20Poly1305
		}
	}
}

func sessionKeysFromExported(exported []byte) (SessionKeys, error) {
	if len(exported) != ExporterKeyBytes {
		return SessionKeys{}, fmt.Errorf("tls13: unexpected exported key length %d", len(exported))
	}
	var keys SessionKeys
	copy(keys.ClientToServer[:], exported[0:32])
	copy(keys.ServerToClient[:], exported[32:64])
	return keys, nil
}

// EncodeSessionID constructs the 32-byte masked anti-replay SessionID per SPEC.md §2.2:
//
//	salt  (16B) = crypto/rand
//	mask  (16B) = HMAC-SHA256(psk, "paqet-ir-v1-mask" || client_random || salt)[0:16]
//	plain (16B) = ts_unix_be64 (8B) || HMAC-SHA256(psk, "paqet-ir-v1-auth" || client_random || salt || ts_unix_be64)[0:8]
//	SessionID   = salt (16B) || (plain XOR mask) (16B)
func EncodeSessionID(psk, clientRandom []byte, now time.Time) ([]byte, error) {
	if len(psk) != PSKLen {
		return nil, ErrInvalidPSK
	}
	if len(clientRandom) != 32 {
		return nil, ErrInvalidClientRandom
	}
	if isAllZero(clientRandom) {
		return nil, ErrZeroClientRandom
	}

	var salt [SaltLen]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, fmt.Errorf("tls13: generate session_id salt: %w", err)
	}
	return encodeSessionIDWithSalt(psk, clientRandom, salt[:], now), nil
}

func encodeSessionIDWithSalt(psk, clientRandom, salt []byte, now time.Time) []byte {
	var tsBytes [8]byte
	binary.BigEndian.PutUint64(tsBytes[:], uint64(now.Unix()))

	mask := computeMask(psk, clientRandom, salt)
	tag := computeAuthTag(psk, clientRandom, salt, tsBytes[:])

	var plain [16]byte
	copy(plain[0:8], tsBytes[:])
	copy(plain[8:16], tag[:])

	sid := make([]byte, SessionIDLen)
	copy(sid[0:16], salt)
	for i := 0; i < 16; i++ {
		sid[16+i] = plain[i] ^ mask[i]
	}
	return sid
}

// VerifySessionID validates the masked SessionID in constant time, checks the ±window
// timestamp tolerance, and atomically records salt in cache (when non-nil) to defeat replays.
func VerifySessionID(psk, clientRandom, sessionID []byte, now time.Time, window time.Duration, cache *ReplayCache) bool {
	if len(psk) != PSKLen || len(clientRandom) != 32 || len(sessionID) != SessionIDLen {
		return false
	}
	if isAllZero(clientRandom) {
		return false
	}
	if window <= 0 {
		window = DefaultReplayWindow
	}

	salt := sessionID[0:16]
	masked := sessionID[16:32]

	mask := computeMask(psk, clientRandom, salt)
	var plain [16]byte
	for i := 0; i < 16; i++ {
		plain[i] = masked[i] ^ mask[i]
	}

	tsBytes := plain[0:8]
	gotTag := plain[8:16]
	wantTag := computeAuthTag(psk, clientRandom, salt, tsBytes)

	// Verify HMAC before touching the replay cache so unauthenticated probes cannot pollute it.
	if subtle.ConstantTimeCompare(gotTag, wantTag[:]) != 1 {
		return false
	}

	tsSec := int64(binary.BigEndian.Uint64(tsBytes))
	nowSec := now.Unix()
	diff := nowSec - tsSec
	if diff < 0 {
		diff = -diff
	}
	if diff > int64(window.Seconds()) {
		return false
	}

	if cache != nil {
		var key [SaltLen]byte
		copy(key[:], salt)
		if !cache.AddIfNew(key, now, 2*window) {
			return false
		}
	}
	return true
}

func computeMask(psk, clientRandom, salt []byte) [16]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(maskDomain))
	mac.Write(clientRandom)
	mac.Write(salt)
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	var out [16]byte
	copy(out[:], sum[0:16])
	return out
}

func computeAuthTag(psk, clientRandom, salt, tsBytes []byte) [8]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(authDomain))
	mac.Write(clientRandom)
	mac.Write(salt)
	mac.Write(tsBytes)
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	var out [8]byte
	copy(out[:], sum[0:8])
	return out
}

func isAllZero(b []byte) bool {
	var acc byte
	for _, x := range b {
		acc |= x
	}
	return acc == 0
}

// ReplayCache is a thread-safe bounded TTL cache tracking recently observed
// authenticated SessionID salts to defeat active replay attacks.
type ReplayCache struct {
	mu          sync.Mutex
	maxEntries  int
	entries     map[[SaltLen]byte]time.Time
	lastCleanup time.Time
}

// NewReplayCache constructs a ReplayCache bounded to maxEntries (default 65536).
func NewReplayCache(maxEntries int) *ReplayCache {
	if maxEntries <= 0 {
		maxEntries = defaultMaxReplayEntries
	}
	return &ReplayCache{
		maxEntries: maxEntries,
		entries:    make(map[[SaltLen]byte]time.Time),
	}
}

// AddIfNew inserts salt with expiration now+ttl if not already present (and unexpired).
// Returns true if salt is fresh and was inserted; false if it is a replay.
func (c *ReplayCache) AddIfNew(salt [SaltLen]byte, now time.Time, ttl time.Duration) bool {
	if ttl <= 0 {
		ttl = 2 * DefaultReplayWindow
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.lastCleanup.IsZero() || now.Sub(c.lastCleanup) >= ttl/2 || len(c.entries) >= c.maxEntries {
		c.evictExpiredLocked(now)
		c.lastCleanup = now
	}

	if exp, exists := c.entries[salt]; exists && now.Before(exp) {
		return false
	}

	// If still at capacity after pruning expired entries, evict the oldest entry to stay bounded.
	if len(c.entries) >= c.maxEntries {
		var oldestKey [SaltLen]byte
		var oldestExp time.Time
		first := true
		for k, exp := range c.entries {
			if first || exp.Before(oldestExp) {
				oldestKey = k
				oldestExp = exp
				first = false
			}
		}
		if !first {
			delete(c.entries, oldestKey)
		}
	}

	c.entries[salt] = now.Add(ttl)
	return true
}

// Len returns the current number of entries stored in the replay cache.
func (c *ReplayCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func (c *ReplayCache) evictExpiredLocked(now time.Time) {
	for k, exp := range c.entries {
		if !now.Before(exp) {
			delete(c.entries, k)
		}
	}
}
