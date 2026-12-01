package main

// Mutual challenge-response (ADV-0034, ADR-0003 decision 1, docs/api/rest-api.md "Authentication").
//
// The long-term token in config/api-token is a pre-shared key: it is used only as an
// HMAC-SHA256 key and never crosses the socket. The server proves knowledge of it first, so a
// client talking to an impostor (a port squatter) stops before it reveals anything:
//
//	GET /v1/auth/challenge?client_nonce=<64 hex>
//	  -> {"server_nonce": <64 hex>, "server_proof": HMAC(key, "silentsnake.api/1 server" 0x00 cn sn)}
//	GET /v1/auth/session   Authorization: SilentSnake-HMAC nonce=<sn hex>, proof=<HMAC(key, "silentsnake.api/1 client" 0x00 sn cn) hex>
//	  -> {"session": <64 hex>, "idle_ttl_s": 600}
//
// key is the token file's 64 hex characters as ASCII bytes; cn and sn are the raw 32-byte
// nonces. Server nonces are single-use (consumed by any session attempt) and expire after
// nonceTTL. Session bearers live in memory only, are stored by SHA-256 so lookups don't leak
// timing on the secret, and expire after sessionIdleTTL without use.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"
)

const (
	authLabelServer  = "silentsnake.api/1 server"
	authLabelClient  = "silentsnake.api/1 client"
	authScheme       = "SilentSnake-HMAC "
	nonceLen         = 32
	nonceTTL         = 30 * time.Second
	maxPendingNonces = 64
	sessionIdleTTL   = 10 * time.Minute
	maxSessions      = 16
)

var (
	errAuthBusy   = errors.New("too many pending challenges")
	errAuthFailed = errors.New("authentication failed")
)

type nonce = [nonceLen]byte

type pendingChallenge struct {
	client  nonce
	expires time.Time
}

type authStore struct {
	mu       sync.Mutex
	key      []byte
	now      func() time.Time
	pending  map[nonce]pendingChallenge
	sessions map[[sha256.Size]byte]time.Time // SHA-256(bearer) -> last use
}

func newAuthStore(key []byte, now func() time.Time) *authStore {
	return &authStore{key: key, now: now,
		pending:  map[nonce]pendingChallenge{},
		sessions: map[[sha256.Size]byte]time.Time{}}
}

// authMAC = HMAC-SHA256(key, label || 0x00 || a || b).
func authMAC(key []byte, label string, a, b []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label))
	m.Write([]byte{0})
	m.Write(a)
	m.Write(b)
	return m.Sum(nil)
}

// decodeHex32 accepts exactly 64 lowercase hex characters.
func decodeHex32(s string) (nonce, bool) {
	var out nonce
	if len(s) != 2*nonceLen || strings.ToLower(s) != s {
		return out, false
	}
	if _, err := hex.Decode(out[:], []byte(s)); err != nil {
		return out, false
	}
	return out, true
}

// Challenge issues a single-use server nonce and the server's proof for clientNonce.
func (a *authStore) Challenge(clientNonce nonce) (nonce, []byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	t := a.now()
	for k, p := range a.pending {
		if !t.Before(p.expires) {
			delete(a.pending, k)
		}
	}
	if len(a.pending) >= maxPendingNonces {
		return nonce{}, nil, errAuthBusy
	}
	var sn nonce
	_, _ = rand.Read(sn[:]) // crypto/rand.Read never fails (Go 1.24+); it crashes instead
	a.pending[sn] = pendingChallenge{client: clientNonce, expires: t.Add(nonceTTL)}
	return sn, authMAC(a.key, authLabelServer, clientNonce[:], sn[:]), nil
}

// Open consumes serverNonce and, if clientProof is right, returns a new session bearer.
func (a *authStore) Open(serverNonce nonce, clientProof []byte) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p, ok := a.pending[serverNonce]
	delete(a.pending, serverNonce) // single use, even on failure
	t := a.now()
	if !ok || !t.Before(p.expires) {
		return "", errAuthFailed
	}
	if !hmac.Equal(authMAC(a.key, authLabelClient, serverNonce[:], p.client[:]), clientProof) {
		return "", errAuthFailed
	}
	a.expireSessions(t)
	if len(a.sessions) >= maxSessions {
		a.evictOldestSession()
	}
	var raw [32]byte
	_, _ = rand.Read(raw[:])
	bearer := hex.EncodeToString(raw[:])
	a.sessions[sha256.Sum256([]byte(bearer))] = t
	return bearer, nil
}

// Valid reports whether bearer is a live session and refreshes its idle timer.
func (a *authStore) Valid(bearer string) bool {
	if _, ok := decodeHex32(bearer); !ok {
		return false
	}
	h := sha256.Sum256([]byte(bearer))
	a.mu.Lock()
	defer a.mu.Unlock()
	last, ok := a.sessions[h]
	t := a.now()
	if !ok {
		return false
	}
	if t.Sub(last) > sessionIdleTTL {
		delete(a.sessions, h)
		return false
	}
	a.sessions[h] = t
	return true
}

func (a *authStore) expireSessions(t time.Time) {
	for k, last := range a.sessions {
		if t.Sub(last) > sessionIdleTTL {
			delete(a.sessions, k)
		}
	}
}

func (a *authStore) evictOldestSession() {
	var oldestKey [sha256.Size]byte
	var oldest time.Time
	first := true
	for k, last := range a.sessions {
		if first || last.Before(oldest) {
			oldestKey, oldest, first = k, last, false
		}
	}
	if !first {
		delete(a.sessions, oldestKey)
	}
}

// parseHMACAuth parses `SilentSnake-HMAC nonce=<64 hex>, proof=<64 hex>` exactly.
func parseHMACAuth(h string) (nonce, []byte, bool) {
	rest, ok := strings.CutPrefix(h, authScheme+"nonce=")
	if !ok {
		return nonce{}, nil, false
	}
	n, rest, ok := strings.Cut(rest, ", proof=")
	if !ok {
		return nonce{}, nil, false
	}
	sn, ok1 := decodeHex32(n)
	proof, ok2 := decodeHex32(rest)
	if !ok1 || !ok2 {
		return nonce{}, nil, false
	}
	return sn, proof[:], true
}
