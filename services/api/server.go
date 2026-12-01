package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxStreams   = 4
	rateBurst    = 40 // authenticated sessions (ADV-0036: never spent by unauthenticated requests)
	ratePerSec   = 20
	preAuthBurst = 20 // handshake requests and every request without a valid session
	preAuthRate  = 10
	maxListLimit = 500
	// streamWriteTimeout bounds each SSE write (ADV-0041).
	streamWriteTimeout = 10 * time.Second
)

// Server is the local REST API (docs/api/rest-api.md): GET only, 127.0.0.1 only, mutual
// HMAC handshake then session bearers (auth.go), strict query validation, and two rate-limit
// buckets so unauthenticated traffic cannot starve authenticated clients (ADV-0036).
type Server struct {
	State   *State
	Hub     *Hub
	Port    int
	auth    *authStore
	streams chan struct{}
	limiter *tokenBucket // authenticated requests only
	preAuth *tokenBucket // handshake and rejected requests
}

func NewServer(st *State, hub *Hub, token []byte, port int) *Server {
	return &Server{State: st, Hub: hub, Port: port,
		auth:    newAuthStore(token, time.Now),
		streams: make(chan struct{}, maxStreams),
		limiter: newTokenBucket(rateBurst, ratePerSec, time.Now),
		preAuth: newTokenBucket(preAuthBurst, preAuthRate, time.Now)}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/auth/challenge", s.authChallenge)
	mux.HandleFunc("GET /v1/auth/session", s.authSession)
	mux.HandleFunc("GET /v1/health", s.health)
	mux.HandleFunc("GET /v1/overview", s.overview)
	mux.HandleFunc("GET /v1/connections", s.connections)
	mux.HandleFunc("GET /v1/events", s.events)
	mux.HandleFunc("GET /v1/stream", s.stream)
	return s.guard(mux)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// reject is fail plus `Connection: close`, so a rejected client cannot hold an idle
// keep-alive connection (ADV-0037).
func reject(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Connection", "close")
	fail(w, code, msg)
}

// guard applies, in order: loopback peer, Host header (DNS-rebinding defence; the literal
// 127.0.0.1 only, ADV-0034), method, then authentication and rate limiting:
//   - /v1/auth/* (the handshake) spends the pre-auth bucket;
//   - a valid session spends the authenticated bucket;
//   - anything else spends the pre-auth bucket and is refused.
//
// So unauthenticated traffic can delay new logins but never starves an existing session.
// Every rejection is a plain JSON error with no detail on the credentials.
func (s *Server) guard(next http.Handler) http.Handler {
	wantHost := fmt.Sprintf("127.0.0.1:%d", s.Port)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() || ip.To4() == nil {
			reject(w, http.StatusForbidden, "only 127.0.0.1 may connect")
			return
		}
		// An absolute-form target (GET http://host/...) overrides the Host header in Go, so it
		// is refused outright; browsers never send it to an origin server (ADV-0044 1).
		if r.URL.Host != "" || !strings.HasPrefix(r.RequestURI, "/") {
			reject(w, http.StatusBadRequest, "absolute-form request targets are not accepted")
			return
		}
		if r.Host != wantHost {
			reject(w, http.StatusForbidden, "unexpected Host header")
			return
		}
		if r.Method != http.MethodGet {
			h.Set("Allow", "GET")
			reject(w, http.StatusMethodNotAllowed, "read-only API: GET only")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/auth/") {
			if !s.preAuth.Allow() {
				h.Set("Retry-After", "1")
				reject(w, http.StatusTooManyRequests, "rate limit exceeded")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !s.auth.Valid(bearer) {
			if !s.preAuth.Allow() {
				h.Set("Retry-After", "1")
				reject(w, http.StatusTooManyRequests, "rate limit exceeded")
				return
			}
			h.Set("WWW-Authenticate", `SilentSnake-HMAC realm="silentsnake"`)
			reject(w, http.StatusUnauthorized, "missing or invalid session")
			return
		}
		if !s.limiter.Allow() {
			h.Set("Retry-After", "1")
			fail(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// authChallenge: step 1 of the handshake (auth.go). The server proves itself first.
func (s *Server) authChallenge(w http.ResponseWriter, r *http.Request) {
	q, err := query(r, "client_nonce")
	if err != nil {
		reject(w, http.StatusBadRequest, err.Error())
		return
	}
	cn, ok := decodeHex32(q.Get("client_nonce"))
	if !ok {
		reject(w, http.StatusBadRequest, "client_nonce must be 64 lowercase hex characters")
		return
	}
	sn, proof, err := s.auth.Challenge(cn)
	if err != nil {
		w.Header().Set("Retry-After", "1")
		reject(w, http.StatusTooManyRequests, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"server_nonce": hex.EncodeToString(sn[:]),
		"server_proof": hex.EncodeToString(proof),
		"expires_in_s": int(nonceTTL / time.Second),
	})
}

// authSession: step 2. The client proves itself and receives a session bearer.
func (s *Server) authSession(w http.ResponseWriter, r *http.Request) {
	if _, err := query(r); err != nil {
		reject(w, http.StatusBadRequest, err.Error())
		return
	}
	sn, proof, ok := parseHMACAuth(r.Header.Get("Authorization"))
	if !ok {
		w.Header().Set("WWW-Authenticate", `SilentSnake-HMAC realm="silentsnake"`)
		reject(w, http.StatusUnauthorized, "missing or malformed SilentSnake-HMAC authorization")
		return
	}
	bearer, err := s.auth.Open(sn, proof)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `SilentSnake-HMAC realm="silentsnake"`)
		reject(w, http.StatusUnauthorized, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session":    bearer,
		"idle_ttl_s": int(sessionIdleTTL / time.Second),
	})
}

// query validates that only the allowed parameters are present, each at most once.
func query(r *http.Request, allowed ...string) (url.Values, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("malformed query")
	}
	ok := map[string]bool{}
	for _, a := range allowed {
		ok[a] = true
	}
	for k, v := range q {
		if !ok[k] {
			return nil, fmt.Errorf("unknown parameter %q", truncate(k, 32))
		}
		if len(v) != 1 {
			return nil, fmt.Errorf("parameter %q given more than once", k)
		}
		if v[0] == "" { // absent means default; empty is not absent (ADV-0044 3)
			return nil, fmt.Errorf("parameter %q is empty", k)
		}
	}
	return q, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// parseLimit accepts a decimal integer in [1, maxListLimit]; absent means def.
func parseLimit(v string, def int) (int, error) {
	if v == "" {
		return def, nil
	}
	if len(v) > 4 {
		return 0, fmt.Errorf("limit must be between 1 and %d", maxListLimit)
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > maxListLimit {
		return 0, fmt.Errorf("limit must be between 1 and %d", maxListLimit)
	}
	return n, nil
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if _, err := query(r); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "api": "silentsnake.api/1"})
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	if _, err := query(r); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.State.Overview())
}

func (s *Server) connections(w http.ResponseWriter, r *http.Request) {
	q, err := query(r, "state", "limit")
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	state := q.Get("state")
	switch state {
	case "":
		state = "all"
	case "active", "recent", "all":
	default:
		fail(w, http.StatusBadRequest, "state must be active, recent or all")
		return
	}
	limit, err := parseLimit(q.Get("limit"), 100)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"connections": s.State.Connections(state, limit)})
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	q, err := query(r, "limit")
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	limit, err := parseLimit(q.Get("limit"), 100)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": s.State.Events(limit)})
}

// stream is Server-Sent Events: `event: log` per capture event, `event: overview` every
// second. At most maxStreams at once.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	if _, err := query(r); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	select {
	case s.streams <- struct{}{}:
		defer func() { <-s.streams }()
	default:
		fail(w, http.StatusTooManyRequests, "too many open streams")
		return
	}
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	sub := s.Hub.Subscribe()
	defer s.Hub.Unsubscribe(sub)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var wmu sync.Mutex
	send := func(event string, v any) bool {
		b, err := json.Marshal(v)
		if err != nil {
			return false
		}
		wmu.Lock()
		defer wmu.Unlock()
		// ADV-0041: a client that stops reading loses its slot after streamWriteTimeout
		// instead of holding it forever. The overview event every second is the heartbeat.
		if err := rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return false
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !send("overview", s.State.Overview()) {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case e := <-sub.C:
			if !send("log", e) {
				return
			}
		case <-tick.C:
			o := s.State.Overview()
			if !send("overview", struct {
				Overview
				StreamDropped uint64 `json:"stream_dropped"`
			}{o, sub.Dropped.Load()}) {
				return
			}
		}
	}
}

// tokenBucket is a small global rate limiter.
type tokenBucket struct {
	mu     sync.Mutex
	tokens float64
	max    float64
	rate   float64
	last   time.Time
	now    func() time.Time
}

func newTokenBucket(burst, perSec float64, now func() time.Time) *tokenBucket {
	return &tokenBucket{tokens: burst, max: burst, rate: perSec, last: now(), now: now}
}

func (b *tokenBucket) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	t := b.now()
	b.tokens = min(b.max, b.tokens+t.Sub(b.last).Seconds()*b.rate)
	b.last = t
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
