package main

import (
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type challengeResp struct {
	ServerNonce string `json:"server_nonce"`
	ServerProof string `json:"server_proof"`
}

func get(s *Server, target, auth string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", target, nil)
	r.RemoteAddr, r.Host = lo, host
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

// clientHandshake runs the client side as the dashboard does: send a nonce, verify the
// server's proof with key, and only then send the client proof. It returns the session, or
// "" if the server failed to prove itself (the client sent nothing secret).
func clientHandshake(tb testing.TB, s *Server, key []byte) (session string, serverProved bool) {
	tb.Helper()
	cn := strings.Repeat("0a", 32)
	w := get(s, "/v1/auth/challenge?client_nonce="+cn, "")
	if w.Code != 200 {
		tb.Fatalf("challenge: %d %s", w.Code, w.Body.String())
	}
	var c challengeResp
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
		tb.Fatal(err)
	}
	cnRaw, _ := hex.DecodeString(cn)
	snRaw, _ := hex.DecodeString(c.ServerNonce)
	proof, _ := hex.DecodeString(c.ServerProof)
	if !hmac.Equal(proof, authMAC(key, authLabelServer, cnRaw, snRaw)) {
		return "", false
	}
	cp := hex.EncodeToString(authMAC(key, authLabelClient, snRaw, cnRaw))
	w = get(s, "/v1/auth/session", "SilentSnake-HMAC nonce="+c.ServerNonce+", proof="+cp)
	if w.Code != 200 {
		tb.Fatalf("session: %d %s", w.Code, w.Body.String())
	}
	var sr struct{ Session string }
	if err := json.Unmarshal(w.Body.Bytes(), &sr); err != nil {
		tb.Fatal(err)
	}
	return sr.Session, true
}

func login(tb testing.TB, s *Server) string {
	tb.Helper()
	sess, ok := clientHandshake(tb, s, testToken)
	if !ok || sess == "" {
		tb.Fatal("handshake with the real server failed")
	}
	return sess
}

// The same vectors are pinned in app/test/api_auth_test.dart (and were cross-checked with
// Python's hmac module), so the Go server and the Dart client cannot drift apart.
func TestAuthMACVectors(t *testing.T) {
	cn, sn := []byte(strings.Repeat("\x0a", 32)), []byte(strings.Repeat("\x0b", 32))
	if got := hex.EncodeToString(authMAC(testToken, authLabelServer, cn, sn)); got != "a3ca320fa2744e803db1bb6e7d80a5a733333c73853a3feead6c2f0e1cef36c7" {
		t.Errorf("server proof %s", got)
	}
	if got := hex.EncodeToString(authMAC(testToken, authLabelClient, sn, cn)); got != "e0d8c806900132dcd48dd4a602f93fb2cf63f4a5e6e14b7160823c9943cea69e" {
		t.Errorf("client proof %s", got)
	}
}

func TestHandshakeIssuesWorkingSession(t *testing.T) {
	_, s := loaded(t)
	sess := login(t, s)
	if w := get(s, "/v1/overview", "Bearer "+sess); w.Code != 200 {
		t.Fatalf("overview with session: %d", w.Code)
	}
	if sess == string(testToken) {
		t.Fatal("session equals the long-term token")
	}
}

func TestImpostorCannotProveItself(t *testing.T) {
	// ADV-0034: a squatter does not know the token, so its proof fails and the client stops
	// before sending anything derived from the token.
	_, real := loaded(t)
	impostor := NewServer(NewState("lo", fixedNow), NewHub(), []byte(strings.Repeat("cd", 32)), defaultPort)
	if _, ok := clientHandshake(t, impostor, testToken); ok {
		t.Fatal("client accepted an impostor's proof")
	}
	if _, ok := clientHandshake(t, real, testToken); !ok {
		t.Fatal("client rejected the real server")
	}
}

func TestServerNonceIsSingleUse(t *testing.T) {
	_, s := loaded(t)
	cn := strings.Repeat("0b", 32)
	var c challengeResp
	_ = json.Unmarshal(get(s, "/v1/auth/challenge?client_nonce="+cn, "").Body.Bytes(), &c)
	cnRaw, _ := hex.DecodeString(cn)
	snRaw, _ := hex.DecodeString(c.ServerNonce)
	hdr := "SilentSnake-HMAC nonce=" + c.ServerNonce + ", proof=" + hex.EncodeToString(authMAC(testToken, authLabelClient, snRaw, cnRaw))
	if w := get(s, "/v1/auth/session", hdr); w.Code != 200 {
		t.Fatalf("first use: %d", w.Code)
	}
	if w := get(s, "/v1/auth/session", hdr); w.Code != 401 {
		t.Fatalf("replay: got %d want 401", w.Code)
	}
}

func TestWrongClientProofConsumesNonce(t *testing.T) {
	_, s := loaded(t)
	cn := strings.Repeat("0c", 32)
	var c challengeResp
	_ = json.Unmarshal(get(s, "/v1/auth/challenge?client_nonce="+cn, "").Body.Bytes(), &c)
	cnRaw, _ := hex.DecodeString(cn)
	snRaw, _ := hex.DecodeString(c.ServerNonce)
	bad := "SilentSnake-HMAC nonce=" + c.ServerNonce + ", proof=" + strings.Repeat("00", 32)
	if w := get(s, "/v1/auth/session", bad); w.Code != 401 || w.Header().Get("Connection") != "close" {
		t.Fatalf("bad proof: %d conn=%q", w.Code, w.Header().Get("Connection"))
	}
	good := "SilentSnake-HMAC nonce=" + c.ServerNonce + ", proof=" + hex.EncodeToString(authMAC(testToken, authLabelClient, snRaw, cnRaw))
	if w := get(s, "/v1/auth/session", good); w.Code != 401 {
		t.Fatalf("nonce survived a failed attempt: %d", w.Code)
	}
}

func TestMalformedHandshakeRequests(t *testing.T) {
	_, s := loaded(t)
	for _, q := range []string{"", "?client_nonce=", "?client_nonce=" + strings.Repeat("AB", 32), "?client_nonce=" + strings.Repeat("ab", 31),
		"?client_nonce=" + strings.Repeat("zz", 32), "?client_nonce=" + strings.Repeat("ab", 32) + "&x=1"} {
		if w := get(s, "/v1/auth/challenge"+q, ""); w.Code != 400 {
			t.Errorf("challenge %q: %d", q, w.Code)
		}
	}
	n := strings.Repeat("ab", 32)
	for _, h := range []string{"", "Bearer " + n, "SilentSnake-HMAC nonce=" + n, "SilentSnake-HMAC nonce=" + n + ",proof=" + n,
		"silentsnake-hmac nonce=" + n + ", proof=" + n, "SilentSnake-HMAC nonce=" + n + ", proof=" + n + "x"} {
		if w := get(s, "/v1/auth/session", h); w.Code != 401 {
			t.Errorf("session %q: %d", h, w.Code)
		}
	}
}

func TestNonceAndSessionExpiry(t *testing.T) {
	now := fixedNow()
	a := newAuthStore(testToken, func() time.Time { return now })
	var cn nonce
	sn, _, err := a.Challenge(cn)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(nonceTTL)
	if _, err := a.Open(sn, authMAC(testToken, authLabelClient, sn[:], cn[:])); err == nil {
		t.Fatal("expired nonce accepted")
	}
	sn, _, _ = a.Challenge(cn)
	sess, err := a.Open(sn, authMAC(testToken, authLabelClient, sn[:], cn[:]))
	if err != nil || !a.Valid(sess) {
		t.Fatalf("fresh session: %v", err)
	}
	now = now.Add(sessionIdleTTL - time.Second)
	if !a.Valid(sess) {
		t.Fatal("session expired while in use")
	}
	now = now.Add(sessionIdleTTL + time.Second)
	if a.Valid(sess) {
		t.Fatal("idle session still valid")
	}
}

func TestPendingAndSessionCaps(t *testing.T) {
	now := fixedNow()
	a := newAuthStore(testToken, func() time.Time { return now })
	var cn nonce
	for i := 0; i < maxPendingNonces; i++ {
		if _, _, err := a.Challenge(cn); err != nil {
			t.Fatalf("challenge %d: %v", i, err)
		}
	}
	if _, _, err := a.Challenge(cn); err != errAuthBusy {
		t.Fatalf("over cap: %v", err)
	}
	now = now.Add(nonceTTL) // all expire, so new challenges are accepted again
	var first string
	for i := 0; i <= maxSessions; i++ {
		now = now.Add(time.Second)
		sn, _, err := a.Challenge(cn)
		if err != nil {
			t.Fatal(err)
		}
		s, err := a.Open(sn, authMAC(testToken, authLabelClient, sn[:], cn[:]))
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = s
		}
	}
	if len(a.sessions) != maxSessions || a.Valid(first) {
		t.Fatalf("sessions %d, oldest still valid %v", len(a.sessions), a.Valid(first))
	}
}

func TestUnauthenticatedFloodDoesNotStarveSession(t *testing.T) {
	// ADV-0036: 15/15 dashboard requests got 429 while another user flooded without a token.
	_, s := loaded(t)
	sess := login(t, s)
	flood := 0
	for i := 0; i < 1000; i++ {
		if w := get(s, "/v1/health", ""); w.Code == 429 {
			flood++
		}
		if w := get(s, "/v1/auth/challenge?client_nonce="+strings.Repeat("ab", 32), ""); w.Code == 429 {
			flood++
		}
	}
	if flood == 0 {
		t.Fatal("pre-auth bucket never limited the flood")
	}
	for i := 0; i < 10; i++ {
		if w := get(s, "/v1/overview", "Bearer "+sess); w.Code != 200 {
			t.Fatalf("session request %d during flood: %d", i, w.Code)
		}
	}
}

func TestRejectionsCloseTheConnection(t *testing.T) {
	// ADV-0037: a rejected request must not leave an idle keep-alive connection behind.
	_, s := loaded(t)
	r := httptest.NewRequest("GET", "/v1/health", nil)
	r.RemoteAddr, r.Host = lo, "evil.example:8765"
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 403 || w.Header().Get("Connection") != "close" {
		t.Fatalf("bad host: %d conn=%q", w.Code, w.Header().Get("Connection"))
	}
	if w := get(s, "/v1/health", ""); w.Code != 401 || w.Header().Get("Connection") != "close" {
		t.Fatalf("no session: %d conn=%q", w.Code, w.Header().Get("Connection"))
	}
}
