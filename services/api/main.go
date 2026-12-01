// Command silentsnake-api is SilentSnake's local REST API (docs/api/rest-api.md). It runs the
// capture engine as a child process, aggregates its events, and serves them on 127.0.0.1
// only, behind a bearer token. It holds no capabilities and refuses to run as root.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const defaultPort = 8765 // silentsnake.yaml llm.providers.local.port

func main() {
	log.SetFlags(0)
	log.SetPrefix("silentsnake-api: ")
	home, _ := os.UserHomeDir()
	bin := flag.String("capture-bin", filepath.Join(home, ".local", "bin", "silentsnake-capture"), "capture engine binary")
	iface := flag.String("interface", "any", "interface to capture on")
	listen := flag.String("listen", fmt.Sprintf("127.0.0.1:%d", defaultPort), "listen address (must be 127.0.0.1)")
	flag.Parse()

	// ADV-0035: no root identity, no group 0, no capability in any set. Fails closed.
	if err := checkSelfUnprivileged(); err != nil {
		log.Fatal(err)
	}
	// ADV-0043 (1): no core dumps, not dumpable, before the token is read.
	if err := hardenProcess(); err != nil {
		log.Fatal(err)
	}
	port, err := loopbackPort(*listen)
	if err != nil {
		log.Fatal(err)
	}
	if strings.ContainsAny(*iface, " \t\n/") || *iface == "" || len(*iface) > 64 {
		log.Fatal("invalid --interface")
	}
	dir, err := configDir()
	if err != nil {
		log.Fatal(err)
	}
	token, created, err := loadOrCreateToken(filepath.Join(dir, "api-token"))
	if err != nil {
		log.Fatal(err)
	}
	if created {
		log.Printf("created API token in %s (mode 0600)", filepath.Join(dir, "api-token"))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	state := NewState(*iface, time.Now)
	hub := NewHub()
	supDone := make(chan struct{})
	go func() {
		defer close(supDone)
		(&Supervisor{Bin: *bin, Interface: *iface, State: state, Hub: hub}).Run(ctx)
	}()

	ln, err := net.Listen("tcp4", *listen)
	if err != nil {
		log.Fatal(err)
	}
	if err := reserveIPv6Loopback(port); err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Handler:           NewServer(state, hub, token, port).Handler(),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       15 * time.Second, // ADV-0037: idle keep-alives are released sooner
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Printf("listening on http://%s (capture: %s on %s)", *listen, *bin, *iface)
	if err := srv.Serve(newLimitListener(ln, maxConns)); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	// Don't leave the capture engine running after the API exits: the cancelled context kills
	// it, and the supervisor returns once it has been reaped.
	select {
	case <-supDone:
	case <-time.After(3 * time.Second):
		log.Print("capture engine did not stop within 3 s")
	}
}

// loopbackPort accepts only 127.0.0.1:<port> (CLAUDE.md section 4: bind 127.0.0.1 only).
func loopbackPort(addr string) (int, error) {
	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, fmt.Errorf("invalid --listen %q: %w", addr, err)
	}
	if host != "127.0.0.1" {
		return 0, fmt.Errorf("refusing to listen on %q: only 127.0.0.1 is allowed", host)
	}
	var port int
	if _, err := fmt.Sscanf(p, "%d", &port); err != nil || port < 1 || port > 65535 || fmt.Sprint(port) != p {
		return 0, fmt.Errorf("invalid port %q", p)
	}
	return port, nil
}

// reserveIPv6Loopback holds [::1]:port so another local user cannot squat it and receive
// requests from clients that resolve a name to ::1 (ADV-0034 a). Every connection there is
// closed at once: no HTTP is spoken. If the port is taken, refuse to start: someone may be
// squatting. If the host has no IPv6, nobody can bind it either, so carry on.
func reserveIPv6Loopback(port int) error {
	ln, err := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port))
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			return fmt.Errorf("[::1]:%d is already in use by another process; refusing to start (possible port squatting, ADV-0034)", port)
		}
		log.Printf("note: IPv6 loopback unavailable (%v); nothing to reserve", err)
		return nil
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return nil
}

// configDir returns $XDG_DATA_HOME/silentsnake/config (default ~/.local/share/...), creating
// it 0700 if needed and refusing to use it if it or its parent is looser than 0700.
func configDir() (string, error) {
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" || !filepath.IsAbs(base) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "share")
	}
	// ADV-0043 (4): the base itself (often ~/.local/share, 0755) must be ours and not
	// writable by others, or another user could swap the silentsnake/ directory.
	if fi, err := os.Stat(base); err == nil { // #nosec G703 -- base is the user's own XDG_DATA_HOME (absolute) or ~/.local/share, by design (CLAUDE.md section 2); owner and mode checked here
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() || fi.Mode().Perm()&0o022 != 0 {
			return "", fmt.Errorf("%s must be owned by the current user and not writable by group or others; refusing to start", base)
		}
	}
	root := filepath.Join(base, "silentsnake")
	dir := filepath.Join(root, "config")
	if err := os.MkdirAll(dir, 0o700); err != nil { // #nosec G703 -- under the checked base, fixed names; each level is verified by private() below
		return "", err
	}
	for _, d := range []string{root, dir} {
		if err := private(d, true); err != nil {
			return "", err
		}
	}
	return dir, nil
}

// private checks that path is owned by us and has no group/other permissions.
func private(path string, isDir bool) error {
	fi, err := os.Lstat(path) // #nosec G703 -- path is built from the checked base and fixed names; Lstat does not follow symlinks
	if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSymlink != 0 || fi.IsDir() != isDir {
		return fmt.Errorf("%s: unexpected file type", path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s: not owned by the current user", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s: permissions %o are looser than 0700/0600; refusing to start", path, fi.Mode().Perm())
	}
	return nil
}

// loadOrCreateToken reads the 64-hex-char token, or creates one (32 random bytes) with 0600.
// The existing file is opened with O_NOFOLLOW|O_NONBLOCK and checked on the open descriptor
// (type, owner, mode) before anything is read, with a size cap (ADV-0043 2): no symlink is
// followed, a FIFO cannot block startup, and there is no check-then-read race.
func loadOrCreateToken(path string) ([]byte, bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- fixed name in the 0700 config dir; O_NOFOLLOW, then type/owner/mode checked on the descriptor
	if err == nil {
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return nil, false, err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		switch {
		case !fi.Mode().IsRegular():
			return nil, false, fmt.Errorf("%s: not a regular file; refusing to start", path)
		case !ok || int(st.Uid) != os.Getuid():
			return nil, false, fmt.Errorf("%s: not owned by the current user", path)
		case fi.Mode().Perm()&0o077 != 0:
			return nil, false, fmt.Errorf("%s: permissions %o are looser than 0600; refusing to start", path, fi.Mode().Perm())
		}
		b, err := io.ReadAll(io.LimitReader(f, 128))
		if err != nil {
			return nil, false, err
		}
		t := strings.TrimSpace(string(b))
		if _, err := hex.DecodeString(t); err != nil || len(t) != 64 {
			return nil, false, fmt.Errorf("%s: malformed token; delete it to create a new one", path)
		}
		return []byte(t), false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, fmt.Errorf("%s: %w (a symlink is refused)", path, err)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, false, err
	}
	t := hex.EncodeToString(raw)
	f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- fixed name in the 0700 config dir; O_EXCL|O_NOFOLLOW, mode 0600
	if err != nil {
		return nil, false, err
	}
	if _, err := f.WriteString(t + "\n"); err != nil {
		_ = f.Close() // the write error is the one reported (gosec G104)
		return nil, false, err
	}
	if err := f.Close(); err != nil {
		return nil, false, err
	}
	return []byte(t), true, nil
}
