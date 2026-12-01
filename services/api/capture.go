package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// maxLine bounds one capture event line. A longer line is counted as rejected and
	// skipped up to its newline; it never stops the reader (ADV-0039).
	maxLine = 1 << 20
	// defaultStaleAfter: the engine runs with --stats 1, so this long without any output
	// means it is stopped or stuck. It is then killed and restarted (ADV-0039).
	defaultStaleAfter = 5 * time.Second
)

// Supervisor runs the capture engine as a child process and feeds its stdout into State and
// the Hub. The engine gets CAP_NET_RAW from its own file capability, granted by the admin
// with `sudo setcap` (ADR-0003 decision 2); this service holds no capabilities (privilege.go).
// If the engine exits or stalls, it is restarted with backoff and the failure is visible in
// /v1/overview.
type Supervisor struct {
	Bin        string
	Interface  string
	State      *State
	Hub        *Hub
	StaleAfter time.Duration // 0 means defaultStaleAfter
}

func (s *Supervisor) Run(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := s.runOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		msg := "capture engine exited"
		if err != nil {
			msg = err.Error()
		}
		s.State.EngineFailed(msg)
		log.Printf("capture: %s; restarting in %s", msg, backoff)
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

func (s *Supervisor) runOnce(ctx context.Context) error {
	if err := checkCaptureBin(s.Bin); err != nil {
		return err
	}
	stale := s.StaleAfter
	if stale <= 0 {
		stale = defaultStaleAfter
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(cctx, s.Bin, "-i", s.Interface, "--stats", "1") // #nosec G204 -- binary checked by checkCaptureBin; fixed arguments; --interface validated in main
	cmd.Env = []string{"LANG=C.UTF-8"}                                         // minimal environment (ADV-0043 3)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr strings.Builder
	cmd.Stderr = &limitedWriter{w: &stderr, left: 4096}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("cannot start capture engine %q: %w", s.Bin, err)
	}

	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var stalled atomic.Bool
	go func() { // watchdog
		tick := time.NewTicker(max(stale/5, 10*time.Millisecond))
		defer tick.Stop()
		for {
			select {
			case <-cctx.Done():
				return
			case <-tick.C:
				if time.Since(time.Unix(0, last.Load())) > stale {
					stalled.Store(true)
					cancel() // kills the child, even a stopped one (SIGKILL)
					return
				}
			}
		}
	}()

	s.consume(stdout, func() { last.Store(time.Now().UnixNano()) })
	// No cancel here: at EOF the engine is normally exiting, and killing it would turn a clean
	// exit into "context canceled". If it closed stdout but hangs, the watchdog kills it.
	err = cmd.Wait()
	if stalled.Load() {
		return fmt.Errorf("capture engine stalled: no output for %s, so it was killed and restarted", stale)
	}
	if msg := strings.TrimSpace(stderr.String()); msg != "" {
		return fmt.Errorf("capture engine: %s", msg)
	}
	return err
}

// consume applies every line until the stream ends. seen is called for every line,
// including rejected ones, so the watchdog knows the engine is alive.
func (s *Supervisor) consume(r io.Reader, seen func()) {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, tooLong, err := readLine(br, maxLine)
		if tooLong || len(line) > 0 {
			seen()
		}
		switch {
		case tooLong:
			s.State.Rejected()
		case len(line) > 0:
			ev, ts, perr := parseEvent(line)
			if perr != nil {
				s.State.Rejected()
			} else {
				s.Hub.Publish(s.State.Apply(ev, ts))
			}
		}
		if err != nil {
			return
		}
	}
}

// readLine returns the next line without its newline. A line longer than limit is read to
// its end and discarded, and tooLong is set; memory use stays bounded by limit.
func readLine(br *bufio.Reader, limit int) (line []byte, tooLong bool, err error) {
	var buf []byte
	for {
		chunk, rerr := br.ReadSlice('\n')
		if !tooLong {
			if len(buf)+len(chunk) > limit+1 { // +1 for the newline itself
				tooLong, buf = true, nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if errors.Is(rerr, bufio.ErrBufferFull) {
			continue
		}
		if tooLong {
			return nil, true, rerr
		}
		return bytes.TrimSuffix(buf, []byte("\n")), false, rerr
	}
}

// checkCaptureBin refuses an engine binary another user could replace: it and its directory
// must be owned by root or the current user and not writable by group or others. The binary
// must be a regular executable file (ADV-0043 3). Checked before every start.
func checkCaptureBin(path string) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("capture engine %q: %w", path, err)
	}
	for _, p := range []string{real, filepath.Dir(real)} {
		fi, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("capture engine %q: %w", p, err)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || (st.Uid != 0 && int(st.Uid) != os.Getuid()) {
			return fmt.Errorf("refusing capture engine: %s is not owned by root or the current user", p)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("refusing capture engine: %s is writable by group or others (mode %o)", p, fi.Mode().Perm())
		}
	}
	fi, _ := os.Stat(real)
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o100 == 0 {
		return fmt.Errorf("refusing capture engine: %s is not an executable regular file", real)
	}
	return nil
}

type limitedWriter struct {
	w    io.Writer
	left int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	n := len(p)
	if l.left > 0 {
		k := min(n, l.left)
		_, _ = l.w.Write(p[:k])
		l.left -= k
	}
	return n, nil
}
