package main

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadLineSkipsOverlongLines(t *testing.T) {
	in := "a\n" + strings.Repeat("x", 3000) + "\nb\n" + strings.Repeat("y", 100) + "\nlast"
	br := bufio.NewReaderSize(strings.NewReader(in), 16) // small buffer: exercises ErrBufferFull
	type got struct {
		line    string
		tooLong bool
	}
	var out []got
	for {
		l, long, err := readLine(br, 200)
		if long || len(l) > 0 {
			out = append(out, got{string(l), long})
		}
		if err != nil {
			break
		}
	}
	want := []got{{"a", false}, {"", true}, {"b", false}, {strings.Repeat("y", 100), false}, {"last", false}}
	if len(out) != len(want) {
		t.Fatalf("got %+v", out)
	}
	for i := range want {
		if out[i] != want[i] {
			t.Errorf("line %d: got %+v want %+v", i, out[i], want[i])
		}
	}
}

// fakeEngine writes an executable shell script standing in for silentsnake-capture.
func fakeEngine(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "fake-capture")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWatchdogKillsStalledEngine(t *testing.T) {
	// ADV-0039 (1): a SIGSTOPped engine left running:true and frozen data. Here the engine
	// prints engine_start, then goes silent.
	bin := fakeEngine(t, "echo '"+sampleLines[0]+"'\nexec sleep 30")
	st := NewState("lo", time.Now)
	s := &Supervisor{Bin: bin, Interface: "lo", State: st, Hub: NewHub(), StaleAfter: 300 * time.Millisecond}
	start := time.Now()
	err := s.runOnce(context.Background())
	if err == nil || !strings.Contains(err.Error(), "stalled") {
		t.Fatalf("runOnce: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("stall detected after %s", d)
	}
	if st.Overview().Engine.LastEventAt.IsZero() {
		t.Fatal("last_event_at not set")
	}
}

func TestOverlongLineDoesNotStopTheReader(t *testing.T) {
	// ADV-0039 (2): one line over 1 MiB stopped the reader for good and froze the data.
	bin := fakeEngine(t, "echo '"+sampleLines[0]+"'\nhead -c 2000000 /dev/zero | tr '\\000' x\necho\necho '"+sampleLines[6]+"'")
	st := NewState("lo", time.Now)
	s := &Supervisor{Bin: bin, Interface: "lo", State: st, Hub: NewHub(), StaleAfter: 5 * time.Second}
	if err := s.runOnce(context.Background()); err != nil {
		t.Fatalf("runOnce: %v", err)
	}
	e := st.Overview().Engine
	if e.EventsRejected != 1 || e.PacketsSeen != 13 {
		t.Fatalf("rejected %d packets_seen %d (stats after the long line must still apply)", e.EventsRejected, e.PacketsSeen)
	}
}

func TestCaptureBinChecks(t *testing.T) {
	// ADV-0043 (3): a world-writable engine in /tmp was executed.
	ok := fakeEngine(t, "exit 0")
	if err := checkCaptureBin(ok); err != nil {
		t.Fatalf("private binary refused: %v", err)
	}
	if err := os.Chmod(ok, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := checkCaptureBin(ok); err == nil {
		t.Fatal("world-writable binary accepted")
	}
	if err := os.Chmod(ok, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkCaptureBin(ok); err == nil {
		t.Fatal("non-executable binary accepted")
	}
	shared := fakeEngine(t, "exit 0")
	if err := os.Chmod(filepath.Dir(shared), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := checkCaptureBin(shared); err == nil {
		t.Fatal("binary in a world-writable directory accepted")
	}
	if err := checkCaptureBin(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing binary accepted")
	}
}
