package main

// Least-privilege guard for the API (ADV-0035, ADR-0003 decision 2). The API serves HTTP and
// holds secrets, so it must hold no privilege at all: no uid or gid 0 in any slot, no group 0,
// and no capability in the inheritable, permitted, effective or ambient sets. CAP_NET_RAW
// belongs to the capture binary only (CLAUDE.md section 4). Mirrors
// crates/capture/src/privilege.rs, but stricter: no capability is allowed.
//
// The bounding set is not checked: it is the default full set for ordinary processes and
// grants nothing by itself.

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

// Identity is the subset of /proc/self/status the guard needs.
type Identity struct {
	Uids, Gids                     [4]uint32 // real, effective, saved, filesystem
	RootGroup                      bool      // group 0 among the supplementary groups
	CapInh, CapPrm, CapEff, CapAmb uint64
}

var errStatus = errors.New("cannot parse /proc/self/status; refusing to start")

func parseIDs(s string) ([4]uint32, bool) {
	var out [4]uint32
	f := strings.Fields(s)
	if len(f) != 4 {
		return out, false
	}
	for i, v := range f {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return out, false
		}
		out[i] = uint32(n)
	}
	return out, true
}

func parseMask(s string) (uint64, bool) {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 16, 64)
	return n, err == nil
}

// ParseStatus reads Uid, Gid, Groups, CapInh, CapPrm, CapEff and CapAmb. A missing or
// malformed line is an error, so the caller fails closed.
func ParseStatus(status string) (Identity, error) {
	var id Identity
	seen := map[string]bool{}
	for line := range strings.Lines(status) {
		key, rest, ok := strings.Cut(strings.TrimRight(line, "\n"), ":")
		if !ok {
			continue
		}
		good := true
		switch key {
		case "Uid":
			id.Uids, good = parseIDs(rest)
		case "Gid":
			id.Gids, good = parseIDs(rest)
		case "Groups":
			for _, g := range strings.Fields(rest) {
				n, err := strconv.ParseUint(g, 10, 32)
				if err != nil {
					good = false
					break
				}
				id.RootGroup = id.RootGroup || n == 0
			}
		case "CapInh":
			id.CapInh, good = parseMask(rest)
		case "CapPrm":
			id.CapPrm, good = parseMask(rest)
		case "CapEff":
			id.CapEff, good = parseMask(rest)
		case "CapAmb":
			id.CapAmb, good = parseMask(rest)
		default:
			continue
		}
		if !good {
			return Identity{}, errStatus
		}
		seen[key] = true
	}
	for _, k := range []string{"Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapAmb"} {
		if !seen[k] {
			return Identity{}, errStatus
		}
	}
	return id, nil
}

// CheckUnprivileged refuses any root identity and any capability.
func CheckUnprivileged(id Identity) error {
	if slices.Contains(id.Uids[:], 0) || slices.Contains(id.Gids[:], 0) || id.RootGroup {
		return fmt.Errorf("refusing to run with a root identity (uids %v, gids %v, root group %v): run the API as your own user", id.Uids, id.Gids, id.RootGroup)
	}
	for _, c := range []struct {
		name string
		set  uint64
	}{{"inheritable", id.CapInh}, {"permitted", id.CapPrm}, {"effective", id.CapEff}, {"ambient", id.CapAmb}} {
		if c.set != 0 {
			return fmt.Errorf("refusing to run with capabilities (%s set %#x): the API holds none; CAP_NET_RAW belongs to the capture binary only", c.name, c.set)
		}
	}
	return nil
}

// checkSelfUnprivileged applies the guard to the running process.
func checkSelfUnprivileged() error {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return fmt.Errorf("cannot read /proc/self/status: %w; refusing to start", err)
	}
	id, err := ParseStatus(string(b))
	if err != nil {
		return err
	}
	return CheckUnprivileged(id)
}
