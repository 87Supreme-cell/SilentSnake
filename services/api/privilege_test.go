package main

import (
	"fmt"
	"strings"
	"testing"
)

const (
	pU   = "1000\t1000\t1000\t1000"
	pZ   = "0000000000000000"
	pRAW = "0000000000002000" // CAP_NET_RAW: refused too, unlike the capture binary
)

func procStatus(uid, gid, groups, inh, prm, eff, amb string) string {
	return fmt.Sprintf("Name:\tsilentsnake-api\nUid:\t%s\nGid:\t%s\nGroups:\t%s\nCapInh:\t%s\nCapPrm:\t%s\nCapEff:\t%s\nCapBnd:\t000001ffffffffff\nCapAmb:\t%s\n",
		uid, gid, groups, inh, prm, eff, amb)
}

func mustParse(t *testing.T, s string) Identity {
	t.Helper()
	id, err := ParseStatus(s)
	if err != nil {
		t.Fatalf("ParseStatus: %v", err)
	}
	return id
}

func TestPrivilegeAcceptsPlainUser(t *testing.T) {
	if err := CheckUnprivileged(mustParse(t, procStatus(pU, pU, "10 1000 ", pZ, pZ, pZ, pZ))); err != nil {
		t.Fatal(err)
	}
	// No supplementary groups at all is fine.
	if err := CheckUnprivileged(mustParse(t, procStatus(pU, pU, "", pZ, pZ, pZ, pZ))); err != nil {
		t.Fatal(err)
	}
}

func TestPrivilegeRefusesRootInAnySlot(t *testing.T) {
	for _, s := range []string{"0\t1000\t1000\t1000", "1000\t0\t0\t0", "1000\t1000\t0\t1000", "1000\t1000\t1000\t0"} {
		if err := CheckUnprivileged(mustParse(t, procStatus(s, pU, "", pZ, pZ, pZ, pZ))); err == nil || !strings.Contains(err.Error(), "root") {
			t.Errorf("uids %q: %v", s, err)
		}
		if err := CheckUnprivileged(mustParse(t, procStatus(pU, s, "", pZ, pZ, pZ, pZ))); err == nil || !strings.Contains(err.Error(), "root") {
			t.Errorf("gids %q: %v", s, err)
		}
	}
}

func TestPrivilegeRefusesRootGroup(t *testing.T) {
	// ADV-0035 (3): --group-add 0.
	if err := CheckUnprivileged(mustParse(t, procStatus(pU, pU, "1000 0 ", pZ, pZ, pZ, pZ))); err == nil {
		t.Fatal("group 0 accepted")
	}
}

func TestPrivilegeRefusesAnyCapability(t *testing.T) {
	// ADV-0035 (1): the smoke-test deployment held CAP_NET_RAW in every set, ambient included.
	// ADV-0035 (2): SYS_ADMIN|NET_RAW|SETUID.
	cases := map[string][4]string{
		"inheritable": {pRAW, pZ, pZ, pZ},
		"permitted":   {pZ, pRAW, pZ, pZ},
		"effective":   {pZ, pZ, "0000000000202080", pZ},
		"ambient":     {pZ, pZ, pZ, pRAW},
	}
	for name, c := range cases {
		err := CheckUnprivileged(mustParse(t, procStatus(pU, pU, "", c[0], c[1], c[2], c[3])))
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPrivilegeParseFailsClosed(t *testing.T) {
	good := procStatus(pU, pU, "10 ", pZ, pZ, pZ, pZ)
	bad := map[string]string{
		"missing CapAmb":   strings.Replace(good, "CapAmb:\t"+pZ+"\n", "", 1),
		"missing Groups":   strings.Replace(good, "Groups:\t10 \n", "", 1),
		"three uids":       strings.Replace(good, "Uid:\t"+pU, "Uid:\t1000\t1000\t1000", 1),
		"bad mask":         strings.Replace(good, "CapEff:\t"+pZ, "CapEff:\tzz", 1),
		"negative uid":     strings.Replace(good, "Uid:\t"+pU, "Uid:\t-1\t1000\t1000\t1000", 1),
		"bad group":        strings.Replace(good, "Groups:\t10 ", "Groups:\tx", 1),
		"empty":            "",
		"uid out of range": strings.Replace(good, "Uid:\t"+pU, "Uid:\t4294967296\t1000\t1000\t1000", 1),
	}
	for name, s := range bad {
		if _, err := ParseStatus(s); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}
