package main

import (
	"fmt"
	"testing"
	"time"
)

// Replays of ADV-0038 (a), (b), (c): the overall risk must not be emptied by churn, by an
// engine restart, or by time while a flagged flow is still open.

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func applyLine(t *testing.T, st *State, line string) {
	t.Helper()
	ev, ts, err := parseEvent([]byte(line))
	if err != nil {
		t.Fatalf("parse %q: %v", line, err)
	}
	st.Apply(ev, ts)
}

func evTS(c *clock) string { return c.t.UTC().Format(time.RFC3339Nano) }

func engineStart(c *clock) string {
	return fmt.Sprintf(`{"schema":"silentsnake.capture/1","seq":1,"ts":%q,"type":"engine_start","version":"0.1.0","source":{"kind":"live","name":"lo","link_type":"ethernet","euid":1000,"cap_net_raw":true},"summary":"start"}`, evTS(c))
}

// flaggedFlow opens an inbound Telnet flow with a legacy TLS anomaly: 25 + 20 + 30 = 75.
func flaggedFlow(t *testing.T, st *State, c *clock, id int) {
	applyLine(t, st, fmt.Sprintf(`{"schema":"silentsnake.capture/1","seq":2,"ts":%q,"type":"flow_start","flow_id":%d,"proto":"tcp","direction":"inbound","initiator":{"ip":"203.0.113.9","port":40000},"responder":{"ip":"192.168.1.10","port":23},"initiator_inferred":false,"service":"telnet","summary":"in"}`, evTS(c), id))
	applyLine(t, st, fmt.Sprintf(`{"schema":"silentsnake.capture/1","seq":3,"ts":%q,"type":"tls_client_hello","flow_id":%d,"client":{"ip":"203.0.113.9","port":40000},"server":{"ip":"192.168.1.10","port":23},"server_name":"x.example","ech":false,"anomalies":["legacy_tls_version"],"summary":"tls"}`, evTS(c), id))
}

func endFlow(t *testing.T, st *State, c *clock, id int) {
	applyLine(t, st, fmt.Sprintf(`{"schema":"silentsnake.capture/1","seq":4,"ts":%q,"type":"flow_end","flow_id":%d,"proto":"tcp","direction":"local","initiator":{"ip":"127.0.0.1","port":1000},"responder":{"ip":"127.0.0.1","port":1},"initiator_inferred":false,"reason":"reset","duration_ms":1,"initiator_packets":1,"initiator_bytes":60,"responder_packets":1,"responder_bytes":54,"summary":"end"}`, evTS(c), id))
}

func harmlessFlow(t *testing.T, st *State, c *clock, id int) {
	applyLine(t, st, fmt.Sprintf(`{"schema":"silentsnake.capture/1","seq":5,"ts":%q,"type":"flow_start","flow_id":%d,"proto":"tcp","direction":"local","initiator":{"ip":"127.0.0.1","port":1000},"responder":{"ip":"127.0.0.1","port":1},"initiator_inferred":false,"summary":"local"}`, evTS(c), id))
	endFlow(t, st, c, id)
}

func newClockedState(t *testing.T) (*State, *clock) {
	c := &clock{t: fixedNow()}
	st := NewState("lo", c.now)
	applyLine(t, st, engineStart(c))
	return st, c
}

func TestRiskSurvivesChurn(t *testing.T) {
	// ADV-0038 (a): 600 short flows evicted an ended flagged flow (60 -> 0).
	st, c := newClockedState(t)
	flaggedFlow(t, st, c, 1)
	endFlow(t, st, c, 1)
	for i := 0; i < 2*maxRecentFlows; i++ {
		harmlessFlow(t, st, c, 100+i)
	}
	o := st.Overview()
	if o.Risk.Score != 75 || o.FlaggedFlows != 1 {
		t.Fatalf("after churn: risk %d flagged %d", o.Risk.Score, o.FlaggedFlows)
	}
	found := false
	for _, f := range st.Connections("recent", maxListLimit) {
		found = found || (f.ID == 1 && f.Status == "flagged")
	}
	if !found {
		t.Fatal("flagged flow gone from /v1/connections after churn")
	}
	// It still ages out normally once it ended more than riskWindow ago.
	c.t = c.t.Add(riskWindow + time.Second)
	if o := st.Overview(); o.Risk.Score != 0 || o.FlaggedFlows != 0 {
		t.Fatalf("after window: risk %d flagged %d", o.Risk.Score, o.FlaggedFlows)
	}
}

func TestRiskSurvivesEngineRestart(t *testing.T) {
	// ADV-0038 (b): an engine restart erased an open flagged flow and left no trace.
	st, c := newClockedState(t)
	flaggedFlow(t, st, c, 1)
	st.EngineFailed("signal: killed")
	c.t = c.t.Add(2 * time.Second)
	applyLine(t, st, engineStart(c))
	o := st.Overview()
	if o.Risk.Score != 75 || o.FlaggedFlows != 1 || o.Engine.Restarts != 1 || o.Engine.LastFailure != "signal: killed" {
		t.Fatalf("after restart: risk %d flagged %d restarts %d failure %q", o.Risk.Score, o.FlaggedFlows, o.Engine.Restarts, o.Engine.LastFailure)
	}
	hasRestartReason := false
	for _, r := range o.Risk.Reasons {
		hasRestartReason = hasRestartReason || len(r) > 30 && r[:30] == "the capture engine restarted ("
	}
	if !hasRestartReason {
		t.Fatalf("no restart reason: %v", o.Risk.Reasons)
	}
	conns := st.Connections("recent", maxListLimit)
	if len(conns) != 1 || conns[0].EndReason != "engine_restart" || conns[0].Run != 1 {
		t.Fatalf("closed flow: %+v", conns)
	}
	// A new run's flow_id 1 is distinguishable from the old one by run (ADV-0044 2).
	flaggedFlow(t, st, c, 1)
	if a := st.Connections("active", 1); len(a) != 1 || a[0].Run != 2 {
		t.Fatalf("new run flow: %+v", a)
	}
}

func TestOpenFlaggedFlowNeverAgesOut(t *testing.T) {
	// ADV-0038 (c): an open flagged flow scored 0 after 5 minutes while still open.
	st, c := newClockedState(t)
	flaggedFlow(t, st, c, 1)
	for _, d := range []time.Duration{time.Minute, 6 * time.Minute, time.Hour} {
		c.t = fixedNow().Add(d)
		if o := st.Overview(); o.Risk.Score != 75 || o.FlaggedFlows != 1 {
			t.Fatalf("at +%s: risk %d flagged %d", d, o.Risk.Score, o.FlaggedFlows)
		}
	}
}

func TestHugeDurationIsClamped(t *testing.T) {
	// gosec G115: a duration_ms near 2^64 must not wrap Started into the future.
	st, c := newClockedState(t)
	applyLine(t, st, fmt.Sprintf(`{"schema":"silentsnake.capture/1","seq":9,"ts":%q,"type":"flow_end","flow_id":77,"proto":"tcp","direction":"local","initiator":{"ip":"127.0.0.1","port":1000},"responder":{"ip":"127.0.0.1","port":1},"initiator_inferred":false,"reason":"reset","duration_ms":18446744073709551615,"initiator_packets":1,"initiator_bytes":1,"responder_packets":1,"responder_bytes":1,"summary":"end"}`, evTS(c)))
	f := st.Connections("recent", 1)[0]
	if !f.Started.Before(c.t) {
		t.Fatalf("started %s is not before %s", f.Started, c.t)
	}
}
