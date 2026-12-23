//go:build linux

package controller

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"xrayq/api"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/features/inbound"
	featurestats "github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy"
)

func TestXboardTrafficCounters(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XRAYQ_TRAFFIC_DIR", dir)
	c := &Controller{panelType: "Xboard", config: &Config{}, clientInfo: api.ClientInfo{APIHost: "https://panel.invalid", NodeID: 2, NodeType: "Vless", Key: "fixture"}}
	if err := c.openJournal(); err != nil {
		t.Fatal(err)
	}
	defer c.journal.Close()
	counter := new(stats.Counter)
	counter.Set(37)
	rows := []api.UserTraffic{{UID: 2, Upload: 37}}
	samples := []sample{{counter, 37}}
	counter.Add(5)
	if err := c.record(rows, samples); err != nil || counter.Value() != 5 {
		t.Fatal("new bytes lost", err)
	}
	// A failed write must leave in-memory counters unchanged.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if c.record([]api.UserTraffic{{UID: 2, Upload: 5}}, []sample{{counter, 5}}) == nil || counter.Value() != 5 {
		t.Fatal("cleared counters after storage failure")
	}
}

func TestXboardTrafficOptOut(t *testing.T) {
	t.Setenv("XRAYQ_TRAFFIC_DIR", "")
	t.Setenv("XRAYQ_TRAFFIC_MODE", "")
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	c := &Controller{panelType: "Xboard", config: &Config{}, clientInfo: api.ClientInfo{APIHost: "https://panel.invalid", NodeID: 1, NodeType: "Vless", Key: "fixture"}}
	if err := c.openJournal(); err != nil || c.journal == nil {
		t.Fatal("expected default persistence", err)
	}
	c.journal.Close()
	c.journal = nil
	t.Setenv("XRAYQ_TRAFFIC_MODE", "off")
	if err := c.openJournal(); err != nil || c.journal != nil {
		t.Fatal("opt-out ignored", err)
	}
	t.Setenv("XRAYQ_TRAFFIC_MODE", "typo")
	if err := c.openJournal(); err == nil {
		t.Fatal("bad mode accepted")
	}
	t.Setenv("XRAYQ_TRAFFIC_MODE", "")
	for _, tc := range []struct {
		dir, panel string
		disabled   bool
	}{
		{"invalid", "NewV2board", false}, {"invalid", "Xboard", true},
	} {
		t.Setenv("XRAYQ_TRAFFIC_DIR", tc.dir)
		c := &Controller{panelType: tc.panel, config: &Config{DisableUploadTraffic: tc.disabled}}
		if c.openJournal() != nil || c.journal != nil {
			t.Fatal("unexpected journal")
		}
	}
}

type journalStats struct {
	featurestats.Manager
	counters map[string]featurestats.Counter
}

func (m journalStats) GetCounter(name string) featurestats.Counter { return m.counters[name] }

type journalUsers struct {
	proxy.Inbound
	proxy.UserManager
	counter *stats.Counter
}

func (m journalUsers) RemoveUser(context.Context, string) error {
	// Simulate traffic between the previous push and revocation.
	m.counter.Add(4)
	return nil
}

type journalHandler struct {
	inbound.Handler
	users journalUsers
}

func (h journalHandler) GetInbound() proxy.Inbound { return h.users }

type journalInbound struct {
	inbound.Manager
	handler journalHandler
}

func (m journalInbound) GetHandler(context.Context, string) (inbound.Handler, error) {
	return m.handler, nil
}

func TestXboardTrafficRevokedBeforeFirstPush(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XRAYQ_TRAFFIC_DIR", dir)
	removed, active := new(stats.Counter), new(stats.Counter)
	removed.Set(21)
	active.Set(9)
	c := &Controller{
		Tag: "vision", panelType: "Xboard", config: &Config{},
		clientInfo: api.ClientInfo{APIHost: "https://panel.invalid", NodeID: 4, NodeType: "Vless", Key: "fixture"},
		userList:   &[]api.UserInfo{{UID: 7, Email: "gone"}, {UID: 8, Email: "active"}},
		ibm:        journalInbound{handler: journalHandler{users: journalUsers{counter: removed}}},
		stm:        journalStats{counters: map[string]featurestats.Counter{"user>>>vision|gone|7>>>traffic>>>downlink": removed, "user>>>vision|active|8>>>traffic>>>downlink": active}},
	}
	if err := c.openJournal(); err != nil {
		t.Fatal(err)
	}
	if err := c.removeUsers([]string{"vision|gone|7"}, c.Tag); err != nil {
		t.Fatal(err)
	}
	c.journal.Close()
	if err := c.openJournal(); err != nil {
		t.Fatal(err)
	}
	defer c.journal.Close()
	data, err := json.Marshal(c.journal.Report(true))
	var report struct{ Pending map[int][2]int64 }
	if err != nil || json.Unmarshal(data, &report) != nil || len(report.Pending) != 1 || report.Pending[7][1] != 25 || active.Value() != 9 || removed.Value() != 0 {
		t.Fatal("bad final sample")
	}
}
