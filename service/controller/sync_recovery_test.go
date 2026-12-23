//go:build linux

package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/features/inbound"
	fstats "github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy"
	"xrayq/api"
	"xrayq/api/newV2board"
	"xrayq/app/mydispatcher"
	"xrayq/common/limiter"
	"xrayq/common/rule"
)

const sampleUser = `{"id":1,"uuid":"00000000-0000-4000-8000-000000000001"}`

type sampleLive struct {
	proxy.Inbound
	proxy.UserManager
	count, adds, removes int
	failAdd, failRemove  bool
}

func (l *sampleLive) AddUser(context.Context, *protocol.MemoryUser) error {
	l.adds++
	if l.failAdd {
		return errors.New("transient")
	}
	l.count++
	return nil
}
func (l *sampleLive) RemoveUser(context.Context, string) error {
	l.removes++
	if l.failRemove {
		return errors.New("transient")
	}
	l.count--
	return nil
}

type sampleHandler struct {
	inbound.Handler
	m *sampleLive
}

func (h sampleHandler) GetInbound() proxy.Inbound { return h.m }

type sampleManager struct {
	inbound.Manager
	m *sampleLive
}

func (s sampleManager) GetHandler(context.Context, string) (inbound.Handler, error) {
	return sampleHandler{m: s.m}, nil
}

type sampleBackend struct {
	users        atomic.Value
	configStatus atomic.Int32
	posted       atomic.Int64
}

func newSample(t *testing.T, first string) (*Controller, *sampleBackend, *sampleLive) {
	b := &sampleBackend{}
	b.users.Store(first)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/config":
			if code := b.configStatus.Load(); code != 0 {
				w.WriteHeader(int(code))
				return
			}
			fmt.Fprint(w, `{"protocol":"vless","server_port":443,"network":"tcp","flow":"xtls-rprx-vision","tls":2}`)
		case "/api/v2/server/user":
			v := b.users.Load().(string)
			tag := fmt.Sprintf("\"%d\"", len(v))
			if r.Header.Get("If-None-Match") == tag {
				w.WriteHeader(304)
				return
			}
			w.Header().Set("ETag", tag)
			fmt.Fprintf(w, `{"users":[%s]}`, v)
		case "/api/v2/server/push":
			var totals map[int][2]int64
			if json.NewDecoder(r.Body).Decode(&totals) != nil {
				w.WriteHeader(400)
				return
			}
			b.posted.Add(totals[1][0])
			fmt.Fprint(w, `{"data":true}`)
		default:
			fmt.Fprint(w, `{"alive":{}}`)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XRAYQ_TRAFFIC_DIR", "")
	t.Setenv("XRAYQ_TRAFFIC_MODE", "")
	t.Setenv("XRAYQ_OFFLINE_DIR", "")
	t.Setenv("XRAYQ_OFFLINE_TTL", "")
	client := newV2board.NewXboard(&api.Config{APIHost: srv.URL, NodeID: 1, NodeType: "Vless", Key: "fixture"})
	store, err := client.OpenOffline()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	l := log.New()
	l.SetOutput(io.Discard)
	live := &sampleLive{}
	c := &Controller{
		apiClient: client, clientInfo: client.Describe(), panelType: "Xboard", offline: store,
		Tag: "test", logger: log.NewEntry(l), ibm: sampleManager{m: live}, stm: journalStats{},
		dispatcher: &mydispatcher.DefaultDispatcher{Limiter: limiter.New(), RuleManager: rule.New()},
		config:     &Config{DisableGetRule: true, AutoSpeedLimitConfig: &AutoSpeedLimitConfig{}},
	}
	c.nodeInfo, c.userList, err = c.initialData()
	if err != nil {
		t.Fatal(err)
	}
	live.count = len(*c.userList)
	if err = c.AddInboundLimiter(c.Tag, 0, c.userList, nil); err != nil {
		t.Fatal(err)
	}
	c.saveOffline()
	if err = c.openJournal(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.journal.Close)
	return c, b, live
}

func TestXboardSyncFailedAdd(t *testing.T) {
	c, b, live := newSample(t, "")
	b.users.Store(sampleUser)
	live.failAdd = true
	previous := c.offlineUntil
	if c.nodeInfoMonitor() == nil || !c.offlineUntil.Equal(previous) || len(*c.userList) != 0 {
		t.Fatal("failed addition extended authorization or changed live users")
	}
	live.failAdd = false
	c.nodeInfoMonitor()
	_, snapshot, _, err := c.offline.Restore(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("attempts=%d current=%d tracked=%d snapshot=%d", live.adds, live.count, len(*c.userList), len(*snapshot))
	if live.count != 1 || live.adds != 2 || len(*snapshot) != 1 {
		t.Fatal("failed application was not retried")
	}
}

func TestXboardSyncFailedRemove(t *testing.T) {
	c, b, live := newSample(t, sampleUser)
	b.users.Store("")
	live.failRemove = true
	c.nodeInfoMonitor()
	live.failRemove = false
	c.nodeInfoMonitor()
	t.Logf("attempts=%d current=%d tracked=%d", live.removes, live.count, len(*c.userList))
	if live.count != 0 {
		t.Fatal("failed removal was forgotten")
	}
}

func TestXboardSyncDuplicates(t *testing.T) {
	c, b, _ := newSample(t, sampleUser)
	b.users.Store(sampleUser + "," + sampleUser)
	c.nodeInfoMonitor()
	tag := c.buildUserTag(&(*c.userList)[0])
	counter := new(stats.Counter)
	counter.Set(37)
	c.stm = journalStats{counters: map[string]fstats.Counter{"user>>>" + tag + ">>>traffic>>>uplink": counter}}
	c.userInfoMonitor()
	t.Logf("sample=37 posted=%d counter=%d", b.posted.Load(), counter.Value())
	if b.posted.Load() != 37 || counter.Value() != 0 {
		t.Fatal("duplicate sampling")
	}
}

func TestXboardSyncDeniedPreflight(t *testing.T) {
	c, b, l := newSample(t, sampleUser)
	b.configStatus.Store(403)
	if err := c.journal.Enqueue([]api.UserTraffic{{UID: 1, Upload: 37}}); err != nil {
		t.Fatal(err)
	}
	c.userInfoMonitor()
	_, _, _, err := c.offline.Restore(time.Now())
	t.Logf("remaining=%d snapshot=%v", l.count, err == nil)
	if l.count != 0 || err == nil {
		t.Fatal("403 ignored in GET config before push")
	}
	b.configStatus.Store(0)
	if err := c.journal.Flush(c.apiClient); err != nil || b.posted.Load() != 37 {
		t.Fatal("pending bytes lost on denial", err)
	}
}

func TestXboardSyncBadUUID(t *testing.T) {
	c, b, l := newSample(t, "")
	b.users.Store(`{"id":1,"uuid":"00000000-0000-4000-8000-00000000000g"}`)
	for range 2 {
		if c.nodeInfoMonitor() == nil {
			t.Fatal("invalid record was accepted")
		}
	}
	if _, _, _, err := c.offline.Restore(time.Now()); err == nil || l.count != 0 || len(*c.userList) != 0 {
		t.Fatal("failed record was cached")
	}
}

func TestXboardSyncFailedExpiry(t *testing.T) {
	c, b, l := newSample(t, sampleUser)
	l.failRemove = true
	c.expireOffline()
	l.failRemove = false
	b.configStatus.Store(503)
	c.nodeInfoMonitor()
	b.configStatus.Store(0)
	b.users.Store("")
	c.nodeInfoMonitor()
	t.Logf("attempts=%d current=%d tracked=%d", l.removes, l.count, len(*c.userList))
	if l.count != 0 {
		t.Fatal("failed offline removal was never retried")
	}
}

func TestXboardSyncPartialBatch(t *testing.T) {
	c, b, l := newSample(t, "")
	b.users.Store(sampleUser + `,{"id":2,"uuid":"00000000-0000-4000-8000-00000000000g"}`)
	if c.nodeInfoMonitor() == nil || l.count != 1 || len(*c.userList) != 1 {
		t.Fatal("failed batch lost the successful user")
	}
	b.users.Store(sampleUser + `,{"id":2,"uuid":"00000000-0000-4000-8000-000000000002"}`)
	if err := c.nodeInfoMonitor(); err != nil || l.count != 2 || l.adds != 2 || len(*c.userList) != 2 {
		t.Fatal("successful user added twice or retry skipped", err)
	}
}

func TestXboardSyncConflictingUID(t *testing.T) {
	c, b, l := newSample(t, sampleUser)
	b.users.Store(sampleUser + `,{"id":1,"uuid":"00000000-0000-4000-8000-000000000002"}`)
	if _, err := c.apiClient.GetUserList(); err == nil {
		t.Fatal("conflicting identities accepted")
	}
	if _, err := c.apiClient.GetUserList(); err == nil || err.Error() == api.UserNotModified {
		t.Fatal("bad user ETag accepted")
	}
	if l.count != 1 || len(*c.userList) != 1 {
		t.Fatal("replaced previous identity")
	}
}

func TestXboardSyncNoPartialAuthorizationAfterExpiry(t *testing.T) {
	for _, code := range []int32{403, 503} {
		c, b, l := newSample(t, sampleUser)
		c.expireOffline()
		b.users.Store(sampleUser + `,{"id":2,"uuid":"00000000-0000-4000-8000-00000000000g"}`)
		if c.nodeInfoMonitor() == nil || l.count != 0 || len(*c.userList) != 0 || !c.offlineUntil.IsZero() {
			t.Fatal("incomplete batch authorized after expiry")
		}
		b.configStatus.Store(code)
		c.nodeInfoMonitor()
		if l.count != 0 {
			t.Fatalf("partial account survived HTTP %d", code)
		}
	}
}

func TestXboardSyncPanelLimitsReplaceTemporaryLimit(t *testing.T) {
	c, b, _ := newSample(t, sampleUser)
	c.config.AutoSpeedLimitConfig = &AutoSpeedLimitConfig{Limit: 1, LimitSpeed: 1, LimitDuration: 1}
	c.limitedUsers = make(map[api.UserInfo]LimitInfo)
	c.warnedUsers = make(map[api.UserInfo]int)
	user := (*c.userList)[0]
	tag := c.buildUserTag(&user)
	c.lastReport = time.Now()
	bytes := new(stats.Counter)
	bytes.Set(3000000)
	c.stm = journalStats{counters: map[string]fstats.Counter{"user>>>" + tag + ">>>traffic>>>uplink": bytes}}
	if err := c.userInfoMonitor(); err != nil || len(c.limitedUsers) != 1 {
		t.Fatal("could not trigger temporary limit", err)
	}
	b.users.Store(`{"id":1,"uuid":"00000000-0000-4000-8000-000000000001","speed_limit":9,"device_limit":2}`)
	if err := c.nodeInfoMonitor(); err != nil {
		t.Fatal(err)
	}
	if len(c.limitedUsers) != 0 || len(c.warnedUsers) != 0 {
		t.Fatal("old limit still scheduled")
	}
	if err := c.userInfoMonitor(); err != nil {
		t.Fatal(err)
	}
	info, _ := c.dispatcher.Limiter.InboundInfo.Load(c.Tag)
	raw, _ := info.(*limiter.InboundInfo).UserInfo.Load(tag)
	applied := raw.(limiter.UserInfo)
	if applied.SpeedLimit != 1125000 || applied.DeviceLimit != 2 {
		t.Fatal("panel limits lost")
	}
}
