//go:build linux

package newV2board

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"xrayq/api"
	"xrayq/internal/nodestate"
)

func TestXboardOffline(t *testing.T) {
	t.Setenv("XRAYQ_OFFLINE_DIR", "")
	t.Setenv("XRAYQ_OFFLINE_TTL", "")
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	var code atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status := code.Load(); status != 0 {
			w.WriteHeader(int(status))
			return
		}
		switch r.URL.Path {
		case xboardV2 + "config":
			w.Header().Set("ETag", "\"version\"")
			fmt.Fprint(w, `{"protocol":"vless","tls":2,"flow":"xtls-rprx-vision","network":"tcp","server_port":443,"tls_settings":{"server_name":"example.invalid","private_key":"fixture-only","short_id":"01"},"routes":[{"id":3,"action":"block","match":["blocked"]}],"base_config":{"pull_interval":20,"push_interval":10}}`)
		case xboardV2 + "user":
			fmt.Fprint(w, `{"users":[{"id":42,"uuid":"11111111-1111-4111-8111-111111111111","device_limit":2}]}`)
		case xboardV2 + "alivelist":
			fmt.Fprint(w, `{"alive":{}}`)
		}
	}))
	defer srv.Close()
	cfg := &api.Config{APIHost: srv.URL, Key: "synthetic-token", NodeID: 1, NodeType: "Vless"}
	c := NewXboard(cfg)
	for _, age := range []string{"", "12h", "24h"} {
		t.Setenv("XRAYQ_OFFLINE_TTL", age)
		o, err := c.OpenOffline()
		if err != nil || o == nil || o.ttl != 12*time.Hour || o.PullInterval(24*time.Hour) != 6*time.Hour {
			t.Fatal("expected 12h lifetime", age, err)
		}
		o.Close()
	}
	for _, age := range []string{"0", "0s"} {
		t.Setenv("XRAYQ_OFFLINE_TTL", age)
		if o, err := c.OpenOffline(); o != nil || err != nil {
			t.Fatal("opt-out ignored")
		}
	}
	t.Setenv("XRAYQ_OFFLINE_TTL", "")
	other := *cfg
	other.NodeType = "Trojan"
	if o, err := NewXboard(&other).OpenOffline(); o != nil || err != nil {
		t.Fatal("unexpected snapshot for other protocols")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XRAYQ_OFFLINE_DIR", dir)
	for _, bad := range []string{"-1m", "bad", "59s", "25h"} {
		t.Setenv("XRAYQ_OFFLINE_TTL", bad)
		if _, err := c.OpenOffline(); err == nil {
			t.Fatal("unbounded lifetime")
		}
	}
	t.Setenv("XRAYQ_OFFLINE_TTL", "10m")
	if o, err := New(cfg).OpenOffline(); o != nil || err != nil {
		t.Fatal("legacy client opted in")
	}
	o, err := c.OpenOffline()
	if err != nil {
		t.Fatal(err)
	}
	n, err := c.GetNodeInfo()
	if err != nil {
		t.Fatal(err)
	}
	users, err := c.GetUserList()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if !o.Deadline(now).Equal(now.Add(10 * time.Minute)) {
		t.Fatal("online authorization missing deadline")
	}
	if err = o.Record(*users, now); err != nil {
		t.Fatal(err)
	}
	o.Close()
	c = NewXboard(cfg)
	o, err = c.OpenOffline()
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	for _, status := range []int{401, 403, 404, 429, 500, 502, 503, 504} {
		code.Store(int32(status))
		_, e := c.GetNodeInfo()
		if errors.Is(e, ErrUnavailable) != (status >= 502) || errors.Is(e, ErrDenied) != (status == 401 || status == 403) {
			t.Errorf("status %d", status)
		}
	}
	got, rows, until, err := o.Restore(now.Add(time.Minute))
	if err != nil || !reflect.DeepEqual(n, got) || !reflect.DeepEqual(users, rows) || !until.Equal(now.Add(10*time.Minute)) {
		t.Fatal("snapshot mismatch", err)
	}
	rules, err := c.GetNodeRule()
	if err != nil || len(*rules) != 1 || !(*rules)[0].Pattern.MatchString("blocked") {
		t.Fatal("rules missing")
	}
	if pull, push := c.Intervals(); pull != 20 || push != 10 {
		t.Fatal("intervals missing")
	}
	for _, when := range []time.Time{now.Add(-time.Second), until, until.Add(time.Second)} {
		if _, _, _, err = o.Restore(when); err == nil {
			t.Fatal("invalid snapshot age accepted")
		}
	}
	c.DeviceLimit = 4
	if _, _, _, err = o.Restore(now); err == nil {
		t.Fatal("changed limit accepted")
	}
	c.DeviceLimit = 0
	c.resp.Load().(*serverConfig).ServerPort = 8443
	if _, _, _, err = o.Restore(now); err == nil {
		t.Fatal("mixed live node and old users")
	}
	c.resp.Load().(*serverConfig).VlessFlow = ""
	if !o.Deadline(now).IsZero() {
		t.Fatal("ineligible node subject to expiry")
	}
	if err = o.Record(*users, now); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = o.Restore(now); err != nodestate.ErrMissing {
		t.Fatal("ineligible snapshot retained")
	}
}

func TestXboardOfflineFailurePolicy(t *testing.T) {
	sanitized := errors.New("GET failed")
	if !errors.Is(fetchError(nil, syscall.ECONNREFUSED, sanitized), ErrUnavailable) {
		t.Fatal("outage not recognized")
	}
	if fetchError(nil, errors.New("bad certificate"), sanitized) != sanitized {
		t.Fatal("unexpected fallback")
	}
}

func TestXboardOfflineRejectUnsolicited304(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	}))
	defer srv.Close()
	client := NewXboard(&api.Config{APIHost: srv.URL, NodeType: "Vless"})
	for _, tag := range []string{"", `"abc"`, ""} {
		client.eTags["node"] = tag
		client.eTags["users"] = tag
		_, nodeErr := client.GetNodeInfo()
		_, userErr := client.GetUserList()
		if nodeErr == nil || userErr == nil || (nodeErr.Error() == api.NodeNotModified) != (tag != "") || (userErr.Error() == api.UserNotModified) != (tag != "") {
			t.Fatal("304 without a validator must not extend a lease", tag)
		}
		client.InvalidateCache()
	}
}
