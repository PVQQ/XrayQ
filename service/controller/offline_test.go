//go:build linux

package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/xtls/xray-core/proxy"
	"xrayq/api"
	"xrayq/api/newV2board"
	"xrayq/internal/nodestate"
)

func TestXboardOfflineBootstrap(t *testing.T) {
	var status atomic.Int32
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if code := status.Load(); code != 0 {
			w.WriteHeader(int(code))
			return
		}
		switch r.URL.Path {
		case "/api/v2/server/config":
			fmt.Fprint(w, `{"protocol":"vless","server_port":443,"network":"tcp","flow":"xtls-rprx-vision","tls":2}`)
		case "/api/v2/server/user":
			fmt.Fprint(w, `{"users":[]}`)
		default:
			fmt.Fprint(w, `{"alive":{}}`)
		}
	}))
	defer panel.Close()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XRAYQ_OFFLINE_DIR", dir)
	t.Setenv("XRAYQ_OFFLINE_TTL", "2m")
	start := func() *Controller {
		client := newV2board.NewXboard(&api.Config{APIHost: panel.URL, NodeID: 1, NodeType: "Vless", Key: "test"})
		store, err := client.OpenOffline()
		if err != nil {
			t.Fatal(err)
		}
		return &Controller{apiClient: client, offline: store, logger: log.NewEntry(log.New())}
	}
	c := start()
	_, users, err := c.initialData()
	if err != nil {
		t.Fatal(err)
	}
	saved := time.Now().UTC().Add(-time.Minute)
	if err = c.offline.Record(*users, saved); err != nil {
		t.Fatal(err)
	}
	c.offline.Close()
	status.Store(503)
	for range 2 {
		c = start()
		_, _, err = c.initialData()
		if err != nil || !c.offlineUntil.Equal(saved.Add(2*time.Minute)) {
			t.Fatal("offline restart extended the deadline", err)
		}
		c.offline.Close()
	}
	status.Store(403)
	c = start()
	if _, _, err = c.initialData(); err == nil {
		t.Fatal("restored despite rejection")
	}
	c.offline.Close()
	status.Store(503)
	c = start()
	defer c.offline.Close()
	if _, _, err = c.initialData(); !errors.Is(err, nodestate.ErrMissing) {
		t.Fatal("denied credentials survived", err)
	}
}

type offlineRevoker struct {
	proxy.UserManager
	calls []string
}

func (m *offlineRevoker) RemoveUser(_ context.Context, email string) error {
	m.calls = append(m.calls, email)
	if email == "absent" {
		return errors.New("already removed")
	}
	return nil
}

func TestXboardOfflineAttemptsEveryRevocation(t *testing.T) {
	m := new(offlineRevoker)
	if removed, err := revokeAll(m, []string{"absent", "active"}); err == nil || len(removed) != 1 || removed[0] != "active" || len(m.calls) != 2 || m.calls[1] != "active" {
		t.Fatal("revocation skipped a user or hid an error")
	}
}

func TestXboardOfflineLiveDeadline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/config":
			fmt.Fprint(w, `{"protocol":"vless","server_port":443,"network":"tcp","flow":"xtls-rprx-vision","tls":2}`)
		case "/api/v2/server/user":
			fmt.Fprint(w, `{"users":[]}`)
		default:
			fmt.Fprint(w, `{"alive":{}}`)
		}
	}))
	defer srv.Close()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XRAYQ_OFFLINE_DIR", "")
	t.Setenv("XRAYQ_OFFLINE_TTL", "")
	client := newV2board.NewXboard(&api.Config{APIHost: srv.URL, NodeID: 1, NodeType: "Vless", Key: "test"})
	state, err := client.OpenOffline()
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	c := &Controller{apiClient: client, offline: state, logger: log.NewEntry(log.New())}
	_, c.userList, err = c.initialData()
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	c.saveOffline()
	deadline := c.offlineUntil
	if deadline.Before(before.Add(12*time.Hour)) || deadline.After(time.Now().Add(12*time.Hour)) {
		t.Fatal("wrong live deadline", deadline)
	}
	c.rejectOffline(newV2board.ErrUnavailable)
	_, _, until, err := state.Restore(before.Add(11 * time.Hour))
	if err != nil || !until.Equal(deadline) || c.offlineUntil != deadline {
		t.Fatal("temporary outage changed deadline", err)
	}
	if _, _, _, err := state.Restore(deadline); err == nil {
		t.Fatal("12h boundary accepted")
	}
	c.rejectOffline(newV2board.ErrDenied)
	if !c.offlineUntil.IsZero() {
		t.Fatal("rejection ignored")
	}
	if _, _, _, err := state.Restore(time.Now()); !errors.Is(err, nodestate.ErrMissing) {
		t.Fatal("snapshot survived explicit denial")
	}
}
