//go:build linux

package newV2board

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"xrayq/api"
)

func journalFixture(t *testing.T, handler http.HandlerFunc) (*APIClient, func() *TrafficJournal) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	c := NewXboard(&api.Config{APIHost: srv.URL, NodeID: 8, NodeType: "Vless", Key: "test-secret"})
	return c, func() *TrafficJournal {
		t.Helper()
		j, err := OpenJournal(dir, c.Describe())
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
}

func TestXboardTrafficOutage(t *testing.T) {
	var live atomic.Bool
	var posts atomic.Int32
	c, open := journalFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET " + xboardV2 + "config":
			if r.Header.Get("If-None-Match") != `"old"` {
				t.Error("changed sync ETag")
			}
			if !live.Load() {
				w.WriteHeader(503)
				return
			}
			w.Header().Set("ETag", `"new"`)
			fmt.Fprint(w, `{"protocol":"vless","server_port":443}`)
		case "POST " + xboardV2 + "push":
			var body totals
			if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 || body[12] != [2]int64{7, 9} {
				t.Error("wrong report")
			}
			posts.Add(1)
			fmt.Fprint(w, `{"data":true}`)
		default:
			t.Error("unexpected API call")
			w.WriteHeader(404)
		}
	})
	c.eTags["node"] = `"old"`
	j := open()
	if err := j.Enqueue([]api.UserTraffic{{UID: 12, Upload: 4, Download: 6}, {UID: 12, Upload: 3, Download: 3}}); err != nil {
		t.Fatal(err)
	}
	if j.Flush(c) == nil || posts.Load() != 0 || len(j.ReviewIDs()) != 0 {
		t.Fatal("sent during outage")
	}
	j.Close()
	live.Store(true)
	j = open()
	if err := j.Flush(c); err != nil {
		t.Fatal(err)
	}
	j.Close()
	j = open()
	defer j.Close()
	if j.Flush(c) != nil || posts.Load() != 1 || len(j.state.Pending) != 0 || len(j.ReviewIDs()) != 0 || c.eTags["node"] != `"old"` {
		t.Fatal("failed to drain exactly one acknowledged batch")
	}
}

func TestXboardTrafficManual(t *testing.T) {
	t.Setenv("XRAYQ_TRAFFIC_MODE", "manual")
	for _, mode := range []string{"lost", "http500", "bad-ack"} {
		t.Run(mode, func(t *testing.T) {
			var posts atomic.Int32
			var j *TrafficJournal
			// Observe the encrypted marker from disk at the instant the POST arrives.
			c, open := journalFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					w.WriteHeader(304)
					return
				}
				var marker journalData
				if j.store.Load(&marker) != nil || len(marker.Review) != 1 || len(marker.Pending) != 0 {
					t.Error("missing durable marker")
				}
				if posts.Add(1) == 1 {
					switch mode {
					case "lost":
						panic(http.ErrAbortHandler)
					case "http500":
						w.WriteHeader(500)
					case "bad-ack":
						fmt.Fprint(w, `{"success":false}`)
					}
					return
				}
				var data totals
				if json.NewDecoder(r.Body).Decode(&data) != nil || data[1] != [2]int64{4, 6} {
					t.Error("requeued totals")
				}
				fmt.Fprint(w, `{"data":true}`)
			})
			c.eTags["node"] = `"node"`
			j = open()
			if err := j.Enqueue([]api.UserTraffic{{UID: 1, Upload: 1, Download: 2}}); err != nil {
				t.Fatal(err)
			}
			if err := j.Flush(c); err == nil || strings.Contains(err.Error(), c.Key) {
				t.Fatal("expected sanitized error")
			}
			j.Close()
			j = open()
			defer j.Close()
			if j.Flush(c) != nil || posts.Load() != 1 || len(j.ReviewIDs()) != 1 {
				t.Fatal("unconfirmed POST replayed")
			}
			if j.Resolve("wrong", true) == nil {
				t.Fatal("unknown batch accepted")
			}
			if err := j.Enqueue([]api.UserTraffic{{UID: 1, Upload: 3, Download: 4}}); err != nil {
				t.Fatal(err)
			}
			id := j.ReviewIDs()[0]
			if mode == "lost" {
				if j.Resolve(id, false) != nil || j.state.Pending[1] != [2]int64{3, 4} || posts.Load() != 1 {
					t.Fatal("accept changed pending")
				}
			} else if j.Resolve(id, true) != nil || j.Flush(c) != nil || posts.Load() != 2 {
				t.Fatal("explicit retry failed")
			}
			if j.Resolve(id, true) == nil || len(j.ReviewIDs()) != 0 {
				t.Fatal("double resolution")
			}
		})
	}
}

func TestXboardTrafficInvalid(t *testing.T) {
	c, open := journalFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Error("posted despite mismatch")
		}
		fmt.Fprint(w, `{"protocol":"vmess","server_port":443}`)
	})
	j := open()
	defer j.Close()
	if err := j.Enqueue([]api.UserTraffic{{UID: 1, Upload: 9}}); err != nil {
		t.Fatal(err)
	}
	for _, r := range []api.UserTraffic{{UID: 0}, {UID: 1, Upload: math.MaxInt64}, {UID: 1, Download: -1}} {
		if j.Enqueue([]api.UserTraffic{{UID: 2, Download: 8}, r}) == nil {
			t.Fatal("invalid counter")
		}
	}
	if j.Flush(c) == nil || len(j.state.Pending) != 1 || j.state.Pending[1][0] != 9 {
		t.Fatal("pending bytes changed")
	}
}

func TestXboardTrafficRetryOnce(t *testing.T) {
	t.Setenv("XRAYQ_TRAFFIC_MODE", "")
	for _, mode := range []string{"ack", "lost", "http500", "bad-ack"} {
		t.Run(mode, func(t *testing.T) {
			var outage atomic.Bool
			var posts atomic.Int32
			var active atomic.Pointer[TrafficJournal]
			c, open := journalFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					if outage.Load() {
						w.WriteHeader(503)
						return
					}
					fmt.Fprint(w, `{"protocol":"vless","server_port":443}`)
					return
				}
				var body totals
				n := posts.Add(1)
				want := [2]int64{7, 11}
				attempt := uint8(n)
				if n == 3 {
					want = [2]int64{1, 3}
					attempt = 1
				}
				if n > 3 || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 || body[12] != want {
					t.Error("changed payload or unexpected extra POST", n)
				}
				var marker journalData
				if err := active.Load().store.Load(&marker); err != nil || len(marker.Review) != 1 || marker.Review[0].Attempts != attempt || marker.Review[0].Bytes[12] != want {
					t.Error("attempt not durable before POST", n, err)
				}
				if n == 1 {
					panic(http.ErrAbortHandler)
				}
				if n == 2 {
					switch mode {
					case "lost":
						panic(http.ErrAbortHandler)
					case "http500":
						w.WriteHeader(500)
						return
					case "bad-ack":
						fmt.Fprint(w, `{"data":false}`)
						return
					}
				}
				fmt.Fprint(w, `{"data":true}`)
			})
			j := open()
			active.Store(j)
			if err := j.Enqueue([]api.UserTraffic{{UID: 12, Upload: 7, Download: 11}}); err != nil {
				t.Fatal(err)
			}
			if err := j.Flush(c); err == nil || strings.Contains(err.Error(), c.Key) || len(j.ReviewIDs()) != 0 || len(j.state.Review) != 1 {
				t.Fatal("unconfirmed traffic should stay automatic", err)
			}
			id := j.state.Review[0].ID
			if j.Resolve(id, true) == nil || j.Resolve(id, false) == nil {
				t.Fatal("manual action allowed on automatic batch")
			}
			summary, _ := json.Marshal(j.Report(false))
			if !strings.Contains(string(summary), `"attempts":1`) || strings.Contains(string(summary), `"bytes"`) {
				t.Fatal("wrong retry summary")
			}
			j.Close()
			j = open()
			active.Store(j)
			if err := j.Enqueue([]api.UserTraffic{{UID: 12, Upload: 1, Download: 3}}); err != nil {
				t.Fatal(err)
			}
			outage.Store(true)
			for range 3 {
				if j.Flush(c) == nil || posts.Load() != 1 || j.state.Review[0].Attempts != 1 || j.state.Review[0].ID != id {
					t.Fatal("preflight used a retry")
				}
			}
			outage.Store(false)
			if err := j.Flush(c); (err == nil) != (mode == "ack") || posts.Load() != 2 || len(j.state.Review) != 0 || j.state.Pending[12] != [2]int64{1, 3} {
				t.Fatal("failed to finish one isolated retry", err)
			}
			j.Close()
			j = open()
			active.Store(j)
			defer j.Close()
			for range 3 {
				if err := j.Flush(c); err != nil {
					t.Fatal(err)
				}
			}
			if posts.Load() != 3 || len(j.state.Pending) != 0 || len(j.state.Review) != 0 {
				t.Fatal("extra retry or missing later data")
			}
		})
	}
}

func TestXboardTrafficRetryCrashAndLegacy(t *testing.T) {
	t.Setenv("XRAYQ_TRAFFIC_MODE", "")
	c, open := journalFixture(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("unexpected request after final attempt or for manual review")
	})
	j := open()
	// Unversioned legacy record and a crash after the last durable marker.
	if err := j.store.Save(json.RawMessage(`{"review":[{"id":"legacy","bytes":{"5":[11,18]}},{"id":"final","attempts":2,"bytes":{"8":[17,91]}}]}`)); err != nil {
		t.Fatal(err)
	}
	j.Close()
	j = open()
	if err := j.Flush(c); err == nil || !strings.Contains(err.Error(), "final") {
		t.Fatal("interrupted last attempt not logged")
	}
	j.Close()
	j = open()
	defer j.Close()
	if j.Flush(c) != nil || len(j.state.Review) != 1 || j.ReviewIDs()[0] != "legacy" || j.state.Review[0].Bytes[5] != [2]int64{11, 18} {
		t.Fatal("old manual batch was changed")
	}
	if err := j.Resolve("legacy", false); err != nil {
		t.Fatal(err)
	}
}

func TestXboardTrafficSwitchToManual(t *testing.T) {
	t.Setenv("XRAYQ_TRAFFIC_MODE", "retry-once")
	var posts atomic.Int32
	c, open := journalFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			fmt.Fprint(w, `{"protocol":"vless","server_port":443}`)
			return
		}
		posts.Add(1)
		w.WriteHeader(500)
	})
	j := open()
	if j.Enqueue([]api.UserTraffic{{UID: 3, Upload: 1}}) != nil || j.Flush(c) == nil {
		t.Fatal("expected unconfirmed POST")
	}
	j.Close()
	t.Setenv("XRAYQ_TRAFFIC_MODE", "manual")
	j = open()
	if j.Flush(c) == nil || len(j.ReviewIDs()) != 1 {
		t.Fatal("retry not moved to review")
	}
	j.Close()
	t.Setenv("XRAYQ_TRAFFIC_MODE", "")
	j = open()
	defer j.Close()
	if j.Flush(c) != nil || posts.Load() != 1 || len(j.ReviewIDs()) != 1 {
		t.Fatal("manual batch retried")
	}
}
