package newV2board

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xrayq/api"
)

func TestXboardNodeOnly(t *testing.T) {
	for _, v2 := range []bool{false, true} {
		prefix := uniProxy
		if v2 {
			prefix = xboardV2
		}
		t.Run(prefix, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if !strings.HasPrefix(r.URL.Path, prefix) || q.Get("token") != "test" || q.Get("node_id") != "9" || q.Has("machine_id") ||
					v2 && q.Has("node_type") || !v2 && q.Get("node_type") != "vless" {
					t.Error("incorrect endpoint or authentication parameters")
				}
				switch r.Method + " " + strings.TrimPrefix(r.URL.Path, prefix) {
				case "GET config":
					if r.Header.Get("If-None-Match") == `"cfg"` {
						w.WriteHeader(304)
						return
					}
					w.Header().Set("ETag", `"cfg"`)
					fmt.Fprint(w, `{"server_port":443,"protocol":"vless","network":"xhttp","networkSettings":{"host":"node.example","path":"/api","mode":"stream-up","extra":"{\"noSSEHeader\":true}"},"tls":2,"tls_settings":{"server_name":"node.example","server_port":443,"xver":"1","private_key":"test","short_id":"01"},"decryption":"test"}`)
				case "GET user":
					fmt.Fprint(w, `{"users":[{"id":1,"uuid":"11111111-1111-4111-8111-111111111111","speed_limit":8,"device_limit":2}]}`)
				case "GET alivelist":
					fmt.Fprint(w, `{"alive":{"1":1}}`)
				case "POST push", "POST alive":
					want := `{"1":[20,30]}`
					if strings.HasSuffix(r.URL.Path, "/alive") {
						want = `{"1":["192.0.2.1"]}`
					}
					body, _ := io.ReadAll(r.Body)
					if strings.TrimSpace(string(body)) != want {
						t.Errorf("report %q", body)
					}
					fmt.Fprint(w, `{"data":true}`)
				default:
					t.Error("unexpected endpoint", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			cfg := &api.Config{APIHost: srv.URL, NodeID: 9, Key: "test", NodeType: "V2ray", EnableVless: true}
			c := New(cfg)
			if v2 {
				c = NewXboard(cfg)
			}
			n, err := c.GetNodeInfo()
			if err != nil {
				t.Fatal(err)
			}
			if n.XHTTPMode != "stream-up" || n.Path != "/api" || n.Host != "node.example" || string(n.XHTTPExtra) != `{"noSSEHeader":true}` ||
				n.Decryption != "test" || !n.EnableREALITY || n.REALITYConfig.Dest != "node.example:443" || n.REALITYConfig.ProxyProtocolVer != 1 {
				t.Fatal("node settings lost")
			}
			if _, err = c.GetNodeInfo(); err == nil || err.Error() != api.NodeNotModified {
				t.Fatal("expected cache hit")
			}
			users, err := c.GetUserList()
			if err != nil || len(*users) != 1 || (*users)[0].SpeedLimit != 1000000 || (*users)[0].DeviceLimit != 2 || c.AliveMap.Alive[1] != 1 {
				t.Fatal("unexpected user limits", err)
			}
			if err = c.ReportUserTraffic(&[]api.UserTraffic{{UID: 1, Upload: 20, Download: 30}}); err != nil {
				t.Fatal(err)
			}
			if err = c.ReportNodeOnlineUsers(&[]api.OnlineUser{{UID: 1, IP: "192.0.2.1"}}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestXboardRefusesInvalidSnapshots(t *testing.T) {
	for _, payload := range []string{`{}`, `{"users":null}`, `{"users":[null]}`, `{"users":[{"id":1}]}`, `{"users":[]}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/alivelist") {
				fmt.Fprint(w, `{"alive":{}}`)
				return
			}
			w.Header().Set("ETag", "test")
			fmt.Fprint(w, payload)
		}))
		c := NewXboard(&api.Config{APIHost: srv.URL, NodeType: "Vless"})
		users, err := c.GetUserList()
		srv.Close()
		if payload == `{"users":[]}` {
			if err != nil || users == nil || len(*users) != 0 || c.eTags["users"] != "test" {
				t.Fatal("cannot revoke last user")
			}
		} else if err == nil || c.eTags["users"] != "" {
			t.Fatal("accepted invalid response", payload)
		}
	}
}

func TestXboardPrivateErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "push") {
			fmt.Fprint(w, `{"data":false}`)
			return
		}
		w.WriteHeader(403)
		fmt.Fprint(w, "test-secret")
	}))
	c := NewXboard(&api.Config{APIHost: srv.URL, Key: "test-secret"})
	if err := c.ReportUserTraffic(&[]api.UserTraffic{{UID: 1, Upload: 1}}); err == nil {
		t.Fatal("negative receipt accepted")
	}
	for i := 0; i < 2; i++ {
		_, err := c.GetNodeInfo()
		if err == nil || strings.Contains(err.Error(), "test-secret") {
			t.Fatal("unsanitized error")
		}
		srv.Close()
	}
}

func TestXboardExtra(t *testing.T) {
	for _, input := range []string{`{}`, `"{}"`, `null`, `[]`, `""`} {
		if _, err := xhttpExtra(json.RawMessage(input)); err != nil {
			t.Error(err)
		}
	}
	for _, input := range []string{`"{"`, `[123]`, `true`} {
		if _, err := xhttpExtra(json.RawMessage(input)); err == nil {
			t.Error("invalid extra accepted")
		}
	}
}
