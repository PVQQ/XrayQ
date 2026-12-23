package newV2board_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"xrayq/api"
	"xrayq/api/newV2board"
)

// Exercise the legacy UniProxy wire format without a panel or a fixed port.
func uniProxy(t *testing.T, kind string) (api.API, *atomic.Int32) {
	t.Helper()
	pushes := new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/api/v1/server/UniProxy/"
		q := r.URL.Query()
		if !strings.HasPrefix(r.URL.Path, prefix) || q.Get("node_type") != strings.ToLower(kind) || q.Get("node_id") != "1" || q.Get("token") != "fixture" {
			t.Error("unexpected UniProxy request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + strings.TrimPrefix(r.URL.Path, prefix) {
		case "GET config":
			fmt.Fprint(w, `{"server_port":31138,"network":"tcp","cipher":"aes-128-gcm","routes":[{"id":11,"action":"block","match":["^blocked$"]}]}`)
		case "GET user":
			fmt.Fprint(w, `{"users":[{"id":7,"uuid":"11111111-1111-4111-8111-111111111111"}]}`)
		case "GET alivelist":
			fmt.Fprint(w, `{"alive":{}}`)
		case "POST push":
			var usage map[string][]int64
			if json.NewDecoder(r.Body).Decode(&usage) != nil || len(usage) != 1 || len(usage["7"]) != 2 || usage["7"][0] != 17 || usage["7"][1] != 29 {
				t.Error("incorrect accounting payload")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			pushes.Add(1)
			fmt.Fprint(w, `{"data":true}`)
		default:
			t.Errorf("unexpected endpoint %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return newV2board.New(&api.Config{APIHost: srv.URL, Key: "fixture", NodeID: 1, NodeType: kind}), pushes
}

func TestXboardUniProxyNodeInfo(t *testing.T) {
	for _, kind := range []string{"V2ray", "Shadowsocks", "Trojan"} {
		t.Run(kind, func(t *testing.T) {
			client, _ := uniProxy(t, kind)
			node, err := client.GetNodeInfo()
			if err != nil || node == nil || node.Port != 31138 || node.NodeType != kind {
				t.Fatalf("invalid %s node: %v", kind, err)
			}
		})
	}
}

func TestXboardUniProxyUsersAndTraffic(t *testing.T) {
	client, pushes := uniProxy(t, "V2ray")
	users, err := client.GetUserList()
	if err != nil || users == nil || len(*users) != 1 || (*users)[0].UID != 7 {
		t.Fatal("invalid user list", err)
	}
	if err := client.ReportUserTraffic(&[]api.UserTraffic{{UID: (*users)[0].UID, Upload: 17, Download: 29}}); err != nil || pushes.Load() != 1 {
		t.Fatal("expected exactly one acknowledged report", err)
	}
}

func TestXboardUniProxyRulesRequireConfig(t *testing.T) {
	client, _ := uniProxy(t, "V2ray")
	if rules, err := client.GetNodeRule(); err == nil || rules != nil {
		t.Fatal("rules returned before initial configuration")
	}
	if _, err := client.GetNodeInfo(); err != nil {
		t.Fatal(err)
	}
	rules, err := client.GetNodeRule()
	if err != nil || rules == nil || len(*rules) != 1 || !(*rules)[0].Pattern.MatchString("blocked") || (*rules)[0].Pattern.MatchString("allowed") {
		t.Fatal("expected the configured rule after initial synchronization", err)
	}
}
