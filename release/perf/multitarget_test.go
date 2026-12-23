package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var names = []string{"api.push.apple.com", "www.royalcaribbean.com", "www.paypal.com", "gw.api.princess.com"}

// The live check requests a verified TLS handshake only. No HTTP or load tests.
func TestLiveFallback(t *testing.T) {
	if os.Getenv("XRAYQ_LIVE_TLS") != "1" {
		t.Skip("opt in to external TLS checks")
	}
	multiTest(t, "tcp", true)
}

func TestMultiTarget(t *testing.T) {
	for _, mode := range []string{"tcp", "xhttp"} {
		t.Run(mode, func(t *testing.T) { multiTest(t, mode, false) })
	}
}

func multiTest(t *testing.T, mode string, live bool) {
	server, client := os.Getenv("XRAYQ_BIN"), os.Getenv("XRAY_BIN")
	if server == "" || client == "" {
		t.Skip("set XRAYQ_BIN and XRAY_BIN")
	}
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	dir := t.TempDir()
	pair, err := exec.Command(client, "x25519").Output()
	check(err)
	keys := strings.Split(string(pair), "\n")
	_, priv, _ := strings.Cut(keys[0], ": ")
	_, pub, _ := strings.Cut(keys[1], ": ")
	const sid = "0123456789abcdef"
	port := freePort()
	var targets []obj
	var addresses []string
	for i, name := range names {
		dest := name + ":443"
		if !live {
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, "%d/%s", i, r.TLS.ServerName)
			}))
			target.Config.ErrorLog = log.New(io.Discard, "", 0)
			target.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
			target.StartTLS()
			t.Cleanup(target.Close)
			dest = target.Listener.Addr().String()
		}
		addresses = append(addresses, dest)
		if i > 0 {
			targets = append(targets, obj{"ServerName": name, "Dest": dest})
		}
	}
	body := bytes.Repeat([]byte("test"), 16384)
	var hits, up, down, wrong, users atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		if !bytes.Equal(got, body) {
			http.Error(w, "bad payload", 400)
			return
		}
		hits.Add(1)
		w.Write(body)
	}))
	t.Cleanup(origin.Close)
	settings := obj{"mode": "packet-up", "path": "/test", "host": names[0]}
	flow := ""
	if mode == "tcp" {
		flow = "xtls-rprx-vision"
	}
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("node_id") != "100" {
			wrong.Add(1)
		}
		var data any
		switch r.URL.Path {
		case "/api/v2/server/config":
			data = obj{"protocol": "vless", "server_port": port, "network": mode, "networkSettings": settings, "tls": 2, "flow": flow, "tls_settings": obj{"server_name": names[0], "private_key": priv, "short_id": sid, "dest": addresses[0]}}
		case "/api/v2/server/user":
			users.Add(1)
			data = obj{"users": []obj{{"id": 1, "uuid": user}}}
		case "/api/v2/server/alivelist":
			data = obj{"alive": obj{}}
		case "/api/v2/server/alive":
			data = obj{"data": true}
		case "/api/v2/server/push":
			var report map[string][]int64
			if json.NewDecoder(r.Body).Decode(&report) != nil {
				wrong.Add(1)
			}
			for id, v := range report {
				if id != "1" || len(v) != 2 {
					wrong.Add(1)
					continue
				}
				up.Add(v[0])
				down.Add(v[1])
			}
			data = obj{"data": true}
		default:
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(data)
	}))
	t.Cleanup(panel.Close)
	ctl := obj{"ListenIP": host, "RequireREALITY": true, "DisableLocalREALITYConfig": true, "PushInterval": 1, "PullInterval": 2, "AdditionalRealityTargets": targets}
	node := obj{"PanelType": "Xboard", "ApiConfig": obj{"ApiHost": panel.URL, "ApiKey": "test", "NodeType": "Vless", "NodeID": 100}, "ControllerConfig": ctl}
	outgoing := filepath.Join(dir, "out.json")
	allow := obj{"action": "allow", "ip": []string{host}, "port": origin.Listener.Addr().(*net.TCPAddr).Port}
	data, err := json.Marshal([]obj{{"tag": "test", "protocol": "freedom", "settings": obj{"finalRules": []obj{allow, {"action": "block"}}}}})
	check(err)
	check(os.WriteFile(outgoing, data, 0600))
	route := filepath.Join(dir, "route.json")
	check(os.WriteFile(route, []byte(`{"rules":[{"network":"tcp,udp","outboundTag":"test"}]}`), 0600))
	proc := launch(dir, server, obj{"Nodes": []obj{node}, "RouteConfigPath": route, "OutboundConfigPath": outgoing})
	t.Cleanup(func() { stop(proc) })
	ready(port)
	address := fmt.Sprintf("%s:%d", host, port)
	for i, name := range names {
		t.Run("fallback-"+name, func(t *testing.T) {
			cfg := &tls.Config{ServerName: name, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}}
			if live {
				c, err := tls.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}, "tcp", address, cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				state := c.ConnectionState()
				t.Logf("verified %s TLS %x ALPN %s", name, state.Version, state.NegotiatedProtocol)
				return
			}
			cfg.InsecureSkipVerify = true // local ephemeral certificates only
			c := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
			res, err := c.Get("https://" + address)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			got, err := io.ReadAll(res.Body)
			if err != nil || string(got) != fmt.Sprintf("%d/%s", i, name) {
				t.Fatal("wrong fallback", err)
			}
		})
	}
	if live {
		return
	}
	if up.Load() != 0 || down.Load() != 0 {
		t.Fatal("billed fallback")
	}
	if c, e := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", address, &tls.Config{InsecureSkipVerify: true, ServerName: "unknown.invalid"}); e == nil {
		c.Close()
		t.Fatal("unknown name accepted")
	}
	newClient := func(name, id string) *http.Client {
		stream := obj{"network": mode, "security": "reality", "realitySettings": obj{"serverName": name, "password": pub, "shortId": sid, "fingerprint": "chrome"}}
		if mode == "xhttp" {
			stream["xhttpSettings"] = settings
		}
		out := obj{"protocol": "vless", "streamSettings": stream, "settings": obj{"vnext": []obj{{"address": host, "port": port, "users": []obj{{"id": id, "flow": flow, "encryption": "none"}}}}}}
		p := freePort()
		data, err := json.Marshal(obj{"inbounds": []obj{{"listen": host, "port": p, "protocol": "socks", "settings": obj{"auth": "noauth"}}}, "outbounds": []obj{out}})
		check(err)
		path := filepath.Join(t.TempDir(), "xray.json")
		check(os.WriteFile(path, data, 0600))
		cmd := exec.Command(client, "run", "-c", path)
		check(cmd.Start())
		t.Cleanup(func() { stop(cmd) })
		ready(p)
		proxy, e := url.Parse(fmt.Sprintf("socks5://%s:%d", host, p))
		check(e)
		return &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	}
	transfer := func(c *http.Client) bool {
		res, e := c.Post(origin.URL, "application/octet-stream", bytes.NewReader(body))
		if e != nil {
			return false
		}
		defer res.Body.Close()
		got, e := io.ReadAll(res.Body)
		return e == nil && bytes.Equal(got, body)
	}
	var clients []*http.Client
	for _, name := range names {
		c := newClient(name, user)
		clients = append(clients, c)
		if !transfer(c) {
			t.Fatalf("authorized transfer failed: %s", name)
		}
	}
	if transfer(newClient(names[3], "5cdb25b0-0236-4fdc-aab6-8b711479c459")) || hits.Load() != 4 {
		t.Fatal("unauthorized transfer")
	}
	want := int64(len(body) * 4)
	for end := time.Now().Add(6 * time.Second); time.Now().Before(end) && (up.Load() < want || down.Load() < want); {
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("parent=100 uid=1 requests=%d up=%d down=%d", hits.Load(), up.Load(), down.Load())
	if wrong.Load() != 0 || users.Load() == 0 || up.Load() < want || down.Load() < want || up.Load() >= want*2 || down.Load() >= want*2 {
		t.Fatal("parent billing mismatch")
	}
}
