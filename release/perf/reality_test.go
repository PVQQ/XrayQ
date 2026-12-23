package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

// Run against the packaged server and an Xray client built with this go.mod.
// All listeners, the test panel, TLS target and HTTP origin stay on loopback.
func TestRealitySamePort(t *testing.T) {
	server, client := os.Getenv("XRAYQ_BIN"), os.Getenv("XRAY_BIN")
	if server == "" || client == "" {
		t.Skip("set XRAYQ_BIN and XRAY_BIN to absolute binary paths")
	}
	if fp := xtls.GetFingerprint("safari"); fp == nil || fp.Version != "26.3" {
		t.Fatal("check the current safari preset before updating the compatibility matrix")
	}
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	for _, mode := range []string{"tcp", "xhttp"} {
		t.Run(mode, func(t *testing.T) {
			start := func(binary string, cfg obj, port int) string {
				dir := t.TempDir()
				data, err := json.Marshal(cfg)
				check(err)
				check(os.WriteFile(filepath.Join(dir, "config.json"), data, 0600))
				args := []string{"-c", "config.json"}
				if binary == client {
					args = append([]string{"run"}, args...)
				}
				logPath := filepath.Join(dir, "handshake.log")
				f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE, 0600)
				check(err)
				defer f.Close()
				c := exec.Command(binary, args...)
				c.Dir = dir
				c.Stdout = f
				c.Stderr = f
				check(c.Start())
				t.Cleanup(func() { stop(c) })
				ready(port)
				return logPath
			}
			pair, err := exec.Command(client, "x25519").Output()
			check(err)
			keys := strings.Split(string(pair), "\n")
			_, priv, _ := strings.Cut(keys[0], ": ")
			_, pub, _ := strings.Cut(keys[1], ": ")
			if priv == "" || pub == "" {
				t.Fatal("unexpected Xray key output")
			}
			payload := bytes.Repeat([]byte("a"), 50000)
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodPost:
					got, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(len(payload))))
					if err != nil || !bytes.Equal(got, payload) {
						http.Error(w, "invalid upload", http.StatusBadRequest)
						return
					}
					w.WriteHeader(http.StatusNoContent)
				case http.MethodGet:
					_, _ = w.Write(payload)
				default:
					http.NotFound(w, r)
				}
			}))
			target.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
			target.StartTLS()
			defer target.Close()
			body := bytes.Repeat([]byte("test"), 40000)
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
			defer origin.Close()
			const name = "node.example.com"
			const shortID = "0123456789abcdef"
			port := freePort()
			settings := obj{"mode": "packet-up", "path": "/test", "host": name}
			flow := ""
			if mode == "tcp" {
				flow = "xtls-rprx-vision"
			}
			panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var response any
				switch r.URL.Path {
				case "/api/v2/server/config":
					response = obj{"protocol": "vless", "server_port": port, "network": mode, "networkSettings": settings, "tls": 2, "flow": flow, "tls_settings": obj{
						"server_name": name, "private_key": priv, "short_id": shortID, "dest": host, "server_port": target.Listener.Addr().(*net.TCPAddr).Port}}
				case "/api/v2/server/user":
					response = obj{"users": []obj{{"id": 1, "uuid": user}}}
				case "/api/v2/server/alivelist":
					response = obj{"alive": obj{}}
				case "/api/v2/server/alive", "/api/v2/server/push":
					response = obj{"data": true}
				default:
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(response)
			}))
			defer panel.Close()
			node := obj{"PanelType": "Xboard", "ApiConfig": obj{"ApiHost": panel.URL, "ApiKey": "test", "NodeType": "Vless", "NodeID": 1}, "ControllerConfig": obj{"ListenIP": host, "RealityFallbackSpeedLimit": 100, "DisableLocalREALITYConfig": true, "RequireREALITY": true}}
			allow := obj{"action": "allow", "ip": []string{host}, "port": origin.Listener.Addr().(*net.TCPAddr).Port}
			outPath := filepath.Join(t.TempDir(), "out.json")
			data, err := json.Marshal([]obj{{"tag": "test", "protocol": "freedom", "settings": obj{"finalRules": []obj{allow, {"action": "block"}}}}})
			check(err)
			check(os.WriteFile(outPath, data, 0600))
			routePath := filepath.Join(t.TempDir(), "route.json")
			check(os.WriteFile(routePath, []byte(`{"rules":[{"network":"tcp,udp","outboundTag":"test"}]}`), 0600))
			start(server, obj{"RouteConfigPath": routePath, "Nodes": []obj{node}, "OutboundConfigPath": outPath}, port)
			if mode == "tcp" {
				t.Run("unauthenticated-fallback", func(t *testing.T) {
					// Use separate connections so buffering response headers cannot
					// shift part of the download time into the upload measurement.
					c := target.Client()
					c.Timeout = 20 * time.Second
					for _, tc := range []struct {
						method     string
						send, want []byte
						status     int
					}{
						{http.MethodPost, payload, nil, http.StatusNoContent},
						{http.MethodGet, nil, payload, http.StatusOK},
					} {
						t.Run(tc.method, func(t *testing.T) {
							t.Parallel()
							req, err := http.NewRequest(tc.method, fmt.Sprintf("https://%s:%d/", host, port), bytes.NewReader(tc.send))
							if err != nil {
								t.Fatal(err)
							}
							req.Close = true
							begin := time.Now()
							res, err := c.Do(req)
							if err != nil {
								t.Fatal(err)
							}
							defer res.Body.Close()
							got, err := io.ReadAll(res.Body)
							elapsed := time.Since(begin)
							if err != nil || res.StatusCode != tc.status || !bytes.Equal(got, tc.want) {
								t.Fatalf("fallback %s: status %d, %d bytes, %v", tc.method, res.StatusCode, len(got), err)
							}
							// 50 kB at 12,500 B/s takes about 3s after the initial 1s bucket.
							t.Logf("fallback %s %d bytes: %v", tc.method, len(payload), elapsed)
							if elapsed < 2*time.Second {
								t.Error("missing configured fallback throttling")
							}
						})
					}
				})
			}
			// A subscription may omit fp. Leave the field out of the client
			// JSON as well, so this exercises the pinned client's own default.
			cases := []struct {
				label, fingerprint string
				hybrid             bool
			}{
				{"no-fp", "", true},
				{"chrome", "chrome", true},
				{"firefox", "firefox", true},
				{"ios", "ios", false},
				{"edge", "edge", false},
				// Xboard can also select QQ when a subscription uses Random.
				{"qq", "qq", false},
				{"safari-16.0", "hellosafari_16_0", false},
				{"safari-26.3", "safari", true},
			}
			var wg sync.WaitGroup
			startTogether := make(chan struct{})
			for _, tc := range cases {
				reality := obj{"serverName": name, "password": pub, "shortId": shortID, "show": true}
				if tc.fingerprint != "" {
					reality["fingerprint"] = tc.fingerprint
				}
				stream := obj{"network": mode, "security": "reality", "realitySettings": reality}
				if mode == "xhttp" {
					stream["xhttpSettings"] = settings
				}
				out := obj{"protocol": "vless", "streamSettings": stream, "settings": obj{"vnext": []obj{{"address": host, "port": port, "users": []obj{{"id": user, "flow": flow, "encryption": "none"}}}}}}
				proxyPort := freePort()
				logPath := start(client, obj{"inbounds": []obj{{"listen": host, "port": proxyPort, "protocol": "socks", "settings": obj{"auth": "noauth"}}}, "outbounds": []obj{out}}, proxyPort)
				proxy, err := url.Parse(fmt.Sprintf("socks5://%s:%d", host, proxyPort))
				check(err)
				wg.Go(func() {
					<-startTogether
					c := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
					res, err := c.Get(origin.URL)
					if err != nil {
						t.Errorf("%s: %v", tc.label, err)
						return
					}
					defer res.Body.Close()
					got, err := io.ReadAll(res.Body)
					if err != nil || !bytes.Equal(body, got) {
						t.Errorf("%s: incomplete transfer", tc.label)
					}
					log, err := os.ReadFile(logPath)
					marker := fmt.Sprintf("X25519MLKEM768 for TLS' communication: %t", tc.hybrid)
					if err != nil || !bytes.Contains(log, []byte(marker)) {
						t.Errorf("%s: expected %s", tc.label, marker)
					} else {
						t.Logf("%s: %d bytes, hybrid=%t", tc.label, len(got), tc.hybrid)
					}
				})
			}
			close(startTogether)
			wg.Wait()
		})
	}
}
