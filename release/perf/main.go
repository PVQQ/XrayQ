// A bounded loopback benchmark. Neither the client nor server accepts an
// external target. Run with the XrayQ and Xray binary paths as arguments.
package main

import (
	"bytes"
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
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const host = "127.0.0.1"
const user = "b342039a-8ea6-450c-9b94-88bd52f40807"

type obj = map[string]any

func check(e error) {
	if e != nil {
		panic(e)
	}
}
func freePort() int {
	l, e := net.Listen("tcp", host+":0")
	check(e)
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
func launch(dir, exe string, config obj) *exec.Cmd {
	file := filepath.Join(dir, filepath.Base(exe)+".json")
	b, e := json.Marshal(config)
	check(e)
	check(os.WriteFile(file, b, 0600))
	args := []string{"-c", file}
	if len(os.Args) > 2 && exe == os.Args[2] {
		args = append([]string{"run"}, args...)
	}
	c := exec.Command(exe, args...)
	c.Stderr = os.Stderr
	check(c.Start())
	return c
}
func stop(c *exec.Cmd) { _ = c.Process.Kill(); _ = c.Wait() }
func ready(port int) {
	for i := 0; i < 200; i++ {
		c, e := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), time.Second)
		if e == nil {
			c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	panic("loopback listener did not start")
}
func memory(pid int, key string) int {
	b, e := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	check(e)
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, key+":") {
			var n int
			_, e = fmt.Sscan(strings.Fields(line)[1], &n)
			check(e)
			return n
		}
	}
	panic("RSS unavailable")
}
func run(mode string) {
	dir, e := os.MkdirTemp("", "xrayq-load-")
	check(e)
	defer os.RemoveAll(dir)
	body := bytes.Repeat([]byte("x"), 64*1024)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
	defer origin.Close()
	port := freePort()
	settings := obj{"path": "/bench", "mode": "packet-up", "host": "bench.example"}
	var pushes atomic.Int64
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data any
		switch r.URL.Path {
		case "/api/v2/server/config":
			data = obj{"server_port": port, "protocol": "vless", "network": mode, "networkSettings": settings, "base_config": obj{"pull_interval": 2, "push_interval": 1}}
		case "/api/v2/server/user":
			data = obj{"users": []obj{{"id": 1, "uuid": user}}}
		case "/api/v2/server/alivelist":
			data = obj{"alive": obj{}}
		case "/api/v2/server/push":
			pushes.Add(1)
			data = obj{"data": true}
		case "/api/v2/server/alive":
			data = obj{"data": true}
		default:
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(data)
	}))
	defer panel.Close()
	// The only private address exception is the ephemeral loopback origin.
	originPort := origin.Listener.Addr().(*net.TCPAddr).Port
	rules := []obj{{"ip": []string{host}, "port": originPort, "outboundTag": "test"}, {"network": "tcp,udp", "outboundTag": "deny"}}
	outs := []obj{{"tag": "test", "protocol": "freedom", "settings": obj{"finalRules": []obj{{"action": "allow", "ip": []string{host}, "port": originPort}}}}, {"tag": "deny", "protocol": "blackhole"}}
	write := func(name string, data any) string {
		b, e := json.Marshal(data)
		check(e)
		p := filepath.Join(dir, name)
		check(os.WriteFile(p, b, 0600))
		return p
	}
	node := obj{"PanelType": "Xboard", "ApiConfig": obj{"ApiHost": panel.URL, "ApiKey": "test", "NodeType": "Vless", "NodeID": 1}, "ControllerConfig": obj{"ListenIP": host, "UsePanelInterval": true, "UpdatePeriodic": 1}}
	server := launch(dir, os.Args[1], obj{"Log": obj{"Level": "error"}, "Nodes": []obj{node}, "RouteConfigPath": write("route.json", obj{"rules": rules}), "OutboundConfigPath": write("out.json", outs)})
	defer stop(server)
	ready(port)
	pid := server.Process.Pid
	idle := memory(pid, "VmRSS")
	proxyPort := freePort()
	stream := obj{"network": mode}
	if mode == "xhttp" {
		stream["xhttpSettings"] = settings
	}
	out := obj{"protocol": "vless", "streamSettings": stream, "settings": obj{"vnext": []obj{{"address": host, "port": port, "users": []obj{{"id": user, "encryption": "none"}}}}}}
	client := launch(dir, os.Args[2], obj{"inbounds": []obj{{"listen": host, "port": proxyPort, "protocol": "socks", "settings": obj{"auth": "noauth"}}}, "outbounds": []obj{out}})
	defer stop(client)
	ready(proxyPort)
	proxy, e := url.Parse(fmt.Sprintf("socks5://%s:%d", host, proxyPort))
	check(e)
	httpClient := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	request := func() error {
		r, e := httpClient.Get(origin.URL)
		if e != nil {
			return e
		}
		defer r.Body.Close()
		b, e := io.ReadAll(r.Body)
		if e != nil {
			return e
		}
		if !bytes.Equal(body, b) {
			return fmt.Errorf("payload mismatch")
		}
		return nil
	}
	check(request())
	const parallel = 128
	const count = 1024
	lat := make([]time.Duration, count)
	var group sync.WaitGroup
	var fails atomic.Int64
	start := time.Now()
	for i := 0; i < parallel; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for j := i; j < count; j += parallel {
				t := time.Now()
				if request() != nil {
					fails.Add(1)
				}
				lat[j] = time.Since(t)
			}
		}()
	}
	group.Wait()
	sec := time.Since(start).Seconds()
	slices.Sort(lat)
	for i := 0; i < 40 && pushes.Load() == 0; i++ {
		time.Sleep(100 * time.Millisecond)
	}
	fmt.Printf("BENCH arch=%s transport=%s concurrency=%d requests=%d failed=%d payload=64KiB rps=%.1f p95_ms=%.1f idle_rss_MiB=%.1f peak_rss_MiB=%.1f reports=%d\n", runtime.GOARCH, mode, parallel, count, fails.Load(), float64(count)/sec, float64(lat[95*count/100])/1e6, float64(idle)/1024, float64(memory(pid, "VmHWM"))/1024, pushes.Load())
	if fails.Load() != 0 || pushes.Load() == 0 {
		panic("test failed")
	}
}
func main() {
	if len(os.Args) != 3 {
		panic("usage: perf XRAYQ_BINARY XRAY_BINARY")
	}
	run("tcp")
	run("xhttp")
}
