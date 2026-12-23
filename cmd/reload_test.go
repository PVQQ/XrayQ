package cmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fsnotify/fsnotify"
	"xrayq/panel"
)

const reloadExample = `Nodes:
  - PanelType: Xboard
    ApiConfig:
      ApiHost: https://panel.invalid
      ApiKey: do-not-log-this
      NodeID: 1
      NodeType: Vless
`

func writeReloadFile(t *testing.T, file, data string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestXboardReloadCandidate(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yml")
	route := filepath.Join(dir, "route.json")
	writeReloadFile(t, route, `{"rules":[{"domain":["example.org"],"outboundTag":"missing"}]}`)
	t.Setenv("XRAY_LOCATION_CONFIG", "running-config")
	t.Setenv("XRAY_LOCATION_ASSET", "running-assets")
	for name, data := range map[string]string{
		"syntax":      reloadExample + "bad: [do-not-log-this",
		"empty":       "",
		"unknown":     reloadExample + "Extra: do-not-log-this",
		"node":        strings.Replace(reloadExample, "NodeID: 1", "NodeID: 0", 1),
		"send IP":     reloadExample + "    ControllerConfig:\n      SendIP: do-not-log-this\n",
		"certificate": reloadExample + "    ControllerConfig:\n      CertConfig: {CertMode: file}\n",
		"outbound":    reloadExample + "OutboundConfigPath: " + filepath.Join(dir, "do-not-log-this"),
		"route":       reloadExample + "RouteConfigPath: " + route,
	} {
		t.Run(name, func(t *testing.T) {
			writeReloadFile(t, file, data)
			next, err := reloadCandidate(file)
			if next != nil || err == nil || strings.Contains(err.Error(), "do-not-log-this") {
				t.Fatal("expected a rejected candidate without sensitive output")
			}
		})
	}
	writeReloadFile(t, file, reloadExample+"Log: {Level: debug}\n")
	first, err := reloadCandidate(file)
	if err != nil {
		t.Fatal(err)
	}
	writeReloadFile(t, file, reloadExample)
	next, err := reloadCandidate(file)
	if err != nil {
		t.Fatal(err)
	}
	if next.LogConfig != nil || first.LogConfig == nil || first.LogConfig.Level != "debug" {
		t.Fatal("a removed field survived or the previous snapshot changed")
	}
	if os.Getenv("XRAY_LOCATION_CONFIG") != "running-config" || os.Getenv("XRAY_LOCATION_ASSET") != "running-assets" {
		t.Fatal("preflight changed live process paths")
	}
}

func TestXboardReloadWatcher(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.yml")
	writeReloadFile(t, file, reloadExample)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		w := &fsnotify.Watcher{Events: make(chan fsnotify.Event), Errors: make(chan error)}
		applied := make(chan int, 4)
		go runWatcher(ctx, file, w, func(next *panel.Config) {
			applied <- next.NodesConfig[0].ApiConfig.NodeID
		})
		send := func(op fsnotify.Op) {
			w.Events <- fsnotify.Event{Name: file, Op: op}
			synctest.Wait()
		}
		wait := func(delay time.Duration, count int) {
			t.Helper()
			time.Sleep(delay)
			synctest.Wait()
			if len(applied) != count {
				t.Fatalf("wanted %d pending reloads, got %d", count, len(applied))
			}
		}
		w.Errors <- errors.New("temporary watcher failure")
		w.Events <- fsnotify.Event{Name: file + ".bak", Op: fsnotify.Write}
		send(fsnotify.Chmod)
		wait(time.Second, 0)
		send(fsnotify.Write)
		wait(250*time.Millisecond, 0)
		writeReloadFile(t, file, strings.Replace(reloadExample, "NodeID: 1", "NodeID: 2", 1))
		send(fsnotify.Create)
		wait(250*time.Millisecond, 0)
		wait(time.Second, 1)
		if <-applied != 2 {
			t.Fatal("did not load the last save")
		}
		writeReloadFile(t, file, "Nodes: []")
		send(fsnotify.Write)
		wait(time.Second, 0)
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		send(fsnotify.Remove)
		wait(time.Second, 0)
		writeReloadFile(t, file, reloadExample)
		send(fsnotify.Create)
		wait(time.Second, 1)
		if <-applied != 1 {
			t.Fatal("did not load recreated file")
		}
		send(fsnotify.Write)
		cancel()
		wait(time.Second, 0)
	})
}

func TestXboardReloadExplicitFile(t *testing.T) {
	dir := t.TempDir()
	writeReloadFile(t, filepath.Join(dir, "config.json"), `{"Nodes":[]}`)
	explicit := filepath.Join(dir, "config.yml")
	writeReloadFile(t, explicit, reloadExample)
	t.Setenv("XRAY_LOCATION_CONFIG", "")
	t.Setenv("XRAY_LOCATION_ASSET", "")
	previous := cfgFile
	t.Cleanup(func() { cfgFile = previous })
	cfgFile = explicit
	config := getConfig()
	if config.ConfigFileUsed() != explicit {
		t.Fatal("startup chose another file with the same base name")
	}
}

func TestXboardLocalRestartRollback(t *testing.T) {
	dir := t.TempDir()
	reserve := func(name string) (*panel.Config, net.Listener) {
		t.Helper()
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		path := filepath.Join(dir, name)
		writeReloadFile(t, path, fmt.Sprintf(`[{"listen":"127.0.0.1","port":%d,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1","port":1234,"network":"tcp"}}]`, l.Addr().(*net.TCPAddr).Port))
		return &panel.Config{InboundConfigPath: path}, l
	}
	prev, free := reserve("prev.json")
	next, busy := reserve("next.json")
	free.Close()
	p := panel.New(prev)
	p.Start()
	defer func() {
		if p != nil && p.Running {
			p.Close()
		}
	}()
	verify := func(l net.Listener) {
		t.Helper()
		conn, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	var applied bool
	p, applied = replacePanel(p, prev, next)
	if p == nil || !p.Running || applied {
		t.Fatal("failed to restore previous panel")
	}
	verify(free)
	// A save in place changes both versions' paths. The retry must read
	// the candidate from disk, but fall back to the original bytes.
	data, err := os.ReadFile(next.InboundConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	writeReloadFile(t, prev.InboundConfigPath, string(data))
	next.InboundConfigPath = prev.InboundConfigPath
	p, applied = replacePanel(p, prev, next)
	if p == nil || !p.Running || applied {
		t.Fatal("in-place JSON edit prevented rollback")
	}
	verify(free)
	busy.Close()
	p, applied = replacePanel(p, prev, next)
	if p == nil || !p.Running || !applied {
		t.Fatal("retry failed after release")
	}
	verify(busy)
}
