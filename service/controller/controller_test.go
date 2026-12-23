package controller_test

import (
	"net"
	"testing"
	"time"

	"xrayq/api"
	"xrayq/panel"
	"xrayq/service/controller"
)

type localNode struct {
	api.API
	port uint32
}

func (n localNode) Describe() api.ClientInfo {
	return api.ClientInfo{NodeID: 41, NodeType: "V2ray", APIHost: "http://panel.invalid"}
}
func (n localNode) GetNodeInfo() (*api.NodeInfo, error) {
	return &api.NodeInfo{NodeID: 41, NodeType: "V2ray", TransportProtocol: "tcp", Port: n.port}, nil
}
func (localNode) GetUserList() (*[]api.UserInfo, error) {
	return &[]api.UserInfo{{UID: 1, Email: "test@example.org", UUID: "c3564f9b-b58c-47f3-9fb6-e84012699058"}}, nil
}

// Use the actual panel dispatcher. The old standalone Xray fixture installed
// the wrong feature and required a live panel and an interactive shutdown.
func TestXboardControllerGeoReload(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	node := localNode{port: uint32(l.Addr().(*net.TCPAddr).Port)}
	l.Close()
	p := panel.New(&panel.Config{})
	p.Start()
	defer p.Close()
	cfg := &controller.Config{ListenIP: "127.0.0.1", SendIP: "0.0.0.0", DisableGetRule: true, UpdatePeriodic: 60,
		Sniffing: &controller.SniffingConfig{DomainsExcluded: []string{"full:exclude.example"}}}
	c := controller.New(p.Server, node, cfg, "SSpanel")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for range 2 {
		conn, err := net.DialTimeout("tcp4", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if err := p.ReloadGeo(func() error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
}

func TestXboardBindConflictRetry(t *testing.T) {
	reserve := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	original, busy := reserve(), reserve()
	node := &localNode{port: uint32(original.Addr().(*net.TCPAddr).Port)}
	p := panel.New(&panel.Config{})
	p.Start()
	defer p.Close()
	original.Close()
	c := controller.New(p.Server, node, &controller.Config{
		ListenIP: "127.0.0.1", SendIP: "0.0.0.0", DisableGetRule: true, UpdatePeriodic: 3600,
	}, "SSpanel")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	oldTag := c.Tag
	node.port = uint32(busy.Addr().(*net.TCPAddr).Port)
	check := func(addr string) {
		t.Helper()
		conn, err := net.DialTimeout("tcp4", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	if err := c.PollOnce(); err != nil || c.Tag != oldTag {
		t.Fatal("old listener not restored", err)
	}
	check(original.Addr().String())
	busy.Close()
	if err := c.PollOnce(); err != nil || c.Tag == oldTag {
		t.Fatal("failed tag prevented retry", err)
	}
	check(busy.Addr().String())
}
