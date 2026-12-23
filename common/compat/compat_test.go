package compat

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
)

func configFile(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.json")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func withSession(in, out, tag string) context.Context {
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Name: in})
	return session.ContextWithOutbounds(ctx, []*session.Outbound{{Name: out, Tag: tag}})
}

func TestXboardFinalRules(t *testing.T) {
	file := configFile(t, `[{"tag":"direct","protocol":"freedom","settings":{"finalRules":[
		{"action":"allow","ip":["127.0.0.1"],"port":"1234-1235","network":"tcp"},
		{"action":"block","ip":["127.0.0.0/8","1.1.1.1"]}]}}]`)
	_, rules, err := LoadOutbounds(file)
	if err != nil {
		t.Fatal(err)
	}
	p := forDial(rules.Context(withSession("vless", "freedom", "direct")))
	for _, tc := range []struct {
		ip   string
		port xnet.Port
		want bool
	}{
		{"127.0.0.1", 1234, true}, {"127.0.0.1", 1235, true}, {"127.0.0.1", 1236, false},
		{"127.0.0.2", 1234, false}, {"::ffff:127.0.0.1", 80, false}, {"1.1.1.1", 443, false},
		{"::1", 80, false}, {"::", 80, false}, {"fd00::1", 443, false}, {"169.254.169.254", 80, false},
		{"192.168.12.1", 22, false}, {"100.64.0.2", 80, false}, {"fe80::1", 443, false},
		{"8.8.8.8", 53, true}, {"2606:4700:4700::1111", 53, true},
	} {
		if p.permits(xnet.Network_TCP, net.ParseIP(tc.ip), tc.port) != tc.want {
			t.Errorf("unexpected result for %+v", tc)
		}
	}
	if p.permits(xnet.Network_UDP, net.ParseIP("127.0.0.1"), 1234) {
		t.Error("allow leaked across transports")
	}
	if !forDial(rules.Context(withSession("vless", "socks", "direct"))).permits(xnet.Network_TCP, net.ParseIP("127.0.0.1"), 1080) {
		t.Error("local proxy blocked")
	}
	if !forDial(rules.Context(withSession("vless", "freedom", "other"))).permits(xnet.Network_TCP, net.ParseIP("1.1.1.1"), 443) {
		t.Error("rules leaked to another tag")
	}
	if forDial(withSession("vless-reverse", "freedom", "other")).permits(xnet.Network_TCP, net.ParseIP("8.8.8.8"), 443) {
		t.Error("reverse allowed")
	}
}

func TestXboardDialResolvedIPAndUDP(t *testing.T) {
	ctx := withSession("vless", "freedom", "direct")
	dial := &guardedDialer{new(internet.DefaultSystemDialer)}
	_, err := dial.Dial(ctx, nil, xnet.TCPDestination(xnet.DomainAddress("localhost"), 80), nil)
	if !errors.Is(err, errBlocked) {
		t.Fatalf("expected loopback rejection, got %v", err)
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dst := pc.LocalAddr().(*net.UDPAddr)
	rules := DialPolicies{"direct": {rules: []rule{{allow: true, ports: xnet.MemoryPortList{{From: xnet.Port(dst.Port), To: xnet.Port(dst.Port)}}}}}}
	conn, err := dial.Dial(rules.Context(ctx), nil, xnet.UDPDestination(xnet.IPAddress(dst.IP), xnet.Port(dst.Port)), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	_, err = conn.(*internet.PacketConnWrapper).WriteTo([]byte("blocked"), &net.UDPAddr{IP: dst.IP, Port: 80})
	if !errors.Is(err, errBlocked) {
		t.Fatalf("changed UDP target should be blocked, got %v", err)
	}
}

func TestXboardConfigGuard(t *testing.T) {
	for _, bad := range []string{
		`{"action":"other"}`, `{"action":"allow","ports":999}`, `{"action":"block","network":"bad"}`,
		`{"action":"block","ip":["bad"]}`,
	} {
		_, _, err := LoadOutbounds(configFile(t, `[{"tag":"out","protocol":"freedom","settings":{"finalRules":[`+bad+`]}}]`))
		if err == nil {
			t.Error("accepted invalid rules")
		}
	}
	for _, settings := range []string{
		`{"PinnEdPeerCertSha256":"secret"}`,
		`{"nested":[{"pinnedPeerCertSha\u003256":"secret","pinnedPeerCertSha256":""}]}`,
	} {
		err := ReadJSON(configFile(t, settings), new(any))
		if err == nil || !strings.Contains(err.Error(), "GO-2026-6651") || strings.Contains(err.Error(), "secret") {
			t.Errorf("invalid diagnostic %v", err)
		}
	}
	if err := CheckTLS([]byte(`{"pinnedPeerCertSha256":"","other":"pinnedPeerCertSha256"}`)); err != nil {
		t.Fatal(err)
	}
}

func TestXboardCustomExclusions(t *testing.T) {
	f := configFile(t, `[{"tag":"a","sniffing":{"enabled":true,"domainsExcluded":["domain:example.com"],"ipsExcluded":["10.0.0.0/8"]}}]`)
	_, filters, err := LoadInbounds(f)
	if err != nil {
		t.Fatal(err)
	}
	var s InboundFilters
	s.Set("a", filters["a"])
	ip := xnet.ParseAddress("10.1.2.3")
	if !s.Matches("a", "www.EXAMPLE.com", nil) || !s.Matches("a", "other.test", ip) || s.Matches("b", "www.example.com", ip) {
		t.Error("inbound exclusion mismatch")
	}
	s.Set("a", nil)
	if s.Matches("a", "example.com", ip) {
		t.Error("removed tag still active")
	}
}
