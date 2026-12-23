package compat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func testPool(t *testing.T, spec string) *sourcePool {
	t.Helper()
	pool, err := parsePool(json.RawMessage(spec))
	if err != nil {
		t.Fatal(err)
	}
	return pool
}

func TestXboardSourceSchedule(t *testing.T) {
	const spec = `{"ipv4":["192.0.2.7"],"ipv6":["2001:db8::1","2001:db8::2","2001:db8::3","2001:db8::4","2001:db8::5","2001:db8::6","2001:db8::7","2001:db8::8","2001:db8::9","2001:db8::10"],"intervalMinutes":30}`
	p := testPool(t, spec)
	for i := 0; i < 21; i++ {
		at := time.Unix(int64(i*1800), 0)
		for _, now := range []time.Time{at, at.Add(30*time.Minute - time.Nanosecond)} {
			for _, pool := range []*sourcePool{p, testPool(t, spec)} {
				ips, k := pool.sources(false, now)
				if len(ips) != 10 || k != i%10 {
					t.Fatalf("slot %d yielded %d", i, k)
				}
				a, j := pool.sources(true, now)
				if j != 0 || len(a) != 1 || a[0].String() != "192.0.2.7" {
					t.Fatal("changed IPv4")
				}
			}
		}
	}
	p = testPool(t, `{"ipv6":["2001:db8::1","2001:db8::2","2001:db8::3"],"dailyAt":["22:45","08:00"],"utcOffset":"+08:00"}`)
	if a, _ := p.sources(true, time.Now()); len(a) != 0 {
		t.Fatal("IPv6 pool affected IPv4")
	}
	for _, row := range []struct {
		minute int
		index  int
	}{
		{-1, 2}, {0, 0}, {14*60 + 44, 0}, {14*60 + 45, 1}, {16 * 60, 1}, {24*60 - 1, 1}, {24 * 60, 2}, {48 * 60, 1},
	} {
		_, k := p.sources(false, time.Unix(int64(row.minute)*60, 0))
		if k != row.index {
			t.Errorf("minute %d: got %d, want %d", row.minute, k, row.index)
		}
	}
}

func TestXboardSourceConfig(t *testing.T) {
	for _, bad := range []string{
		`{"ipv4":["127.0.0.1"],"ipv6":null,"intervalMinutes":30}`,
		`{"ipv4":["127.0.0.1"],"dailyAt":null,"intervalMinutes":30}`,
		`{"ipv4":["127.0.0.1"],"intervalMinutes":5,"IntervalMinutes":30}`,
		`{"ipv4":["127.0.0.1"],"intervalMinutes":2147483648}`,
		`{"ipv4":["127.0.0.1"],"dailyAt":["08:00"],"utcOffset":null}`,
		`null`, `{}`, `{"ipv6":["2001:db8::1"]}`, `{"ipv6":["192.0.2.1"],"intervalMinutes":5}`,
		`{"ipv4":["::1"],"intervalMinutes":5}`, `{"ipv6":["::ffff:127.0.0.1"],"intervalMinutes":5}`,
		`{"ipv6":["::"],"intervalMinutes":30}`, `{"ipv4":["0.0.0.0"],"intervalMinutes":30}`, `{"ipv4":["127.0.0.1"],"ipv6":[],"intervalMinutes":5}`,
		`{"ipv6":["2001:db8::1","2001:db8::01"],"intervalMinutes":30}`,
		`{"ipv6":["2001:db8::1"],"intervalMinutes":0}`, `{"ipv6":["2001:db8::1"],"intervalMinutes":1,"dailyAt":["12:00"]}`,
		`{"ipv6":["2001:db8::1"],"dailyAt":["11:00","11:00"]}`, `{"ipv6":["2001:db8::1"],"dailyAt":["24:01"]}`,
		`{"ipv6":["2001:db8::1"],"dailyAt":["11:00"],"utcOffset":"+17:00"}`,
		`{"ipv6":["2001:db8::1"],"dailyAt":["11:00"],"utcOffset":"-05:00","timeZone":"America/New_York"}`,
		`{"ipv6":["2001:db8::1"],"intervalMinutes":5,"timeZone":"America/New_York"}`,
		`{"ipv6":["2001:db8::1"],"dailyAt":["11:00"],"timeZone":"America/Nowhere"}`,
		`{"ipv6":["2001:db8::1"],"dailyAt":["11:00"],"timeZone":""}`, `{"ipv6":["2001:db8::1"],"dailyAt":["11:00"],"timeZone":"Local"}`,
		`{"ipv6":["2001:db8::1"],"dailyAt":["11:00"],"timeZone":"EST"}`, `{"ipv6":["2001:db8::1"],"dailyAt":["11:00"],"timeZone":"../etc/passwd"}`,
		`{"ipv6":["2001:db8::1"],"dailyAt":["11:00"],"timeZone":null}`,
		`{"ipv6":["2001:db8::1"],"intervalMinutes":5,"typo":true}`,
	} {
		if _, err := parsePool(json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	const pool = `"sendThroughPool":{"ipv4":["127.0.0.1"],"intervalMinutes":30}`
	for _, fields := range []string{
		`"settings":{` + pool + `}`,
		pool + `,` + pool,
	} {
		if _, _, err := LoadOutbounds(configFile(t, `[{"protocol":"freedom","tag":"out",`+fields+`}]`)); err == nil {
			t.Errorf("accepted misplaced or repeated pool: %s", fields)
		}
	}
	for _, prefix := range []string{
		`"protocol":"freedom"`, `"protocol":"socks","tag":"a"`, `"protocol":"freedom","tag":"a","sendThrough":"::1"`,
		`"protocol":"freedom","tag":"a","proxySettings":{"tag":"chain"}`,
		`"protocol":"freedom","tag":"a","streamSettings":{"sockopt":{"dialerProxy":"chain"}}`,
	} {
		_, _, err := LoadOutbounds(configFile(t, `[{`+prefix+`,"sendThroughPool":{"ipv6":["::1"],"intervalMinutes":1}}]`))
		if err == nil {
			t.Errorf("accepted incompatible outbound %s", prefix)
		}
	}
}

func TestXboardSourceTCPFallback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux loopback aliases")
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().(*net.TCPAddr)
	dst := xnet.TCPDestination(xnet.IPAddress(addr.IP), xnet.Port(addr.Port))
	dial := &guardedDialer{new(internet.DefaultSystemDialer)}
	for _, tc := range []struct{ spec, want string }{
		{`{"ipv4":["192.0.2.41","192.0.2.42"],"intervalMinutes":1}`, ""},
		// Start on the missing last entry, then wrap to the first.
		{`{"ipv4":["127.0.0.2","192.0.2.42"],"intervalMinutes":1}`, "127.0.0.2"},
		// A pool for the other family must preserve the caller's source.
		{`{"ipv6":["::1"],"intervalMinutes":1}`, "127.0.0.3"},
	} {
		ctx := testPoolContext(t, tc.spec, addr.Port)
		c, err := dial.dial(ctx, xnet.ParseAddress("127.0.0.3"), dst, nil, func() time.Time { return time.Unix(60, 0) })
		if tc.want == "" {
			if c != nil {
				c.Close()
				t.Fatal("connected outside the configured pool")
			}
			if !errors.Is(err, syscall.EADDRNOTAVAIL) {
				t.Fatalf("expected exhausted pool, got %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		got := c.LocalAddr().(*net.TCPAddr).IP.String()
		c.Close()
		if got != tc.want {
			t.Errorf("bound %s, want %s", got, tc.want)
		}
	}
}

func testPoolContext(t *testing.T, spec string, port int) context.Context {
	t.Helper()
	f := configFile(t, fmt.Sprintf(`[{"tag":"test","protocol":"freedom","sendThroughPool":%s,
        "settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1","::1"],"port":%d},{"action":"block"}]}}]`, spec, port))
	out, policies, err := LoadOutbounds(f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := out[0].Build(); err != nil {
		t.Fatal(err)
	}
	if forDial(policies.Context(withSession("vless", "freedom", "other"))).pool != nil ||
		forDial(policies.Context(withSession("vless", "socks", "test"))).pool != nil {
		t.Fatal("pool leaked to other outbound")
	}
	ctx, cancel := context.WithTimeout(policies.Context(withSession("vless", "freedom", "test")), 8*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// Linux makes the entire 127/8 prefix local, so the peer can observe both
// addresses without modifying any host interfaces or contacting the internet.
func TestXboardSourceRotationLiveTCP(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux loopback aliases")
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ln.SetDeadline(time.Now().Add(8 * time.Second))
	a := ln.Addr().(*net.TCPAddr)
	ctx := testPoolContext(t, `{"ipv4":["127.0.0.1","127.0.0.2"],"intervalMinutes":30}`, a.Port)
	dial := &guardedDialer{new(internet.DefaultSystemDialer)}
	dst := xnet.TCPDestination(xnet.IPAddress(a.IP), xnet.Port(a.Port))
	// Exercise the actual socket bind. Hold the first connection across
	// both transitions and read from it after the other sockets exist.
	var clients, peers []net.Conn
	for i, second := range []int64{1799, 1800, 3600} {
		c, err := dial.dial(ctx, nil, dst, nil, func() time.Time { return time.Unix(second, 0) })
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		peer, err := ln.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		if got := peer.RemoteAddr().(*net.TCPAddr).IP.String(); got != fmt.Sprintf("127.0.0.%d", i%2+1) {
			t.Fatal(got)
		}
		clients = append(clients, c)
		peers = append(peers, peer)
	}
	for i, c := range clients {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		peers[i].SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(peers[i], b[:]); err != nil || b[0] != byte(i) {
			t.Fatal("established connection interrupted", err)
		}
	}
}

func TestXboardSourceIPv6UDP(t *testing.T) {
	peer, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Skip("no IPv6 loopback")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	addr := peer.LocalAddr().(*net.UDPAddr)
	dst := xnet.UDPDestination(xnet.IPAddress(addr.IP), xnet.Port(addr.Port))
	dial := &guardedDialer{new(internet.DefaultSystemDialer)}
	missing := testPoolContext(t, `{"ipv6":["2001:db8::42"],"intervalMinutes":1}`, addr.Port)
	if c, err := dial.Dial(missing, nil, dst, nil); err == nil {
		c.Close()
		t.Fatal("unbound source used")
	} else if !errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Fatal(err)
	}
	ctx := testPoolContext(t, `{"ipv6":["2001:db8::42","::1"],"intervalMinutes":1}`, addr.Port)
	c, err := dial.dial(ctx, nil, dst, nil, func() time.Time { return time.Unix(0, 0) })
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	peer.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 2)
	_, remote, err := peer.ReadFromUDP(b)
	if err != nil || string(b) != "ok" || !remote.IP.Equal(net.IPv6loopback) {
		t.Fatal("invalid IPv6 source", err)
	}
	other := &net.UDPAddr{IP: addr.IP, Port: addr.Port%65535 + 1}
	if _, err := c.(*internet.PacketConnWrapper).WriteTo(b, other); !errors.Is(err, errBlocked) {
		t.Fatal("UDP finalRules bypass", err)
	}
	bad := xnet.UDPDestination(dst.Address, xnet.Port(other.Port))
	if _, err := dial.Dial(ctx, nil, bad, nil); !errors.Is(err, errBlocked) {
		t.Fatal("initial finalRules bypass", err)
	}
}
