package targetmux

import (
	"net"
	"testing"
	"time"
)

func TestTargets(t *testing.T) {
	ok := Target{"a.test", "[::1]:443"}
	for _, bad := range []Target{{"A.test", "b.test:443"}, {"*.test", "x:2"}, {"-foo", "a:80"}, {"127.0.0.1", "x:80"}, {"x.test", "foo:0"}, {"x.test", "foo:65536"}, {"x.test", "foo"}, {"x.test", "a/b:2"}} {
		if _, err := Table([]Target{ok, bad}); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestShutdown(t *testing.T) {
	m, err := Start([]Target{{"a.test", "127.0.0.1:443"}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	var clients []net.Conn
	for range 16 {
		c, err := net.DialTimeout("tcp", m.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		clients = append(clients, c)
		c.Write([]byte{22, 3})
	}
	done := make(chan struct{})
	go func() { m.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked on incomplete ClientHello")
	}
	for _, c := range clients {
		c.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		if _, e := c.Read(b[:]); e == nil {
			t.Error("unexpected response")
		} else if ne, ok := e.(net.Error); ok && ne.Timeout() {
			t.Error("client left open")
		}
	}
}
