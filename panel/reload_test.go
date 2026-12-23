package panel

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
)

// A reload retires the entire panel. Check both ends of a live stream so
// closing just the listening socket cannot make this test pass.
func TestXboardPanelCloseStopsEstablishedStream(t *testing.T) {
	listen := func() *net.TCPListener {
		t.Helper()
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	target := listen()
	defer target.Close()
	reserved := listen()
	addr := reserved.Addr().(*net.TCPAddr)
	dir := t.TempDir()
	write := func(name, data string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	p := New(&Config{
		InboundConfigPath:  write("in.json", fmt.Sprintf(`[{"listen":"127.0.0.1","port":%d,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1","port":%d,"network":"tcp"}}]`, addr.Port, target.Addr().(*net.TCPAddr).Port)),
		OutboundConfigPath: write("out.json", `[{"protocol":"freedom","settings":{}}]`),
	})
	reserved.Close()
	p.Start()
	defer func() {
		if p.Running {
			p.Close()
		}
	}()
	client, err := net.DialTimeout("tcp4", addr.String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	deadline := time.Now().Add(3 * time.Second)
	client.SetDeadline(deadline)
	target.SetDeadline(deadline)
	if _, err := io.WriteString(client, "x"); err != nil {
		t.Fatal(err)
	}
	peer, err := target.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetDeadline(deadline)
	var b [1]byte
	if _, err := io.ReadFull(peer, b[:]); err != nil || b[0] != 'x' {
		t.Fatalf("initial transfer = %q, err = %v", b, err)
	}

	p.Close()
	for _, conn := range []net.Conn{client, peer} {
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Read(b[:]); err == nil || os.IsTimeout(err) {
			t.Errorf("connection to %s survived panel shutdown: %v", conn.RemoteAddr(), err)
		}
	}
}

// XUDP may reuse its link after a transport disconnect, but never across
// core instances. Exercise the same timeout-only mode as the mux server.
func TestXboardPanelCloseRetiresXUDP(t *testing.T) {
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	out := filepath.Join(t.TempDir(), "out.json")
	if err := os.WriteFile(out, []byte(`[{"protocol":"freedom","settings":{}}]`), 0600); err != nil {
		t.Fatal(err)
	}
	p := New(&Config{OutboundConfigPath: out})
	p.Start()
	defer func() {
		if p.Running {
			p.Close()
		}
	}()
	d := p.Server.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
	ctx, detach := context.WithCancel(context.Background())
	defer detach()
	link, err := d.Dispatch(session.ContextWithTimeoutOnly(ctx, true), xnet.DestinationFromAddr(target.LocalAddr()))
	if err != nil {
		t.Fatal(err)
	}
	send := func() error {
		b := buf.New()
		b.WriteByte(7)
		return link.Writer.WriteMultiBuffer(buf.MultiBuffer{b})
	}
	target.SetReadDeadline(time.Now().Add(3 * time.Second))
	for i := 0; i < 2; i++ {
		if err := send(); err != nil {
			t.Fatal(err)
		}
		var packet [2]byte
		if n, err := target.Read(packet[:]); err != nil || n != 1 || packet[0] != 7 {
			t.Fatalf("datagram %d: n=%d err=%v", i, n, err)
		}
		detach()
	}
	p.Close()
	reader := link.Reader.(buf.TimeoutReader)
	data, err := reader.ReadMultiBufferTimeout(2 * time.Second)
	buf.ReleaseMulti(data)
	if err != io.ErrClosedPipe && err != io.EOF {
		t.Fatalf("XUDP reader still active after shutdown: %v", err)
	}
	if err := send(); err == nil {
		t.Fatal("XUDP link accepted another packet after shutdown")
	}
}
