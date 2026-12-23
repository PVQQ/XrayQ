// Package targetmux forwards the original ClientHello to a fixed REALITY target.
// It never terminates TLS or resolves a hostname taken from a client.
package targetmux

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Target struct {
	ServerName string `mapstructure:"ServerName"`
	Dest       string `mapstructure:"Dest"`
}

func Table(entries []Target) (map[string]string, error) {
	if len(entries) > 32 {
		return nil, errors.New("too many REALITY names (maximum 32)")
	}
	table := make(map[string]string, len(entries))
	for i, t := range entries {
		name := strings.ToLower(t.ServerName)
		host, port, err := net.SplitHostPort(t.Dest)
		n, e := strconv.ParseUint(port, 10, 16)
		if err != nil || e != nil || n == 0 || !dnsName(name) || net.ParseIP(name) != nil || (!dnsName(host) && net.ParseIP(host) == nil) || table[name] != "" {
			return nil, fmt.Errorf("invalid or duplicate REALITY target at position %d", i+1)
		}
		table[name] = t.Dest
	}
	return table, nil
}
func dnsName(s string) bool {
	if len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

type Mux struct {
	net.Listener
	cancel context.CancelFunc
	done   chan struct{}
}

func (m *Mux) Stop() {
	if m == nil {
		return
	}
	m.cancel()
	m.Close()
	<-m.done
}
func Start(entries []Target) (*Mux, error) {
	table, err := Table(entries)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Mux{ln, cancel, make(chan struct{})}
	go func() {
		defer close(m.done)
		var wg sync.WaitGroup
		defer wg.Wait()
		slots := make(chan struct{}, 512)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				wg.Go(func() { defer func() { <-slots }(); forward(ctx, c, table) })
			default:
				c.Close()
			}
		}
	}()
	return m, nil
}

// Keep every byte consumed by crypto/tls, including fragmented records and
// read-ahead. Never send the parser's alert back to REALITY.
type helloReader struct {
	net.Conn
	input io.Reader
}

func (h helloReader) Read(p []byte) (int, error)  { return h.input.Read(p) }
func (h helloReader) Write(p []byte) (int, error) { return len(p), nil }

func forward(ctx context.Context, c net.Conn, table map[string]string) {
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	c.SetReadDeadline(time.Now().Add(8 * time.Second))
	var prefix bytes.Buffer
	var dest string
	parser := tls.Server(helloReader{c, io.TeeReader(io.LimitReader(c, 128<<10), &prefix)}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			dest = table[strings.ToLower(h.ServerName)]
			return nil, errors.New("finished reading ClientHello")
		},
	})
	_ = parser.HandshakeContext(ctx)
	if dest == "" {
		return
	}
	d := net.Dialer{Timeout: 8 * time.Second}
	up, err := d.DialContext(ctx, "tcp", dest)
	if err != nil {
		return
	}
	defer up.Close()
	defer context.AfterFunc(ctx, func() { up.Close() })()
	deadline := time.Now().Add(5 * time.Minute)
	c.SetDeadline(deadline)
	up.SetDeadline(deadline)
	if _, err = prefix.WriteTo(up); err != nil {
		return
	}
	done := make(chan struct{})
	go func() { defer close(done); io.Copy(up, c); up.(*net.TCPConn).CloseWrite() }()
	io.Copy(c, up)
	c.Close()
	up.Close()
	<-done
}
