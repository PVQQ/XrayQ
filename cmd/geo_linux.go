package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"github.com/xtls/xray-core/common/platform"
)

// Abstract sockets need no writable config directory. Authenticate both ends
// with kernel credentials. Never accept a filename or configuration over IPC.
func geoAddr(pid int) *net.UnixAddr {
	return &net.UnixAddr{Name: fmt.Sprintf("@xrayq-geo-v1-%d", pid), Net: "unix"}
}

func geoPeer(c *net.UnixConn, pid int) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var peer *syscall.Ucred
	var getErr error
	if err = raw.Control(func(fd uintptr) {
		peer, getErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if getErr != nil || peer == nil || (peer.Uid != 0 && peer.Uid != uint32(os.Geteuid())) || (pid > 0 && int(peer.Pid) != pid) {
		return errors.New("untrusted Geo control peer")
	}
	return nil
}

func geoDigest(dir string) (string, error) {
	ip := inspectGeodata(dir, "geoip.dat", "")
	site := inspectGeodata(dir, "geosite.dat", "")
	if ip.Actual == "" || site.Actual == "" {
		return "", errors.New("Geo files must be readable regular files")
	}
	return ip.Actual + site.Actual, nil
}

type geoApply func(func() error) error

func listenGeo(config string, apply geoApply) func() {
	ln, err := net.ListenUnix("unix", geoAddr(os.Getpid()))
	if err != nil {
		log.Warn("Local Geo control unavailable; automatic updates will be refused")
		return func() {}
	}
	dir := filepath.Dir(config)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			serveGeo(c, dir, apply)
		}
	}()
	return func() { ln.Close(); <-done }
}

func serveGeo(c *net.UnixConn, dir string, apply geoApply) {
	defer c.Close()
	if geoPeer(c, 0) != nil {
		return
	}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var req [129]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return
	}
	c.SetWriteDeadline(time.Now().Add(90 * time.Second))
	verify := func() error {
		// The core may resolve assets via its own environment or fallback
		// paths. Only acknowledge the files it will actually read.
		for _, name := range []string{"geoip.dat", "geosite.dat"} {
			local, err := os.Lstat(filepath.Join(dir, name))
			if err != nil {
				return err
			}
			actual, err := os.Stat(platform.GetAssetLocation(name))
			if err != nil || !os.SameFile(local, actual) {
				return errors.New("running core uses different Geo files")
			}
		}
		digest, err := geoDigest(dir)
		if err != nil || digest != string(req[1:]) {
			return errors.New("Geo files changed")
		}
		return nil
	}
	if verify() != nil {
		io.WriteString(c, "mismatch\n")
		return
	}
	if req[0] == '?' {
		io.WriteString(c, "ok\n")
		return
	}
	if req[0] != '!' {
		return
	}
	if err := apply(verify); err != nil {
		// Parser errors may include secrets or local paths.
		log.Warn("Geo update rejected; keeping current rules")
		io.WriteString(c, "rejected\n")
		return
	}
	log.Info("Geo rules activated without restarting listeners")
	io.WriteString(c, "ok\n")
}

func requestGeo(pid int, dir string, probe bool) error {
	if pid <= 0 {
		return errors.New("specify the running service PID")
	}
	digest, err := geoDigest(dir)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("unix", geoAddr(pid).Name, 4*time.Second)
	if err != nil {
		return errors.New("cannot contact running XrayQ for Geo reload")
	}
	defer conn.Close()
	if err = geoPeer(conn.(*net.UnixConn), pid); err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(95 * time.Second))
	op := "!"
	if probe {
		op = "?"
	}
	if _, err = io.WriteString(conn, op+digest); err != nil {
		return err
	}
	result, err := bufio.NewReader(io.LimitReader(conn, 32)).ReadString('\n')
	if err != nil || result != "ok\n" {
		return errors.New("Geo reload not acknowledged; check service and matching files")
	}
	return nil
}

func init() {
	var pid int
	var probe bool
	cmd := &cobra.Command{Use: "reload-geo", Short: "Activate the checked Geo pair on a running Linux instance", Args: cobra.NoArgs, SilenceUsage: true,
		RunE: func(*cobra.Command, []string) error {
			if cfgFile == "" {
				return errors.New("specify -c CONFIG")
			}
			return requestGeo(pid, filepath.Dir(cfgFile), probe)
		}}
	cmd.Flags().IntVar(&pid, "pid", 0, "Main PID of the service")
	cmd.Flags().BoolVar(&probe, "probe", false, "Verify peer and files without reloading")
	rootCmd.AddCommand(cmd)
}
