package cmd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xrayq/common/mylego"
	"xrayq/panel"
	"xrayq/service/controller"
)

func testCertPEM(t *testing.T, from, to time.Time) []byte {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "private-name.invalid"},
		NotBefore: from, NotAfter: to,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestXboardCertLifetime(t *testing.T) {
	start := time.Date(2028, 2, 29, 10, 0, 0, 0, time.UTC)
	expiry := start.Add(48 * time.Hour)
	file := filepath.Join(t.TempDir(), "fullchain.pem")
	chain := append(testCertPEM(t, start, expiry), testCertPEM(t, start, expiry.Add(30*24*time.Hour))...)
	if err := os.WriteFile(file, chain, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		now    time.Time
		within time.Duration
		want   string
	}{
		{start.Add(-time.Second), 0, "not_yet_valid"},
		{start, 0, "ok"},
		{start, 48*time.Hour - time.Nanosecond, "ok"},
		{start, 48 * time.Hour, "expiring"},
		{expiry.Add(-time.Second), 0, "ok"},
		{expiry, 0, "expired"},
		{expiry.Add(time.Hour), time.Hour, "expired"},
	} {
		row := inspectCert(3, file, tc.now, tc.within)
		if row.Node != 3 || row.Status != tc.want || !row.NotBefore.Equal(start) || !row.NotAfter.Equal(expiry) {
			t.Errorf("%v: got %+v", tc, row)
		}
	}
	// pem.Decode normally skips a malformed first block and returns the next
	// parseable one. An intermediate must never mask a damaged leaf.
	broken := []byte("-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n")
	if err := os.WriteFile(file, append(broken, chain...), 0600); err != nil {
		t.Fatal(err)
	}
	if got := inspectCert(3, file, start, 0); got.Status != "invalid" {
		t.Fatalf("accepted a damaged first certificate: %+v", got)
	}
}

func TestXboardCertReport(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1800000000, 0).UTC()
	write := func(name string, data []byte) *panel.NodesConfig {
		t.Helper()
		path := filepath.Join(dir, name)
		if data != nil {
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		return &panel.NodesConfig{ControllerConfig: &controller.Config{CertConfig: &mylego.CertConfig{
			CertMode: "file", CertFile: path, KeyFile: "never-open-this-key",
		}}}
	}
	nodes := []*panel.NodesConfig{
		{}, write("missing", nil), write("broken", []byte("secret-contents")),
		write("bad-der", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("bad")})),
		write("expired", testCertPEM(t, now.Add(-time.Hour), now)),
		write("valid", testCertPEM(t, now, now.Add(48*time.Hour))),
	}
	var out bytes.Buffer
	err := reportCerts(&out, nodes, now, 24*time.Hour, true)
	if err == nil || !strings.Contains(err.Error(), "4 of 5") {
		t.Fatalf("expected four warnings, got %v", err)
	}
	for _, bad := range []string{dir, "secret-contents", "private-name.invalid", "never-open-this-key"} {
		if strings.Contains(out.String()+err.Error(), bad) {
			t.Fatal("sensitive output")
		}
	}
	var rows []certStatus
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil || len(rows) != 5 {
		t.Fatalf("invalid JSON report: %s", &out)
	}
	for i, status := range []string{"unreadable", "invalid", "invalid", "expired", "ok"} {
		if rows[i].Node != i+1 || rows[i].Status != status {
			t.Fatalf("unexpected row: %+v", rows[i])
		}
	}
	if strings.Count(out.String(), "not_after") != 2 {
		t.Error("invalid certificates should not have dates")
	}
}

func TestXboardCheckCertsCommand(t *testing.T) {
	dir := t.TempDir()
	saved := cfgFile
	t.Cleanup(func() { cfgFile = saved })
	cfgFile = filepath.Join(dir, "candidate.yml")
	path := filepath.Join(dir, "test.crt")
	now := time.Now()
	if err := os.WriteFile(path, testCertPEM(t, now.Add(-time.Hour), now.Add(24*time.Hour)), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(mode string, args ...string) (string, error) {
		t.Helper()
		config := fmt.Sprintf(`Nodes:
  - PanelType: Xboard
    ApiConfig:
      ApiKey: sensitive-token
    ControllerConfig:
      CertConfig:
        CertMode: %s
        CertFile: %q
        KeyFile: nonexistent.key
`, mode, path)
		if err := os.WriteFile(cfgFile, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := newCertsCommand()
		cmd.SetArgs(append([]string{}, args...))
		cmd.SetOut(&out)
		cmd.SilenceErrors = true
		err := cmd.Execute()
		if strings.Contains(out.String()+fmt.Sprint(err), "sensitive-token") {
			t.Fatal("leaked token")
		}
		return out.String(), err
	}
	if got, err := run("file"); err == nil || !strings.HasPrefix(got, "Nodes[0]: expiring | valid from ") {
		t.Fatalf("default window: %q %v", got, err)
	}
	if got, err := run("file", "--within=0", "--json"); err != nil || !strings.Contains(got, `"status":"ok"`) {
		t.Fatalf("valid now: %q %v", got, err)
	}
	for _, mode := range []string{"none", "http", "tls", "dns"} {
		if got, err := run(mode, "--json"); err == nil || got != "[]\n" {
			t.Fatalf("%s: %q %v", mode, got, err)
		}
	}
	if _, err := run("file", "--within=-1h"); err == nil {
		t.Fatal("negative window accepted")
	}
	if _, err := run("typo"); err == nil {
		t.Fatal("unknown mode accepted")
	}
}
