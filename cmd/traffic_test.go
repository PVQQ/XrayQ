//go:build linux

package cmd

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xrayq/api"
	"xrayq/api/newV2board"
)

func TestXboardTrafficCommand(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XRAYQ_TRAFFIC_DIR", dir)
	old := cfgFile
	t.Cleanup(func() { cfgFile = old })
	cfgFile = filepath.Join(dir, "node.yaml")
	if err := os.WriteFile(cfgFile, []byte(`Nodes:
  - PanelType: V2board
  - PanelType: Xboard
    ApiConfig:
      ApiHost: https://panel.invalid
      ApiKey: replacement
      NodeType: Vless
      NodeID: 3
`), 0600); err != nil {
		t.Fatal(err)
	}
	j, err := newV2board.OpenJournal(dir, api.ClientInfo{APIHost: "https://panel.invalid", Key: "original", NodeType: "Vless", NodeID: 3})
	if err != nil {
		t.Fatal(err)
	}
	if err = j.Enqueue([]api.UserTraffic{{UID: 4578, Download: 4321, Email: "private@example.invalid"}}); err != nil {
		t.Fatal(err)
	}
	run := func(success bool, args ...string) string {
		t.Helper()
		cmd := trafficCommand()
		cmd.SetArgs(args)
		cmd.SetIn(strings.NewReader("original\r\n"))
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		err := cmd.Execute()
		if success != (err == nil) {
			t.Fatalf("unexpected result %v for %v", err, args)
		}
		for _, secret := range []string{"private@", "original", "replacement"} {
			if strings.Contains(out.String(), secret) || err != nil && strings.Contains(err.Error(), secret) {
				t.Fatal("leaked private data")
			}
		}
		return out.String()
	}
	run(false, "--index=1", "--key-stdin")
	j.Close()
	run(false, "--index=0")
	run(false, "--index=-1")
	run(false, "--index=1")
	run(false, "--index=1", "--key-stdin", "--retry-id=unknown")
	run(false, "--index=1", "--key-stdin", "--accept-id=a", "--retry-id=b")
	summary := run(true, "--index=1", "--key-stdin")
	if !strings.Contains(summary, `"pending_users":1`) || strings.Contains(summary, "4578") || strings.Contains(summary, "4321") {
		t.Fatal("invalid summary")
	}
	if !strings.Contains(run(true, "--index=1", "--details", "--key-stdin"), `"4578":[0,4321]`) {
		t.Fatal("missing details")
	}
}
