package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"xrayq/panel"
)

func TestXboardMultiFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yml")
	side := filepath.Join(dir, multiFile)
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(file, "Nodes:\n  - PanelType: Xboard\n    ApiConfig: {NodeType: Vless, NodeID: 113}\n  - PanelType: Xboard\n    ApiConfig: {NodeType: Vless, NodeID: 198}\n")
	var cfg panel.Config
	if err := readLocalConfig(file, &cfg); err != nil {
		t.Fatal(err)
	}
	write(side, "113: [A.example.com, a.example.com, b.example.com]\n")
	cfg = panel.Config{}
	if err := readLocalConfig(file, &cfg); err != nil {
		t.Fatal(err)
	}
	c := cfg.NodesConfig[0].ControllerConfig
	if !c.RequireREALITY || len(c.AdditionalRealityTargets) != 2 || c.AdditionalRealityTargets[0].Dest != "a.example.com:443" || cfg.NodesConfig[1].ControllerConfig != nil {
		t.Fatal("incorrect parent selection or target")
	}
	for _, bad := range []string{"1: [a.test]", "113: [127.0.0.1]", "113: [a.test:443]", "113: [null]", "113: []", "113: [a.test]\n113: [b.test]", "113: [a.test]\n---\n{}", "113: ['*.test']", "113: {"} {
		write(side, bad)
		if readLocalConfig(file, new(panel.Config)) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	write(side, "113: [a.test]")
	cfg.NodesConfig = append(cfg.NodesConfig, cfg.NodesConfig[0])
	if loadMulti(file, &cfg) == nil {
		t.Fatal("ambiguous ID")
	}
}
