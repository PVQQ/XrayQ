package panel

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xrayq/api"
	"xrayq/api/newV2board"
)

func TestXboardAPIKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	for _, kind := range []string{"Xboard", "NewV2board", "V2board"} {
		t.Run(kind, func(t *testing.T) {
			const token = "fixture+with%reserved&chars"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				want := "/api/v1/server/UniProxy/config"
				if kind == "Xboard" {
					want = "/api/v2/server/config"
				}
				if r.URL.Path != want || r.URL.Query().Get("token") != token {
					t.Error("wrong endpoint or token")
				}
				fmt.Fprint(w, `{"server_port":443,"protocol":"vless","network":"tcp"}`)
			}))
			defer srv.Close()
			node := NodesConfig{PanelType: kind, ApiConfig: &api.Config{APIHost: srv.URL, NodeID: 1, NodeType: "Vless", KeyFile: path}}
			for _, end := range []string{"", "\n", "\r\n"} {
				if err := os.WriteFile(path, []byte(token+end), 0600); err != nil {
					t.Fatal(err)
				}
				cfg, err := node.ResolvedAPIConfig()
				if err != nil || cfg.KeyFile != "" || node.ApiConfig.Key != "" || node.ApiConfig.KeyFile != path {
					t.Fatal("lost file reference or failed to resolve key")
				}
				makeClient := newV2board.New
				if kind == "Xboard" {
					makeClient = newV2board.NewXboard
				}
				if _, err := makeClient(cfg).GetNodeInfo(); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(path, []byte("rotated"), 0600); err != nil {
				t.Fatal(err)
			}
			if cfg, err := node.ResolvedAPIConfig(); err != nil || cfg.Key != "rotated" {
				t.Fatal("old key persisted")
			}
		})
	}
}

func TestXboardAPIKeyFileErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "private-path")
	node := NodesConfig{PanelType: "Xboard", ApiConfig: &api.Config{APIHost: "https://panel.invalid", KeyFile: path}}
	reject := func() {
		t.Helper()
		if cfg, err := node.ResolvedAPIConfig(); cfg != nil || err == nil || strings.Contains(err.Error(), "private") {
			t.Fatal("accepted invalid setting or leaked key material")
		}
	}
	reject()
	for _, data := range []string{"", "CHANGE_ME\n", "private\nvalue", "private\n\n", " private", "private\t", "private\r", "private\x00", "private\xff", strings.Repeat("x", 4097)} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		reject()
	}
	if err := os.WriteFile(path, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	node.ApiConfig.Key = "private-inline"
	reject()
	node.ApiConfig.Key = ""
	for _, host := range []string{"http://panel.invalid", "https://user:private@panel.invalid", "https://panel.invalid?token=private"} {
		node.ApiConfig.APIHost = host
		reject()
	}
	node.ApiConfig.APIHost = "https://panel.invalid"
	node.PanelType = "SSpanel"
	reject()
	node.PanelType = "Xboard"
	node.ApiConfig.KeyFile = dir
	reject()
	node.ApiConfig.KeyFile = "relative"
	reject()
	node.ApiConfig.KeyFile = ""
	node.ApiConfig.Key = "legacy"
	if cfg, err := node.ResolvedAPIConfig(); err != nil || cfg.Key != "legacy" {
		t.Fatal("inline key changed")
	}
}

func TestXboardAPIKeyProjectedVolume(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "version1"), []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "mounted")
	if err := os.Symlink("version1", link); err != nil {
		t.Skip("symlinks unavailable")
	}
	if key, err := readAPIKey(link); err != nil || key != "first" {
		t.Fatal("mounted secret not read")
	}
}
