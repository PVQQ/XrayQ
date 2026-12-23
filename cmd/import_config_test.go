package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"google.golang.org/protobuf/proto"
	"xrayq/panel"
	"xrayq/service/controller"
)

func TestXboardImportFallback(t *testing.T) {
	const source = `# old config
Nodes:
  - PanelType: Xboard
    ApiConfig: {NodeID: 1, ApiKey: "00123"}
  - ControllerConfig: &custom
      RealityFallbackSpeedLimit: 512
      DisableSniffing: true
  - ControllerConfig: {realityfallbackspeedlimit: 0}
  - ControllerConfig:
      <<: *custom
      DisableSniffing: false
  - ControllerConfig: &shared
      Sniffing: {DestOverride: [tls], RouteOnly: true}
  - ControllerConfig: *shared
  - ControllerConfig:
  - controllerconfig: {Sniffing: {DestOverride: [], RouteOnly: false}}
`
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "old.yml"), filepath.Join(dir, "new.yml")
	if err := os.WriteFile(src, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepareImport(src, dst, importOptions{100, "web", "off", "keep"}); err != nil {
		t.Fatal(err)
	}
	if err := prepareImport(src, src, importOptions{100, "web", "off", "keep"}); !os.IsExist(err) {
		t.Fatal("source overwrite not rejected", err)
	}
	if err := prepareImport(src, dst, importOptions{100, "web", "off", "keep"}); !os.IsExist(err) {
		t.Fatal("destination overwrite not rejected", err)
	}
	if b, err := os.ReadFile(src); err != nil || string(b) != source {
		t.Fatal("source changed", err)
	}
	if fi, err := os.Stat(dst); err != nil || fi.Mode().Perm()&0077 != 0 {
		t.Fatal("import must be private", err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || !bytes.Contains(b, []byte("# old config")) {
		t.Fatal("missing comment", err)
	}
	again, err := importDefaults(b, importOptions{100, "web", "off", "keep"})
	if err != nil || !bytes.Equal(b, again) {
		t.Fatal("repeat import changed settings", err)
	}
	var cfg panel.Config
	if err := readLocalConfig(dst, &cfg); err != nil {
		t.Fatal(err)
	}
	want := []int64{100, 512, 0, 512, 100, 100, 100, 100}
	if len(cfg.NodesConfig) != len(want) {
		t.Fatal("node count changed")
	}
	for i, n := range cfg.NodesConfig {
		if n.ControllerConfig == nil || int64(n.ControllerConfig.RealityFallbackSpeedLimit) != want[i] {
			t.Errorf("unexpected setting at node %d", i)
		}
	}
	if cfg.NodesConfig[0].ApiConfig.Key != "00123" {
		t.Fatal("unexpected API key")
	}
	if !cfg.NodesConfig[1].ControllerConfig.DisableSniffing || cfg.NodesConfig[3].ControllerConfig.DisableSniffing {
		t.Fatal("sniffing switch changed")
	}
	for _, i := range []int{4, 5} {
		s := cfg.NodesConfig[i].ControllerConfig.Sniffing
		if s == nil || !s.RouteOnly || len(s.DestOverride) != 1 || s.DestOverride[0] != "tls" {
			t.Fatal("explicit sniffing settings changed")
		}
	}
	if s := cfg.NodesConfig[7].ControllerConfig.Sniffing; s == nil || s.RouteOnly || s.DestOverride == nil || len(s.DestOverride) != 0 {
		t.Fatal("empty override list changed")
	}
}

func TestXboardImportRejectsInvalidYAML(t *testing.T) {
	for _, s := range []string{
		"Nodes: [secret", "Nodes: []", "Nodes: [null]", "Nodes: [{ControllerConfig: invalid}]",
		"Nodes: [{}]\n---\nNodes: [{}]", "Nodes: [{ControllerConfig: {}, ControllerConfig: {}}]",
		"Nodes: [ &loop {<<: *loop} ]",
	} {
		if _, err := importDefaults([]byte(s), importOptions{100, "web", "off", "keep"}); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("expected sanitized error", err)
		}
	}
}

// The written values are documentation. They must not change what a node does.
func TestXboardImportShowsEffectiveDefaults(t *testing.T) {
	const source = `Nodes:
  - PanelType: NewV2board
    ApiConfig: {NodeID: 1}
    ControllerConfig: {UpdatePeriodic: 45, RealityFallbackSpeedLimit: 0}
  - PanelType: NewV2board
    ApiConfig: {NodeID: 2}
`
	read := func(data []byte) (cfg panel.Config) {
		t.Helper()
		file := filepath.Join(t.TempDir(), "config.yml")
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := readLocalConfig(file, &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	out, err := importDefaults([]byte(source), importOptions{0, "route", "off", "keep"})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"\nGeoUpdate:\n", "Sniffing:\n", "UsePanelInterval: false # XrayQ", "RequireREALITY: false # XrayQ", "PullInterval: 0 # XrayQ"} {
		if !bytes.Contains(out, []byte(s)) {
			t.Errorf("missing %q in\n%s", s, out)
		}
	}
	if bytes.Index(out, []byte("GeoUpdate:")) > bytes.Index(out, []byte("Nodes:")) {
		t.Error("GeoUpdate hidden below the nodes")
	}
	if !bytes.Contains(out, []byte("\n\n  - PanelType:")) {
		t.Fatal("expected a blank line between nodes")
	}
	again, err := importDefaults(out, importOptions{0, "route", "off", "keep"})
	if err != nil || !bytes.Equal(out, again) {
		t.Fatal("repeated fill changed the configuration", err)
	}
	before, after := read([]byte(source)), read(out)
	was, errWas := before.GeoUpdate.Plan()
	now, errNow := after.GeoUpdate.Plan()
	if errWas != nil || errNow != nil || was != now {
		t.Fatal("Geo schedule changed", was, now)
	}
	for i, node := range after.NodesConfig {
		c, old := node.ControllerConfig, before.NodesConfig[i].ControllerConfig
		if old == nil {
			old = &controller.Config{}
		}
		if !c.Sniffing.RouteOnly || c.Sniffing.MetadataOnly || !slices.Equal(c.Sniffing.DestOverride, []string{"http", "tls", "quic"}) {
			t.Fatal("incorrect route defaults")
		}
		if !reflect.DeepEqual(c.SniffingSettings().DestOverride, old.SniffingSettings().DestOverride) {
			t.Fatal("sniffed protocols changed")
		}
		a, errA := c.SniffingSettings().Build()
		b, errB := old.SniffingSettings().Build()
		if errA != nil || errB != nil || !proto.Equal(a, b) {
			t.Fatal("sniffing changed", a, b)
		}
		if e, err := c.SniffingExclusions(); err != nil || e.Matches("example.org", net.ParseAddress("192.0.2.1")) {
			t.Fatal("empty exclusions match", err)
		}
		if c.UsePanelInterval != old.UsePanelInterval || c.PullInterval != 0 || c.PushInterval != 0 || c.RequireREALITY || c.UpdatePeriodic != old.UpdatePeriodic {
			t.Fatal("synchronization or REALITY policy changed")
		}
	}
	for _, node := range after.NodesConfig {
		if node.ControllerConfig.RealityFallbackSpeedLimit != 0 {
			t.Fatal("limit added to a node that had none")
		}
	}
}

// Every node gets asked about. Each answer reaches exactly its own group.
func TestXboardImportSniffingChoice(t *testing.T) {
	const source = `Nodes:
  - ApiConfig: {NodeID: 41, NodeType: V2ray}
  - ApiConfig: {NodeID: 42, NodeType: Vless}
    ControllerConfig: {DisableSniffing: true}
  - ApiConfig: {NodeID: 43, NodeType: Trojan}
    ControllerConfig: {Sniffing: {DestOverride: [tls]}}
  - ApiConfig: {NodeID: 44, NodeType: Vmess}
    ControllerConfig: &on
      DisableSniffing: false # keep this note
  - ApiConfig: {NodeID: 45, NodeType: Vmess}
    ControllerConfig:
      <<: *on
      Sniffing: {DestOverride: [http]}
  - ApiConfig: {NodeID: 46, NodeType: Vmess}
    ControllerConfig: {<<: *on, DisableSniffing: true}
  - ApiConfig: {NodeID: 47, NodeType: Vmess}
    ControllerConfig: &off
      DisableSniffing: true
  - ApiConfig: {NodeID: 48, NodeType: Vmess}
    ControllerConfig: {<<: *off, Sniffing: {DestOverride: [quic]}}
  - ApiConfig: {NodeID: 49, NodeType: Vmess}
    ControllerConfig: *off
  - ApiConfig: {NodeID: 50, NodeType: Vmess}
    ControllerConfig: {Sniffing: null}
  - ApiConfig: {NodeID: 51, NodeType: Vmess}
    ControllerConfig: {Sniffing: {RouteOnly: true}}
`
	web, xrayr := []string{"http", "tls"}, []string{"http", "tls", "quic", "fakedns"}
	lists := map[string][]string{"web": web, "xrayr": xrayr, "off": web}
	choices, err := sniffingChoices([]byte(source))
	want := []string{
		"unset 第 1 个节点，NodeID 41，NodeType V2ray", "disabled 第 2 个节点，NodeID 42，NodeType Vless",
		"configured 第 3 个节点，NodeID 43，NodeType Trojan，DestOverride=tls，RouteOnly=false（允许改写目标），MetadataOnly=false",
		"unset 第 4 个节点，NodeID 44，NodeType Vmess",
		"configured 第 5 个节点，NodeID 45，NodeType Vmess，DestOverride=http，RouteOnly=false（允许改写目标），MetadataOnly=false",
		"disabled 第 6 个节点，NodeID 46，NodeType Vmess", "disabled 第 7 个节点，NodeID 47，NodeType Vmess",
		"disabled 第 8 个节点，NodeID 48，NodeType Vmess", "disabled 第 9 个节点，NodeID 49，NodeType Vmess",
		"unset 第 10 个节点，NodeID 50，NodeType Vmess", "configured 第 11 个节点，NodeID 51，NodeType Vmess，DestOverride=http、tls，RouteOnly=true（仅用于路由），MetadataOnly=false",
	}
	if err != nil || !reflect.DeepEqual(choices, want) {
		t.Fatalf("%q %v", choices, err)
	}
	for _, answer := range [][3]string{
		{"web", "off", "keep"}, {"xrayr", "off", "keep"}, {"off", "off", "keep"}, {"off", "xrayr", "keep"},
		{"web", "xrayr", "keep"}, {"xrayr", "web", "off"}, {"off", "web", "xrayr"}, {"xrayr", "off", "web"}, {"off", "off", "off"},
	} {
		unset, disabled, configured := answer[0], answer[1], answer[2]
		out, err := importDefaults([]byte(source), importOptions{0, unset, disabled, configured})
		if err != nil {
			t.Fatal(answer, err)
		}
		file := filepath.Join(t.TempDir(), "config.yml")
		if err := os.WriteFile(file, out, 0600); err != nil {
			t.Fatal(err)
		}
		var cfg panel.Config
		if err := readLocalConfig(file, &cfg); err != nil {
			t.Fatal(answer, err)
		}
		type state struct {
			off       bool
			protocols []string
		}
		fresh := func(mode string) state { return state{mode == "off", lists[mode]} }
		existing := func(off bool, protocols ...string) state {
			switch configured {
			case "keep":
				return state{off, protocols}
			case "off":
				return state{true, protocols}
			}
			return fresh(configured)
		}
		kept := fresh(disabled) // Switching off keeps the list for later.
		if disabled == "off" {
			kept.protocols = []string{"quic"}
		}
		for i, want := range []state{
			fresh(unset), fresh(disabled), existing(false, "tls"), fresh(unset), existing(false, "http"), fresh(disabled),
			fresh(disabled), kept, fresh(disabled), fresh(unset), existing(false),
		} {
			c := cfg.NodesConfig[i].ControllerConfig
			if c.DisableSniffing != want.off || c.Sniffing == nil || !slices.Equal(c.Sniffing.DestOverride, want.protocols) {
				t.Errorf("%v: node %d disabled=%t sniffing=%+v", answer, i+1, c.DisableSniffing, c.Sniffing)
			}
			if _, err := c.SniffingSettings().Build(); err != nil {
				t.Error(answer, err)
			}
		}
		if !cfg.NodesConfig[10].ControllerConfig.Sniffing.RouteOnly {
			t.Error(answer, "lost RouteOnly")
		}
		left, err := sniffingChoices(out)
		if err != nil || len(left) != 11 || slices.ContainsFunc(left, func(s string) bool { return strings.HasPrefix(s, "unset ") }) {
			t.Error(answer, "answer not recorded", left, err)
		}
		if again, err := importDefaults(out, importOptions{0, "xrayr", "off", "keep"}); err != nil || !bytes.Equal(out, again) {
			t.Error(answer, "keeping changed the file", err)
		}
	}
	for _, bad := range []importOptions{{0, "all", "off", "keep"}, {0, "web", "", "keep"}, {0, "keep", "off", "keep"}, {0, "web", "off", ""}} {
		if _, err := importDefaults([]byte(source), bad); err == nil {
			t.Error("unknown mode accepted", bad)
		}
	}
}

// Comments, anchors and merges of a real file survive, and nobody else's
// settings change along with a node.
func TestXboardImportKeepsFile(t *testing.T) {
	const source = `# header

# above Log
Log: {Level: warning} # beside
Nodes:
  - ApiConfig: {NodeID: 1}
    ControllerConfig: &a
      DisableSniffing: &yes true # why
      EnableProxyProtocol: *yes
      Sniffing: &s {DestOverride: &l [tls], RouteOnly: true}
  - ApiConfig: {NodeID: 2}
    ControllerConfig: &b
      RealityFallbackSpeedLimit: 7
      PullInterval: 30
      Sniffing: {<<: *s, DestOverride: *l, MetadataOnly: true}
  - ApiConfig: {NodeID: 3}
    ControllerConfig: &c {UpdatePeriodic: 10}
  - ApiConfig: {NodeID: 4}
    ControllerConfig:
      <<: [*c, *b]
  - ApiConfig: {NodeID: 5}
    ControllerConfig:
      Sniffing: *s
  # - ApiConfig: {NodeID: 6}
  #   ControllerConfig: {}

# footer
`
	for _, options := range []importOptions{{100, "web", "off", "keep"}, {100, "web", "xrayr", "keep"}, {100, "xrayr", "off", "web"}, {100, "off", "web", "off"}} {
		out, err := importDefaults([]byte(source), options)
		if err != nil {
			t.Fatal(options, err)
		}
		for _, s := range []string{"# header", "# above Log", "# beside", "# why", "# - ApiConfig: {NodeID: 6}", "#   ControllerConfig: {}", "# footer"} {
			if !bytes.Contains(out, []byte(s)) {
				t.Errorf("%v: lost comment %q in\n%s", options, s, out)
			}
		}
		file := filepath.Join(t.TempDir(), "config.yml")
		if err := os.WriteFile(file, out, 0600); err != nil {
			t.Fatal(err)
		}
		var cfg panel.Config
		if err := readLocalConfig(file, &cfg); err != nil {
			t.Fatalf("%v: %v\n%s", options, err, out)
		}
		var c []*controller.Config
		for _, n := range cfg.NodesConfig {
			c = append(c, n.ControllerConfig)
		}
		if !c[0].EnableProxyProtocol || !c[0].Sniffing.RouteOnly || !c[1].Sniffing.RouteOnly || !c[1].Sniffing.MetadataOnly || !c[4].Sniffing.RouteOnly {
			t.Errorf("%v: unrelated setting changed\n%s", options, out)
		}
		if c[3].RealityFallbackSpeedLimit != 7 || c[3].PullInterval != 30 || c[3].UpdatePeriodic != 10 || c[2].RealityFallbackSpeedLimit != 100 {
			t.Errorf("%v: merged settings hidden\n%s", options, out)
		}
		if options.configured == "keep" {
			for _, i := range []int{1, 3, 4} {
				if c[i].DisableSniffing || !slices.Equal(c[i].Sniffing.DestOverride, []string{"tls"}) {
					t.Errorf("%v: node %d changed\n%s", options, i+1, out)
				}
			}
		}
		if again, err := importDefaults(out, importOptions{100, "xrayr", "off", "keep"}); options.disabled == "off" && (err != nil || !bytes.Equal(out, again)) {
			t.Errorf("%v: not stable %v", options, err)
		}
	}
}

// Shared sections with their own comments, in block and flow style.
func TestXboardImportCommentedAliases(t *testing.T) {
	for _, source := range []string{
		"Nodes:\n  - ControllerConfig:\n      Sniffing: &s {DestOverride: [tls]}\n  - ControllerConfig:\n      Sniffing: *s # same as above\n",
		"Nodes:\n  - ControllerConfig:\n      Sniffing: &s {DestOverride: [tls]} # shared\n  - ControllerConfig:\n      Sniffing: *s\n",
		"Nodes:\n  - ControllerConfig:\n      Sniffing: &s\n        DestOverride: # note\n          - tls # why\n  - ControllerConfig:\n      Sniffing: {<<: *s, RouteOnly: true} # mine\n",
	} {
		for _, mode := range []string{"keep", "web", "xrayr", "off"} {
			out, err := importDefaults([]byte(source), importOptions{100, "web", "off", mode})
			if err != nil {
				t.Fatal(mode, err)
			}
			file := filepath.Join(t.TempDir(), "config.yml")
			if err := os.WriteFile(file, out, 0600); err != nil {
				t.Fatal(err)
			}
			var cfg panel.Config
			if err := readLocalConfig(file, &cfg); err != nil {
				t.Fatalf("%s: %v\n%s", mode, err, out)
			}
			want := map[string][]string{"keep": {"tls"}, "off": {"tls"}, "web": {"http", "tls"}, "xrayr": {"http", "tls", "quic", "fakedns"}}[mode]
			for i, n := range cfg.NodesConfig {
				if c := n.ControllerConfig; c.DisableSniffing != (mode == "off") || !slices.Equal(c.Sniffing.DestOverride, want) {
					t.Errorf("%s: node %d\n%s", mode, i+1, out)
				}
			}
		}
	}
}

func TestLocalRealityNodes(t *testing.T) {
	got, err := localRealityNodes([]byte(`Nodes:
  - {PanelType: Xboard, ControllerConfig: {EnableREALITY: true}}
  - ControllerConfig: {EnableREALITY: true, DisableLocalREALITYConfig: true}
  - ControllerConfig: {EnableREALITY: false} # EnableREALITY: true
  - "ControllerConfig": &r {"enablereality": "true", DisableLocalREALITYConfig: false}
    PanelType: Xboard
  - ControllerConfig: {<<: *r, DisableLocalREALITYConfig: true}
  - ControllerConfig: {<<: *r}
  - {}
`))
	if err != nil || !slices.Equal(got, []string{"1", "4", "6"}) {
		t.Fatal(got, err)
	}
}

// The switch belongs directly above the section, and existing lines stay put.
func TestXboardImportSniffingOrder(t *testing.T) {
	const source = `Nodes:
  - ControllerConfig:
      ListenIP: 0.0.0.0
      DisableSniffing: true # mine
      UpdatePeriodic: 60
  - ControllerConfig: {UpdatePeriodic: 61}
  - ControllerConfig:
      Sniffing: {DestOverride: [tls]}
      UpdatePeriodic: 62
  - ControllerConfig:
      Sniffing: {DestOverride: [tls]}
      UpdatePeriodic: 63
      DisableSniffing: false
  - ControllerConfig: &base
      DisableSniffing: true
      UpdatePeriodic: 64
  - ControllerConfig:
      <<: *base
      UpdatePeriodic: 65
`
	for _, options := range []importOptions{{100, "web", "off", "keep"}, {100, "off", "web", "off"}} {
		out, err := importDefaults([]byte(source), options)
		if err != nil {
			t.Fatal(err)
		}
		_, _, nodes, err := importParse(out)
		if err != nil {
			t.Fatal(err)
		}
		for i, item := range nodes.Content {
			c := importField(item, "ControllerConfig")
			s, d, u := importIndex(c, "Sniffing"), importIndex(c, "DisableSniffing"), importIndex(c, "UpdatePeriodic")
			switch {
			case i == 2 && options.configured == "keep":
				if d >= 0 || s > u {
					t.Errorf("node 3 changed\n%s", out)
				}
			case i == 3:
				if !(s < u && u < d) {
					t.Errorf("node 4 moved existing lines\n%s", out)
				}
			case i == 5 && s < 0: // still inherits both
			case d < 0 || d+2 != s:
				t.Errorf("%v: node %d keeps them apart\n%s", options, i+1, out)
			}
			if i == 0 && !(importIndex(c, "ListenIP") < d && s < u) {
				t.Errorf("section not at the existing switch\n%s", out)
			}
		}
		if !bytes.Contains(out, []byte("# mine")) {
			t.Error("lost comment")
		}
		if again, err := importDefaults(out, importOptions{100, "web", "off", "keep"}); options.disabled == "off" && (err != nil || !bytes.Equal(out, again)) {
			t.Error("not stable", err)
		}
	}
}

func TestXboardSniffingSummaryFlags(t *testing.T) {
	got, err := sniffingChoices([]byte(`Nodes:
  - ControllerConfig:
      Sniffing: &s {DestOverride: [http, tls, quic], RouteOnly: true}
  - ControllerConfig:
      Sniffing: {<<: *s, DestOverride: [fakedns], MetadataOnly: true}
  - ControllerConfig:
      Sniffing: {<<: *s, DestOverride: [], RouteOnly: false}
`))
	want := []string{
		"configured 第 1 个节点，DestOverride=http、tls、quic，RouteOnly=true（仅用于路由），MetadataOnly=false",
		"configured 第 2 个节点，DestOverride=fakedns，RouteOnly=true（仅用于路由，FakeDNS 命中时还原目标），MetadataOnly=true",
		"configured 第 3 个节点，DestOverride=[]，RouteOnly=false（无目标覆盖协议），MetadataOnly=false",
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected summaries: %v, %v", got, err)
	}
}

func TestXboardRouteAndOverrideChoices(t *testing.T) {
	input := []byte(`Nodes:
  - ControllerConfig: {}
  - ControllerConfig: {DisableSniffing: true}
  - ControllerConfig:
      Sniffing: {DestOverride: [fakedns], MetadataOnly: true, RouteOnly: true, DomainsExcluded: [example.org]}
`)
	for _, mode := range []string{"override", "route", "override"} {
		out, err := importDefaults(input, importOptions{0, mode, mode, mode})
		if err != nil {
			t.Fatal(err)
		}
		_, _, nodes, err := importParse(out)
		if err != nil {
			t.Fatal(err)
		}
		for i, item := range nodes.Content {
			c := importField(item, "ControllerConfig")
			s := sniffingSection(c)
			if s == nil || sniffingOff(c) || !slices.Equal(sniffingProtocols(s), []string{"http", "tls", "quic"}) ||
				importBool(s, "MetadataOnly") || importBool(s, "RouteOnly") != (mode == "route") {
				t.Fatalf("node %d failed to switch to %s", i, mode)
			}
		}
		if !bytes.Contains(out, []byte("example.org")) {
			t.Fatal("lost domain exclusions")
		}
		input = out
	}
}
