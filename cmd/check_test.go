package cmd

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"xrayq/panel"
	"github.com/spf13/viper"
)

func TestXboardCheck(t *testing.T) {
	t.Setenv("XRAY_LOCATION_ASSET", "")
	t.Setenv("XRAY_LOCATION_CONFIG", "")
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yml")
	example := `Nodes:
  - PanelType: Xboard
    ApiConfig:
      ApiHost: https://panel.invalid
      ApiKey: do-not-print-this
      NodeID: 9
      NodeType: Vless
    ControllerConfig:
      Sniffing:
        DestOverride: [tls]
        RouteOnly: true
      PushInterval: 12
`
	for _, tc := range []struct {
		from, to string
		ok       bool
	}{
		{"PushInterval: 12", "RequireREALITY: true", true},
		{"PushInterval: 12", "RequireREALITY: true\n      EnableREALITY: true", false},
		{"[tls]", "[tls]", true}, {"[tls]", "[unsupported]", false}, {"PushInterval", "Typo", false},
		{"12", "-2", false}, {"NodeID: 9", "NodeID: 0", false}, {"do-not-print-this", "CHANGE_ME", false},
	} {
		if err := os.WriteFile(cfg, []byte(strings.ReplaceAll(example, tc.from, tc.to)), 0600); err != nil {
			t.Fatal(err)
		}
		err := checkFile(cfg, "", nil)
		if (err == nil) != tc.ok || (err != nil && strings.Contains(err.Error(), "do-not-print-this")) {
			t.Errorf("unexpected validation result for %s", tc.from)
		}
	}
}

func TestXboardRealityFallbackConfig(t *testing.T) {
	const node = `Nodes:
  - PanelType: Xboard
    ApiConfig: {ApiHost: "https://panel.invalid", ApiKey: test-key, NodeID: 1, NodeType: Vless}
    ControllerConfig:
      RequireREALITY: true
      `
	path := filepath.Join(t.TempDir(), "config.yml")
	for _, tc := range []struct {
		value string
		want  int64 // Bytes per second, or -1 to reject the configuration.
	}{
		{"", 0}, {"100", 12500}, {"64", 8000}, {"0", 0},
		{"-1", -1}, {"false", -1}, {"0.5", -1}, {`""`, -1},
		{"100kbps", -1}, {"73786976294838207", -1}, {"18446744073709551616", -1},
	} {
		field := ""
		if tc.value != "" {
			field = "RealityFallbackSpeedLimit: " + tc.value
		}
		if err := os.WriteFile(path, []byte(node+field+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var cfg panel.Config
		err := readLocalConfig(path, &cfg)
		if err == nil {
			err = validateLocalConfig(&cfg)
		}
		candidate, reloadErr := reloadCandidate(path)
		if (err != nil) != (tc.want < 0) || (reloadErr != nil) != (tc.want < 0) {
			t.Errorf("%q: check %v, reload %v", tc.value, err, reloadErr)
			continue
		}
		if tc.want >= 0 {
			limit, err := candidate.NodesConfig[0].ControllerConfig.RealityFallbackLimit()
			if err != nil || limit.BytesPerSec != uint64(tc.want) {
				t.Errorf("%q: unexpected limit %+v, %v", tc.value, limit, err)
			}
		}
	}
}

// Also verify opt-in keys in the commented examples, including nested blocks.
func TestXboardTemplateCoverage(t *testing.T) {
	data, err := os.ReadFile("../release/config/config.yml.example")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^([ ]*)# ([ ]*[A-Za-z0-9_]+:)`)
	v := viper.New()
	v.SetConfigType("yaml")
	if err := v.ReadConfig(strings.NewReader(re.ReplaceAllString(string(data), "$1$2"))); err != nil {
		t.Fatal(err)
	}
	var cfg panel.Config
	if err := v.UnmarshalExact(&cfg, decodeFallbackLimit); err != nil {
		t.Fatal(err)
	}
	limit := cfg.NodesConfig[0].ControllerConfig.RealityFallbackSpeedLimit
	if limit != 100 {
		t.Fatal("the release template must set RealityFallbackSpeedLimit to 100 Kbps")
	}
	sniffing := cfg.NodesConfig[0].ControllerConfig.Sniffing
	if sniffing == nil || !sniffing.RouteOnly || sniffing.MetadataOnly || !reflect.DeepEqual(sniffing.DestOverride, []string{"http", "tls", "quic"}) {
		t.Fatal("the release template must use route-only HTTP, TLS and QUIC sniffing")
	}
	var count int
	var walk func(reflect.Type, any, string)
	walk = func(typ reflect.Type, data any, prefix string) {
		switch typ.Kind() {
		case reflect.Pointer:
			walk(typ.Elem(), data, prefix)
		case reflect.Slice:
			if rows, ok := data.([]any); ok && len(rows) > 0 {
				walk(typ.Elem(), rows[0], prefix)
			}
		case reflect.Struct:
			obj, _ := data.(map[string]any)
			for i := 0; i < typ.NumField(); i++ {
				f := typ.Field(i)
				key := f.Tag.Get("mapstructure")
				if key == "" {
					continue
				}
				value, ok := obj[strings.ToLower(key)]
				if !ok {
					t.Errorf("undocumented key %s%s", prefix, key)
					continue
				}
				count++
				walk(f.Type, value, prefix+key+".")
			}
		}
	}
	walk(reflect.TypeOf(cfg), v.AllSettings(), "")
	if count < 80 {
		t.Fatalf("template traversal incomplete: %d", count)
	}
	t.Logf("covered %d settings", count)
}

// Name every broken rule at once. An index alone cannot be found in a long file.
func TestXboardCheckNamesUnknownOutbounds(t *testing.T) {
	dir := t.TempDir()
	out, route := filepath.Join(dir, "out.json"), filepath.Join(dir, "route.json")
	write := func(file, data string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(out, `[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}]`)
	write(route, `{"rules":[{"outboundTag":"block","port":"25"},{"outboundTag":"Direct","port":"80"},
		{"outboundTag":"Vless_0.0.0.0_443","port":"81"},{"outboundTag":"warp","port":"82"}]}`)
	err := validateRouting(out, route)
	if err == nil {
		t.Fatal("unknown outbounds accepted")
	}
	for _, s := range []string{route, `rule 2 uses "Direct"`, `rule 4 uses "warp"`, `["block" "direct"]`} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("missing %s in %v", s, err)
		}
	}
	if strings.Contains(err.Error(), "Vless_") {
		t.Error("automatic node outbound reported")
	}
	write(route, `{"rules":[{"outboundTag":"direct","port":"80"}]}`)
	if err := validateRouting(out, route); err != nil {
		t.Fatal(err)
	}
}
