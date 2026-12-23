package cmd

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/infra/conf"
	"xrayq/api"
	"xrayq/common/compat"
	"xrayq/panel"
	"xrayq/service/controller"
)

func init() {
	var assets string
	var sources bool
	check := &cobra.Command{
		Use: "check", Short: "Validate local node settings, JSON files and routing without starting services",
		Args: cobra.NoArgs, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			file := cfgFile
			if file == "" {
				file = "config.yml"
			}
			var report io.Writer
			if sources {
				report = cmd.OutOrStdout()
			}
			if err := checkFile(file, assets, report); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "OK: local configuration checked. Panel, remote node settings and port availability were not tested.")
			return nil
		},
	}
	check.AddCommand(newCertsCommand())
	check.Flags().StringVar(&assets, "assets", "", "Validate a staged GeoIP/GeoSite pair with the local routes")
	check.Flags().BoolVar(&sources, "sources", false, "Check configured source IPs against local interfaces and show the next rotation")
	rootCmd.AddCommand(check)
	check.AddCommand(newGeodataCommand())
}

func checkFile(file, assets string, report io.Writer) (err error) {
	// Never return full core errors, YAML lines or panel/user credentials.
	defer func() {
		if recover() != nil {
			err = errors.New("configuration rejected by core")
		}
	}()
	var cfg panel.Config
	if err := readLocalConfig(file, &cfg); err != nil {
		return err
	}
	// The dotted environment name takes precedence over XRAY_LOCATION_ASSET.
	// An explicit --assets must check the staged pair, even with that override.
	if assets != "" {
		if value, ok := os.LookupEnv(platform.AssetLocation); ok {
			if err := os.Unsetenv(platform.AssetLocation); err != nil {
				return err
			}
			defer os.Setenv(platform.AssetLocation, value)
		}
	}
	if err := checkConfigFiles(file, assets, cfg); err != nil || report == nil {
		return err
	}
	// Interface inspection is an opt-in CLI diagnostic. Keep it out of
	// ordinary preflight, including any checks run by a running service.
	out, policies, err := compat.LoadOutbounds(cfg.OutboundConfigPath)
	if err != nil {
		return err
	}
	return checkSources(report, policies.SourcePlans(out, time.Now()), net.InterfaceAddrs)
}

func checkConfigFiles(file, assets string, cfg panel.Config) (err error) {
	dir := filepath.Dir(file)
	if assets != "" {
		dir = assets
	}
	if err = os.Setenv("XRAY_LOCATION_ASSET", dir); err != nil {
		return err
	}
	if err = os.Setenv("XRAY_LOCATION_CONFIG", filepath.Dir(file)); err != nil {
		return err
	}
	if assets != "" {
		for _, name := range []string{"geoip.dat", "geosite.dat"} {
			info, e := os.Lstat(filepath.Join(dir, name))
			if e != nil || !info.Mode().IsRegular() || info.Size() == 0 {
				return fmt.Errorf("missing or invalid %s", name)
			}
		}
		var probe conf.RouterConfig
		if json.Unmarshal([]byte(`{"rules":[{"ip":["geoip:cn"],"outboundTag":"check"},{"domain":["geosite:google"],"outboundTag":"check"}]}`), &probe) != nil {
			return errors.New("invalid rule probe")
		}
		if _, e := probe.Build(); e != nil {
			return errors.New("cannot load GeoIP/GeoSite reference categories")
		}
	}
	return validateLocalConfig(&cfg)
}

// Shared by the CLI and the watcher. Only the CLI may change the core's
// process-wide configuration and asset directories.
func validateLocalConfig(cfg *panel.Config) error {
	if _, err := cfg.GeoUpdate.Plan(); err != nil {
		return err
	}
	if len(cfg.NodesConfig) == 0 {
		return errors.New("Nodes cannot be empty")
	}
	for i, node := range cfg.NodesConfig {
		if err := checkNode(node); err != nil {
			return fmt.Errorf("Nodes[%d]: %w", i, err)
		}
	}
	var dns conf.DNSConfig
	if err := compat.ReadJSON(cfg.DnsConfigPath, &dns); err != nil {
		return err
	}
	if _, e := dns.Build(); e != nil {
		return errors.New("invalid DNS settings")
	}
	in, _, err := compat.LoadInbounds(cfg.InboundConfigPath)
	if err != nil {
		return err
	}
	for i := range in {
		if _, e := in[i].Build(); e != nil {
			return fmt.Errorf("invalid inbound %d", i)
		}
	}
	return validateRouting(cfg.OutboundConfigPath, cfg.RouteConfigPath)
}

// Automatically created outbound tags end with the listen IP and panel port.
var nodeOutboundTag = regexp.MustCompile(`^(Vless|Vmess|V2ray|Trojan|Shadowsocks|Shadowsocks-Plugin)_.+_[0-9]+$`)

func validateRouting(outboundPath, routePath string) error {
	out, _, err := compat.LoadOutbounds(outboundPath)
	if err != nil {
		return err
	}
	tags := map[string]bool{}
	for i := range out {
		if _, e := out[i].Build(); e != nil {
			return fmt.Errorf("invalid outbound %d", i)
		}
		if tag := out[i].Tag; tag != "" {
			tags[tag] = true
		}
	}
	var route conf.RouterConfig
	var raw struct {
		Rules []struct{ OutboundTag string }
	}
	if err := compat.ReadJSON(routePath, &route, &raw); err != nil {
		return err
	}
	if _, e := route.Build(); e != nil {
		return errors.New("invalid routes or missing geodata categories")
	}
	var unknown []string
	for i, r := range raw.Rules {
		if tag := r.OutboundTag; tag != "" && !tags[tag] && !nodeOutboundTag.MatchString(tag) {
			unknown = append(unknown, fmt.Sprintf("rule %d uses %q", i+1, tag))
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("unknown outboundTag in %s: %s. Tags in the outbound file: %q",
			routePath, strings.Join(unknown, ", "), slices.Sorted(maps.Keys(tags)))
	}
	return nil
}

func readLocalConfig(file string, cfg *panel.Config) error {
	v := viper.New()
	v.SetConfigFile(file)
	if v.ReadInConfig() != nil {
		return fmt.Errorf("cannot read or parse %s", file)
	}
	if v.UnmarshalExact(cfg, decodeFallbackLimit) != nil {
		return errors.New("invalid configuration field or type, compare with config.yml.example")
	}
	return loadMulti(file, cfg)
}

func checkNode(node *panel.NodesConfig) error {
	a, err := node.ResolvedAPIConfig()
	if err != nil {
		return err
	}
	switch node.PanelType {
	case "Xboard", "NewV2board", "V2board":
		switch a.NodeType {
		case "Vless", "Vmess", "V2ray", "Shadowsocks", "Trojan":
		default:
			return errors.New("unsupported NodeType")
		}
	case "SSpanel", "PMpanel", "Proxypanel", "V2RaySocks", "GoV2Panel", "BunPanel":
	default:
		return errors.New("unknown PanelType")
	}
	u, e := url.Parse(a.APIHost)
	if e != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("invalid ApiHost")
	}
	if a.NodeID <= 0 || strings.TrimSpace(a.Key) == "" || a.Key == "CHANGE_ME" || u.Hostname() == "panel.example.com" {
		return errors.New("set ApiHost, ApiKey and NodeID before starting")
	}
	if a.Timeout < 0 || a.SpeedLimit < 0 || a.DeviceLimit < 0 {
		return errors.New("invalid Timeout, SpeedLimit or DeviceLimit")
	}
	if a.RuleListPath != "" {
		b, e := os.ReadFile(a.RuleListPath)
		if e != nil {
			return errors.New("cannot read RuleListPath")
		}
		for i, line := range strings.Split(string(b), "\n") {
			if _, e := regexp.Compile(line); e != nil {
				return fmt.Errorf("invalid RuleListPath expression at line %d", i+1)
			}
		}
	}
	c := node.ControllerConfig
	if c == nil {
		c = &controller.Config{}
	}
	if err := c.CheckTargets(); err != nil {
		return err
	}
	if c.RequireREALITY && (a.NodeType != "Vless" || (c.EnableREALITY && !c.DisableLocalREALITYConfig)) {
		return errors.New("RequireREALITY needs NodeType Vless and no local REALITY override")
	}
	if err := c.ValidateIntervals(); err != nil {
		return err
	}
	if _, err := c.RealityFallbackLimit(); err != nil {
		return err
	}
	if c.ListenIP != "" && net.ParseIP(c.ListenIP) == nil {
		return errors.New("invalid ListenIP")
	}
	if c.DeviceOnlineMinTraffic < 0 {
		return errors.New("invalid DeviceOnlineMinTraffic")
	}
	if _, e := c.SniffingExclusions(); e != nil {
		return errors.New("invalid sniffing exclusions")
	}
	if _, e := c.SniffingSettings().Build(); e != nil {
		return errors.New("invalid Sniffing protocol, domain or IP")
	}
	if c.EnableDNS && c.DNSType != "" {
		if _, e := (&conf.SocketConfig{DomainStrategy: c.DNSType}).Build(); e != nil {
			return errors.New("invalid DNSType")
		}
	}
	if c.SendIP != "" {
		if _, e := controller.OutboundBuilder(c, &api.NodeInfo{NodeType: a.NodeType}, "check"); e != nil {
			return errors.New("invalid outbound settings, check SendIP")
		}
	}
	if c.EnableREALITY && !c.DisableLocalREALITYConfig {
		r := c.REALITYConfigs
		if r == nil || r.Dest == "" || len(r.ServerNames) == 0 {
			return errors.New("incomplete local REALITY settings")
		}
		if r.PrivateKey != "" && len(r.ShortIds) > 0 {
			target, _ := json.Marshal(r.Dest)
			check := conf.REALITYConfig{Target: target, ServerNames: r.ServerNames, PrivateKey: r.PrivateKey, ShortIds: r.ShortIds, Xver: r.ProxyProtocolVer, MinClientVer: r.MinClientVer, MaxClientVer: r.MaxClientVer, MaxTimeDiff: r.MaxTimeDiff}
			if _, e := check.Build(); e != nil {
				return errors.New("invalid local REALITY settings")
			}
		}
	}
	if c.EnableFallback && len(c.FallBackConfigs) == 0 {
		return errors.New("missing FallBackConfigs")
	}
	if cert := c.CertConfig; cert != nil {
		switch cert.CertMode {
		case "none":
		case "file":
			if _, e := tls.LoadX509KeyPair(cert.CertFile, cert.KeyFile); e != nil {
				return errors.New("certificate and private key missing or mismatched")
			}
		case "http", "dns", "tls":
			if cert.CertDomain == "" || cert.Email == "" || (cert.CertMode == "dns" && cert.Provider == "") {
				return errors.New("incomplete ACME settings")
			}
		default:
			return errors.New("unknown CertMode")
		}
	}
	return nil
}
