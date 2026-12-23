// Package controller Package generate the InboundConfig used by add inbound
package controller

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"xrayq/internal/targetmux"

	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	C "github.com/sagernet/sing/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"

	"xrayq/api"
	"xrayq/common/compat"
	"xrayq/common/mylego"
)

// SniffingSettings keeps the original destination for unconfigured nodes.
// An explicitly empty list keeps protocol detection but overrides no domains.
func (c *Config) SniffingSettings() *conf.SniffingConfig {
	s := &conf.SniffingConfig{Enabled: !c.DisableSniffing}
	if !s.Enabled {
		return s
	}
	if c.Sniffing == nil {
		s.DestOverride = &conf.StringList{"http", "tls", "quic"}
		s.RouteOnly = true
		return s
	}
	// Preserve the previous meaning of partial, explicit configurations.
	s.DestOverride = &conf.StringList{"http", "tls"}
	if v := c.Sniffing; v != nil {
		if v.DestOverride != nil {
			protocols := conf.StringList(v.DestOverride)
			s.DestOverride = &protocols
		}
		s.RouteOnly = v.RouteOnly
		s.MetadataOnly = v.MetadataOnly
		domains := conf.StringList(v.DomainsExcluded)
		s.DomainsExcluded = &domains
	}
	return s
}

// SniffingExclusions is also used by the offline check command.
func (c *Config) SniffingExclusions() (*compat.Exclusions, error) {
	if c.DisableSniffing || c.Sniffing == nil {
		return nil, nil
	}
	return compat.NewExclusions(c.Sniffing.DomainsExcluded, c.Sniffing.IPsExcluded)
}

// InboundBuilder build Inbound config for different protocol
func (c *Config) targetsFor(node *api.NodeInfo) ([]targetmux.Target, error) {
	if err := c.CheckTargets(); err != nil {
		return nil, err
	}
	r := node.REALITYConfig
	if node.NodeType != "Vless" || !node.EnableREALITY || r == nil || len(r.ServerNames) != 1 || r.ProxyProtocolVer != 0 {
		return nil, fmt.Errorf("multi-target requires one panel Vless REALITY server name and xver=0")
	}
	entries := append([]targetmux.Target{{ServerName: r.ServerNames[0], Dest: r.Dest}}, c.AdditionalRealityTargets...)
	if _, err := targetmux.Table(entries); err != nil {
		return nil, err
	}
	return entries, nil
}

// Validate before replacing the current listener. No sockets are opened here.
func InboundBuilder(config *Config, nodeInfo *api.NodeInfo, tag string) (*core.InboundHandlerConfig, error) {
	if len(config.AdditionalRealityTargets) > 0 {
		if _, err := config.targetsFor(nodeInfo); err != nil {
			return nil, err
		}
	}
	return buildInbound(config, nodeInfo, tag)
}

func buildInbound(config *Config, nodeInfo *api.NodeInfo, tag string) (*core.InboundHandlerConfig, error) {
	// Enforce the panel's security mode before installing or replacing a listener.
	// A local override must never mask an accidental TLS downgrade in Xboard.
	if config.RequireREALITY && (!nodeInfo.EnableREALITY || nodeInfo.NodeType != "Vless" ||
		(config.EnableREALITY && !config.DisableLocalREALITYConfig)) {
		return nil, fmt.Errorf("RequireREALITY needs a Vless node with panel REALITY (tls=2) and no local override")
	}
	inboundDetourConfig := &conf.InboundDetourConfig{}
	// Build Listen IP address
	if nodeInfo.NodeType == "Shadowsocks-Plugin" {
		// Shdowsocks listen in 127.0.0.1 for safety
		inboundDetourConfig.ListenOn = &conf.Address{Address: net.ParseAddress("127.0.0.1")}
	} else if config.ListenIP != "" {
		ipAddress := net.ParseAddress(config.ListenIP)
		inboundDetourConfig.ListenOn = &conf.Address{Address: ipAddress}
	}

	// Build Port
	portList := &conf.PortList{
		Range: []conf.PortRange{{From: nodeInfo.Port, To: nodeInfo.Port}},
	}
	inboundDetourConfig.PortList = portList
	// Build Tag
	inboundDetourConfig.Tag = tag
	if _, err := config.SniffingExclusions(); err != nil {
		return nil, fmt.Errorf("invalid sniffing exclusions: %w", err)
	}
	inboundDetourConfig.SniffingConfig = config.SniffingSettings()

	var (
		protocol      string
		streamSetting *conf.StreamConfig
		setting       json.RawMessage
	)

	var proxySetting any
	// Build Protocol and Protocol setting
	switch nodeInfo.NodeType {
	case "V2ray", "Vmess", "Vless":
		if (nodeInfo.NodeType == "V2ray" && nodeInfo.EnableVless) || nodeInfo.NodeType == "Vless" {
			protocol = "vless"
			decryption := nodeInfo.Decryption
			if decryption == "" {
				decryption = "none"
			}
			vless := &conf.VLessInboundConfig{Decryption: decryption, Flow: nodeInfo.VlessFlow}
			if config.EnableFallback {
				if decryption != "none" {
					return nil, fmt.Errorf("VLESS decryption and fallback are mutually exclusive")
				}
				fallbacks, err := buildVlessFallbacks(config.FallBackConfigs)
				if err != nil {
					return nil, err
				}
				vless.Fallbacks = fallbacks
			}
			proxySetting = vless
		} else {
			protocol = "vmess"
			proxySetting = &conf.VMessInboundConfig{}
		}
	case "Trojan":
		protocol = "trojan"
		// Enable fallback
		if config.EnableFallback {
			fallbackConfigs, err := buildTrojanFallbacks(config.FallBackConfigs)
			if err == nil {
				proxySetting = &conf.TrojanServerConfig{
					Fallbacks: fallbackConfigs,
				}
			} else {
				return nil, err
			}
		} else {
			proxySetting = &conf.TrojanServerConfig{}
		}
	case "Shadowsocks", "Shadowsocks-Plugin":
		protocol = "shadowsocks"
		cipher := strings.ToLower(nodeInfo.CypherMethod)

		proxySetting = &conf.ShadowsocksServerConfig{
			Cipher:   cipher,
			Password: nodeInfo.ServerKey, // shadowsocks2022 shareKey
		}

		proxySetting, _ := proxySetting.(*conf.ShadowsocksServerConfig)
		// shadowsocks must have a random password
		// shadowsocks2022's password == user PSK, thus should a length of string >= 32 and base64 encoder
		b := make([]byte, 32)
		rand.Read(b)
		randPasswd := hex.EncodeToString(b)
		if C.Contains(shadowaead_2022.List, cipher) {
			proxySetting.Users = append(proxySetting.Users, &conf.ShadowsocksUserConfig{
				Password: base64.StdEncoding.EncodeToString(b),
			})
		} else {
			proxySetting.Password = randPasswd
		}

		proxySetting.NetworkList = &conf.NetworkList{"tcp", "udp"}
	case "dokodemo-door":
		protocol = "dokodemo-door"
		proxySetting = struct {
			Host        string   `json:"address"`
			NetworkList []string `json:"network"`
		}{
			Host:        "v1.mux.cool",
			NetworkList: []string{"tcp", "udp"},
		}
	default:
		return nil, fmt.Errorf("unsupported node type: %s, Only support: V2ray, Trojan, Shadowsocks, and Shadowsocks-Plugin", nodeInfo.NodeType)
	}

	setting, err := json.Marshal(proxySetting)
	if err != nil {
		return nil, fmt.Errorf("marshal proxy %s config failed: %s", nodeInfo.NodeType, err)
	}
	inboundDetourConfig.Protocol = protocol
	inboundDetourConfig.Settings = &setting

	// Build streamSettings
	streamSetting = new(conf.StreamConfig)
	transportProtocol := conf.TransportProtocol(nodeInfo.TransportProtocol)
	networkType, err := transportProtocol.Build()
	if err != nil {
		return nil, fmt.Errorf("convert TransportProtocol failed: %s", err)
	}

	switch networkType {
	case "tcp":
		tcpSetting := &conf.TCPConfig{
			AcceptProxyProtocol: config.EnableProxyProtocol,
			HeaderConfig:        nodeInfo.Header,
		}
		streamSetting.TCPSettings = tcpSetting
	case "websocket":
		wsSettings := &conf.WebSocketConfig{
			AcceptProxyProtocol: config.EnableProxyProtocol,
			Host:                nodeInfo.Host,
			Path:                nodeInfo.Path,
		}
		streamSetting.WSSettings = wsSettings
	case "grpc":
		grpcSettings := &conf.GRPCConfig{
			ServiceName: nodeInfo.ServiceName,
			Authority:   nodeInfo.Authority,
		}
		streamSetting.GRPCSettings = grpcSettings
	case "httpupgrade":
		httpupgradeSettings := &conf.HttpUpgradeConfig{
			Headers:             nodeInfo.Headers,
			Path:                nodeInfo.Path,
			Host:                nodeInfo.Host,
			AcceptProxyProtocol: nodeInfo.AcceptProxyProtocol,
		}
		streamSetting.HTTPUPGRADESettings = httpupgradeSettings
	case "splithttp", "xhttp":
		if err := compat.CheckTLS(nodeInfo.XHTTPExtra); err != nil {
			return nil, err
		}
		splithttpSetting := &conf.SplitHTTPConfig{
			Mode:  nodeInfo.XHTTPMode,
			Extra: nodeInfo.XHTTPExtra,
			Path:  nodeInfo.Path,
			Host:  nodeInfo.Host,
		}
		streamSetting.SplitHTTPSettings = splithttpSetting
	}
	streamSetting.Network = &transportProtocol

	// Build TLS and REALITY settings
	if useREALITY(config, nodeInfo) {
		settings, err := realitySettings(config, nodeInfo)
		if err != nil {
			return nil, err
		}
		streamSetting.Security = "reality"
		streamSetting.REALITYSettings = settings
	} else if nodeInfo.EnableTLS && config.CertConfig == nil {
		return nil, fmt.Errorf("TLS node requires CertConfig (set CertMode to none only for external TLS termination)")
	} else if nodeInfo.EnableTLS && config.CertConfig.CertMode != "none" {
		streamSetting.Security = "tls"
		certFile, keyFile, err := getCertFile(config.CertConfig)
		if err != nil {
			return nil, err
		}
		tlsSettings := &conf.TLSConfig{
			RejectUnknownSNI: config.CertConfig.RejectUnknownSni,
		}
		tlsSettings.Certs = append(tlsSettings.Certs, &conf.TLSCertConfig{CertFile: certFile, KeyFile: keyFile, OcspStapling: 3600})
		streamSetting.TLSSettings = tlsSettings
	}

	// Support ProxyProtocol for any transport protocol
	if networkType != "tcp" && networkType != "ws" && config.EnableProxyProtocol {
		sockoptConfig := &conf.SocketConfig{
			AcceptProxyProtocol: config.EnableProxyProtocol,
		}
		streamSetting.SocketSettings = sockoptConfig
	}
	inboundDetourConfig.StreamSetting = streamSetting

	built, err := inboundDetourConfig.Build()
	// Core configuration errors may contain a full decryption string or private key.
	if err != nil && (streamSetting.Security == "reality" || (nodeInfo.Decryption != "" && nodeInfo.Decryption != "none")) {
		return nil, fmt.Errorf("invalid protected inbound configuration (check REALITY, transport, flow and VLESS decryption)")
	}
	return built, err
}

func useREALITY(config *Config, node *api.NodeInfo) bool {
	return node.EnableREALITY || (config.EnableREALITY && !config.DisableLocalREALITYConfig)
}

// RealityFallbackLimit applies independently to each direction of each
// unauthenticated connection. The core creates a fresh bucket per direction.
func (c *Config) RealityFallbackLimit() (conf.LimitFallback, error) {
	const bytesPerKbit = 1000 / 8
	kbps := c.RealityFallbackSpeedLimit
	// REALITY converts the bucket capacity to int64.
	if kbps < 0 || kbps > math.MaxInt64/bytesPerKbit {
		return conf.LimitFallback{}, fmt.Errorf("invalid RealityFallbackSpeedLimit (Kbps)")
	}
	rate := uint64(kbps) * bytesPerKbit
	return conf.LimitFallback{AfterBytes: 0, BytesPerSec: rate, BurstBytesPerSec: rate}, nil
}

func realitySettings(config *Config, node *api.NodeInfo) (*conf.REALITYConfig, error) {
	var r REALITYConfig
	if config.EnableREALITY && !config.DisableLocalREALITYConfig {
		if config.REALITYConfigs == nil {
			return nil, fmt.Errorf("missing local REALITYConfigs")
		}
		r = *config.REALITYConfigs
		// Legacy hybrid configurations may omit local key material.
		if panel := node.REALITYConfig; panel != nil {
			if r.PrivateKey == "" {
				r.PrivateKey = panel.PrivateKey
			}
			if len(r.ShortIds) == 0 {
				r.ShortIds = panel.ShortIds
			}
		}
	} else {
		p := node.REALITYConfig
		if p == nil {
			return nil, fmt.Errorf("missing panel REALITY settings")
		}
		r = REALITYConfig{Dest: p.Dest, ProxyProtocolVer: p.ProxyProtocolVer, ServerNames: p.ServerNames, PrivateKey: p.PrivateKey, ShortIds: p.ShortIds, MinClientVer: p.MinClientVer, MaxClientVer: p.MaxClientVer, MaxTimeDiff: p.MaxTimeDiff}
	}
	if r.Dest == "" || len(r.ServerNames) == 0 || r.ServerNames[0] == "" || r.PrivateKey == "" || len(r.ShortIds) == 0 {
		return nil, fmt.Errorf("incomplete REALITY target, server names, key or short IDs")
	}
	limit, err := config.RealityFallbackLimit()
	if err != nil {
		return nil, err
	}
	target, err := json.Marshal(r.Dest)
	if err != nil {
		return nil, err
	}
	return &conf.REALITYConfig{
		Show: r.Show, Target: target, Xver: r.ProxyProtocolVer, ServerNames: r.ServerNames,
		PrivateKey: r.PrivateKey, MinClientVer: r.MinClientVer, MaxClientVer: r.MaxClientVer,
		MaxTimeDiff: r.MaxTimeDiff, ShortIds: r.ShortIds,
		LimitFallbackUpload: limit, LimitFallbackDownload: limit,
	}, nil
}

func getCertFile(certConfig *mylego.CertConfig) (certFile string, keyFile string, err error) {
	switch certConfig.CertMode {
	case "file":
		if certConfig.CertFile == "" || certConfig.KeyFile == "" {
			return "", "", fmt.Errorf("cert file path or key file path not exist")
		}
		return certConfig.CertFile, certConfig.KeyFile, nil
	case "dns":
		lego, err := mylego.New(certConfig)
		if err != nil {
			return "", "", err
		}
		certPath, keyPath, err := lego.DNSCert()
		if err != nil {
			return "", "", err
		}
		return certPath, keyPath, err
	case "http", "tls":
		lego, err := mylego.New(certConfig)
		if err != nil {
			return "", "", err
		}
		certPath, keyPath, err := lego.HTTPCert()
		if err != nil {
			return "", "", err
		}
		return certPath, keyPath, err
	default:
		return "", "", fmt.Errorf("unsupported certmode: %s", certConfig.CertMode)
	}
}

func buildVlessFallbacks(fallbackConfigs []*FallBackConfig) ([]*conf.VLessInboundFallback, error) {
	if fallbackConfigs == nil {
		return nil, fmt.Errorf("you must provide FallBackConfigs")
	}

	vlessFallBacks := make([]*conf.VLessInboundFallback, len(fallbackConfigs))
	for i, c := range fallbackConfigs {

		if c.Dest == "" {
			return nil, fmt.Errorf("dest is required for fallback failed")
		}

		var dest json.RawMessage
		dest, err := json.Marshal(c.Dest)
		if err != nil {
			return nil, fmt.Errorf("marshal dest %s config failed: %s", dest, err)
		}
		vlessFallBacks[i] = &conf.VLessInboundFallback{
			Name: c.SNI,
			Alpn: c.Alpn,
			Path: c.Path,
			Dest: dest,
			Xver: c.ProxyProtocolVer,
		}
	}
	return vlessFallBacks, nil
}

func buildTrojanFallbacks(fallbackConfigs []*FallBackConfig) ([]*conf.TrojanInboundFallback, error) {
	if fallbackConfigs == nil {
		return nil, fmt.Errorf("you must provide FallBackConfigs")
	}

	trojanFallBacks := make([]*conf.TrojanInboundFallback, len(fallbackConfigs))
	for i, c := range fallbackConfigs {

		if c.Dest == "" {
			return nil, fmt.Errorf("dest is required for fallback failed")
		}

		var dest json.RawMessage
		dest, err := json.Marshal(c.Dest)
		if err != nil {
			return nil, fmt.Errorf("marshal dest %s config failed: %s", dest, err)
		}
		trojanFallBacks[i] = &conf.TrojanInboundFallback{
			Name: c.SNI,
			Alpn: c.Alpn,
			Path: c.Path,
			Dest: dest,
			Xver: c.ProxyProtocolVer,
		}
	}
	return trojanFallBacks, nil
}
