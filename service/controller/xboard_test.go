package controller_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"xrayq/api"
	"xrayq/service/controller"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

func testSecret(size int) string {
	key := make([]byte, size)
	rand.Read(key)
	return base64.RawURLEncoding.EncodeToString(key)
}

func TestXboardProtectedInbound(t *testing.T) {
	seed := testSecret(64)
	cfg := &controller.Config{DisableLocalREALITYConfig: true}
	node := &api.NodeInfo{
		NodeType: "Vless", Port: 443, TransportProtocol: "xhttp", Path: "/test", Host: "example.com",
		XHTTPMode: "packet-up", XHTTPExtra: json.RawMessage(`{"xPaddingBytes":"100-200","noSSEHeader":true}`),
		Decryption: "mlkem768x25519plus.native.600s." + seed,
		EnableTLS:  true, EnableREALITY: true,
		REALITYConfig: &api.REALITYConfig{
			Dest: "example.com:443", ServerNames: []string{"example.com"}, PrivateKey: testSecret(32), ShortIds: []string{"ab"},
		},
	}
	cfg.RequireREALITY = true
	for _, bad := range []api.NodeInfo{
		{NodeType: "Vless", Port: 443, TransportProtocol: "tcp"},
		{NodeType: "Vless", Port: 443, EnableTLS: true, TransportProtocol: "tcp"},
		{NodeType: "Shadowsocks-Plugin", EnableREALITY: true},
	} {
		if _, e := controller.InboundBuilder(cfg, &bad, "trial"); e == nil || !strings.Contains(e.Error(), "RequireREALITY") {
			t.Fatal("trial accepted a non-REALITY node", e)
		}
	}
	built, err := controller.InboundBuilder(cfg, node, "test")
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := built.ProxySettings.GetInstance()
	if err != nil || proxy.(*inbound.Config).Decryption != seed {
		t.Fatal("lost VLESS decryption", err)
	}
	receiver, err := built.ReceiverSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	stream := receiver.(*proxyman.ReceiverConfig).StreamSettings
	if !strings.Contains(stream.SecurityType, "reality") {
		t.Fatal("REALITY disabled")
	}
	var xhttp *splithttp.Config
	for _, tr := range stream.TransportSettings {
		v, err := tr.Settings.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if config, ok := v.(*splithttp.Config); ok {
			xhttp = config
		}
	}
	if xhttp == nil || xhttp.Path != "/test" || xhttp.Host != "example.com" || xhttp.Mode != "packet-up" || !xhttp.NoSSEHeader || xhttp.XPaddingBytes.GetTo() != 200 {
		t.Fatal("XHTTP settings not passed through")
	}
	node.Decryption = "sensitive-invalid-value"
	if _, err = controller.InboundBuilder(cfg, node, "test"); err == nil || strings.Contains(err.Error(), node.Decryption) {
		t.Fatal("bad decryption accepted or logged")
	}
	node.Decryption = ""
	node.REALITYConfig = nil
	if _, err = controller.InboundBuilder(cfg, node, "test"); err == nil {
		t.Fatal("missing REALITY key must fail closed")
	}
	cfg.RequireREALITY = false
	cfg.EnableREALITY = true
	cfg.DisableLocalREALITYConfig = false
	cfg.REALITYConfigs = &controller.REALITYConfig{Dest: "example.com:443", ServerNames: []string{"example.com"}, PrivateKey: testSecret(32), ShortIds: []string{"ab"}}
	if _, err = controller.InboundBuilder(cfg, node, "test"); err != nil {
		t.Fatal("local REALITY override failed", err)
	}
}

func TestXboardRealityFallbackLimits(t *testing.T) {
	key := testSecret(32)
	node := &api.NodeInfo{
		NodeType: "Vless", Port: 443, TransportProtocol: "tcp", EnableTLS: true, EnableREALITY: true,
		REALITYConfig: &api.REALITYConfig{
			Dest: "example.com:443", ServerNames: []string{"example.com"}, PrivateKey: key, ShortIds: []string{"ab"},
		},
	}
	for _, local := range []bool{false, true} {
		cfg := &controller.Config{EnableREALITY: local, DisableLocalREALITYConfig: !local}
		if local {
			cfg.REALITYConfigs = &controller.REALITYConfig{
				Dest: "local.example.com:443", ServerNames: []string{"local.example.com"},
				PrivateKey: key, ShortIds: []string{"ab"},
			}
		}
		for _, tc := range []struct {
			kbps controller.FallbackKbps
			want uint64
		}{{0, 0}, {100, 12500}, {512, 64000}} {
			cfg.RealityFallbackSpeedLimit = tc.kbps
			in, err := controller.InboundBuilder(cfg, node, "test")
			if err != nil {
				t.Fatal(err)
			}
			receiver, err := in.ReceiverSettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			stream := receiver.(*proxyman.ReceiverConfig).StreamSettings
			security, err := stream.SecuritySettings[0].GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			actual := security.(*reality.Config).GetREALITYConfig()
			up, down := actual.LimitFallbackUpload, actual.LimitFallbackDownload
			if up != down || up.AfterBytes != 0 || up.BytesPerSec != tc.want || up.BurstBytesPerSec != tc.want {
				t.Errorf("local=%t want %d B/s, upload=%+v download=%+v", local, tc.want, up, down)
			}
		}
	}
}
