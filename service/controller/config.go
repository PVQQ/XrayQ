package controller

import (
	"xrayq/common/limiter"
	"xrayq/common/mylego"
)

type SniffingConfig struct {
	DestOverride    []string `mapstructure:"DestOverride"`
	RouteOnly       bool     `mapstructure:"RouteOnly"`
	MetadataOnly    bool     `mapstructure:"MetadataOnly"`
	DomainsExcluded []string `mapstructure:"DomainsExcluded"`
	IPsExcluded     []string `mapstructure:"IPsExcluded"`
}

// FallbackKbps distinguishes this integer setting from Viper's weakly typed
// legacy fields. A missing limit and an explicit zero both disable throttling.
type FallbackKbps int64

type Config struct {
	Sniffing                  *SniffingConfig                  `mapstructure:"Sniffing"`
	UsePanelInterval          bool                             `mapstructure:"UsePanelInterval"`
	PullInterval              int                              `mapstructure:"PullInterval"`
	PushInterval              int                              `mapstructure:"PushInterval"`
	ListenIP                  string                           `mapstructure:"ListenIP"`
	SendIP                    string                           `mapstructure:"SendIP"`
	UpdatePeriodic            int                              `mapstructure:"UpdatePeriodic"`
	DeviceOnlineMinTraffic    int                              `mapstructure:"DeviceOnlineMinTraffic"`
	CertConfig                *mylego.CertConfig               `mapstructure:"CertConfig"`
	EnableDNS                 bool                             `mapstructure:"EnableDNS"`
	DNSType                   string                           `mapstructure:"DNSType"`
	DisableUploadTraffic      bool                             `mapstructure:"DisableUploadTraffic"`
	DisableGetRule            bool                             `mapstructure:"DisableGetRule"`
	EnableProxyProtocol       bool                             `mapstructure:"EnableProxyProtocol"`
	RealityFallbackSpeedLimit FallbackKbps                     `mapstructure:"RealityFallbackSpeedLimit"`
	EnableFallback            bool                             `mapstructure:"EnableFallback"`
	DisableSniffing           bool                             `mapstructure:"DisableSniffing"`
	AutoSpeedLimitConfig      *AutoSpeedLimitConfig            `mapstructure:"AutoSpeedLimitConfig"`
	GlobalDeviceLimitConfig   *limiter.GlobalDeviceLimitConfig `mapstructure:"GlobalDeviceLimitConfig"`
	FallBackConfigs           []*FallBackConfig                `mapstructure:"FallBackConfigs"`
	DisableLocalREALITYConfig bool                             `mapstructure:"DisableLocalREALITYConfig"`
	RequireREALITY            bool                             `mapstructure:"RequireREALITY"`
	EnableREALITY             bool                             `mapstructure:"EnableREALITY"`
	REALITYConfigs            *REALITYConfig                   `mapstructure:"REALITYConfigs"`
}

type AutoSpeedLimitConfig struct {
	Limit         int `mapstructure:"Limit"` // mbps
	WarnTimes     int `mapstructure:"WarnTimes"`
	LimitSpeed    int `mapstructure:"LimitSpeed"`    // mbps
	LimitDuration int `mapstructure:"LimitDuration"` // minute
}

type FallBackConfig struct {
	SNI              string `mapstructure:"SNI"`
	Alpn             string `mapstructure:"Alpn"`
	Path             string `mapstructure:"Path"`
	Dest             string `mapstructure:"Dest"`
	ProxyProtocolVer uint64 `mapstructure:"ProxyProtocolVer"`
}

type REALITYConfig struct {
	Show             bool     `mapstructure:"Show"`
	Dest             string   `mapstructure:"Dest"`
	ProxyProtocolVer uint64   `mapstructure:"ProxyProtocolVer"`
	ServerNames      []string `mapstructure:"ServerNames"`
	PrivateKey       string   `mapstructure:"PrivateKey"`
	MinClientVer     string   `mapstructure:"MinClientVer"`
	MaxClientVer     string   `mapstructure:"MaxClientVer"`
	MaxTimeDiff      uint64   `mapstructure:"MaxTimeDiff"`
	ShortIds         []string `mapstructure:"ShortIds"`
}
