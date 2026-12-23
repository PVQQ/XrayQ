package controller

import (
	"errors"
	"xrayq/common/limiter"
	"xrayq/common/mylego"
	"xrayq/internal/targetmux"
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
	AdditionalRealityTargets []targetmux.Target `mapstructure:"AdditionalRealityTargets"`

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

func (c *Config) CheckTargets() error {
	if len(c.AdditionalRealityTargets) == 0 {
		return nil
	}
	if !c.RequireREALITY || (c.EnableREALITY && !c.DisableLocalREALITYConfig) {
		return errors.New("AdditionalRealityTargets requires RequireREALITY and panel credentials")
	}
	_, err := targetmux.Table(c.AdditionalRealityTargets)
	return err
}
