package newV2board

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
)

type serverConfig struct {
	shadowsocks
	v2ray
	trojan

	Protocol   string `json:"protocol"`
	ServerPort int    `json:"server_port"`
	BaseConfig struct {
		PushInterval int `json:"push_interval"`
		PullInterval int `json:"pull_interval"`
	} `json:"base_config"`
	Routes []route `json:"routes"`
}

type shadowsocks struct {
	Cipher       string `json:"cipher"`
	Obfs         string `json:"obfs"`
	ObfsSettings struct {
		Path string `json:"path"`
		Host string `json:"host"`
	} `json:"obfs_settings"`
	ServerKey string `json:"server_key"`
}

type v2ray struct {
	Network         string          `json:"network"`
	NetworkSettings networkSettings `json:"networkSettings"`
	Decryption      string          `json:"decryption"`
	VlessFlow       string          `json:"flow"`
	TlsSettings     tlsSettings     `json:"tls_settings"`
	Tls             int             `json:"tls"`
}

type networkSettings struct {
	Mode        string           `json:"mode"`
	Extra       json.RawMessage  `json:"extra"`
	Path        string           `json:"path"`
	Host        string           `json:"host"`
	Headers     *json.RawMessage `json:"headers"`
	ServiceName string           `json:"serviceName"`
	Header      *json.RawMessage `json:"header"`
}

type tlsSettings struct {
	ServerPort number `json:"server_port"`
	Dest       string `json:"dest"`
	Xver       number `json:"xver"`
	Sni        string `json:"server_name"`
	PrivateKey string `json:"private_key"`
	ShortId    string `json:"short_id"`
}

// Xboard can return empty PHP arrays for optional objects.
func (v *networkSettings) UnmarshalJSON(data []byte) error {
	if bytes.Equal(data, []byte("[]")) {
		return nil
	}
	type settings networkSettings
	return json.Unmarshal(data, (*settings)(v))
}

func (v *tlsSettings) UnmarshalJSON(data []byte) error {
	if bytes.Equal(data, []byte("[]")) {
		return nil
	}
	type settings tlsSettings
	return json.Unmarshal(data, (*settings)(v))
}

// Ports and proxy protocol versions may be quoted.
type number uint64

func (n *number) UnmarshalJSON(b []byte) error {
	if string(b) == "null" || string(b) == `""` {
		return nil
	}
	value, err := strconv.ParseUint(string(bytes.Trim(b, `"`)), 10, 16)
	if err != nil {
		return fmt.Errorf("invalid numeric TLS setting")
	}
	*n = number(value)
	return nil
}

type trojan struct {
	Host       string `json:"host"`
	ServerName string `json:"server_name"`
}

type route struct {
	Id          int      `json:"id"`
	Match       []string `json:"match"`
	Action      string   `json:"action"`
	ActionValue string   `json:"action_value"`
}

type user struct {
	Id          int    `json:"id"`
	Uuid        string `json:"uuid"`
	SpeedLimit  int    `json:"speed_limit"`
	DeviceLimit int    `json:"device_limit"`
}

type AliveMap struct {
	Alive map[int]int `json:"alive"`
}
