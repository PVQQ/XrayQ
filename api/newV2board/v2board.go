package newV2board

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	stdnet "net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/bitly/go-simplejson"
	"github.com/go-resty/resty/v2"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"

	"xrayq/api"
)

// APIClient create an api client to the panel.
type APIClient struct {
	client        *resty.Client
	prefix        string
	APIHost       string
	NodeID        int
	Key           string
	NodeType      string
	EnableVless   bool
	VlessFlow     string
	SpeedLimit    float64
	DeviceLimit   int
	LocalRuleList []api.DetectRule
	resp          atomic.Value
	eTags         map[string]string
	AliveMap      *AliveMap
}

const (
	uniProxy = "/api/v1/server/UniProxy/"
	xboardV2 = "/api/v2/server/"
)

func New(config *api.Config) *APIClient { return newClient(config, uniProxy) }

// NewXboard uses the node token API. No machine registration is needed.
func NewXboard(config *api.Config) *APIClient { return newClient(config, xboardV2) }

func newClient(apiConfig *api.Config, prefix string) *APIClient {
	// Traffic reports are additive. Retrying an ambiguous POST can double count.
	client := resty.New().SetRedirectPolicy(resty.NoRedirectPolicy())
	if apiConfig.Timeout > 0 {
		client.SetTimeout(time.Duration(apiConfig.Timeout) * time.Second)
	} else {
		client.SetTimeout(5 * time.Second)
	}
	client.SetBaseURL(apiConfig.APIHost)
	client.SetQueryParams(map[string]string{
		"node_id": strconv.Itoa(apiConfig.NodeID),
		"token":   apiConfig.Key,
	})
	if prefix == uniProxy {
		nodeType := strings.ToLower(apiConfig.NodeType)
		if nodeType == "v2ray" && apiConfig.EnableVless {
			nodeType = "vless"
		}
		client.SetQueryParam("node_type", nodeType)
	}
	// Read local rule list
	localRuleList := readLocalRuleList(apiConfig.RuleListPath)
	apiClient := &APIClient{
		client:        client,
		prefix:        prefix,
		NodeID:        apiConfig.NodeID,
		Key:           apiConfig.Key,
		APIHost:       apiConfig.APIHost,
		NodeType:      apiConfig.NodeType,
		EnableVless:   apiConfig.EnableVless,
		VlessFlow:     apiConfig.VlessFlow,
		SpeedLimit:    apiConfig.SpeedLimit,
		DeviceLimit:   apiConfig.DeviceLimit,
		LocalRuleList: localRuleList,
		eTags:         make(map[string]string),
		AliveMap:      &AliveMap{},
	}
	return apiClient
}

// readLocalRuleList reads the local rule list file
func readLocalRuleList(path string) (LocalRuleList []api.DetectRule) {
	LocalRuleList = make([]api.DetectRule, 0)

	if path != "" {
		// open the file
		file, err := os.Open(path)
		// handle errors while opening
		if err != nil {
			log.Printf("Error when opening file: %s", err)
			return LocalRuleList
		}
		defer file.Close()
		fileScanner := bufio.NewScanner(file)

		// read line by line
		for fileScanner.Scan() {
			if strings.TrimSpace(fileScanner.Text()) == "" {
				continue
			}
			pattern, err := regexp.Compile(fileScanner.Text())
			if err != nil {
				log.Warn("ignoring invalid local rule")
				continue
			}
			LocalRuleList = append(LocalRuleList, api.DetectRule{
				ID:      -1,
				Pattern: pattern,
			})
		}
		// handle first encountered error while reading
		if err := fileScanner.Err(); err != nil {
			log.Fatalf("Error while reading file: %s", err)
			return
		}
	}

	return LocalRuleList
}

// Describe return a description of the client
func (c *APIClient) Describe() api.ClientInfo {
	return api.ClientInfo{APIHost: c.APIHost, NodeID: c.NodeID, Key: c.Key, NodeType: c.NodeType}
}

// Keep tokens, user lists and REALITY credentials out of debug logs.
func (c *APIClient) Debug() {
	c.client.OnAfterResponse(func(_ *resty.Client, res *resty.Response) error {
		log.Debugf("node %d: HTTP %d", c.NodeID, res.StatusCode())
		return nil
	})
}

func checkResponse(res *resty.Response, path string, err error) error {
	if err != nil || res == nil {
		return fmt.Errorf("request %s failed", path)
	}
	if !res.IsSuccess() {
		return fmt.Errorf("request %s returned HTTP %d", path, res.StatusCode())
	}
	return nil
}

func (c *APIClient) post(path string, data any) error {
	res, err := c.client.R().SetBody(data).Post(c.prefix + path)
	if err := checkResponse(res, path, err); err != nil {
		return err
	}
	var ack struct {
		Data    *bool  `json:"data"`
		Success *bool  `json:"success"`
		Status  string `json:"status"`
	}
	if json.Unmarshal(res.Body(), &ack) != nil || (ack.Data != nil && !*ack.Data) ||
		(ack.Success != nil && !*ack.Success) || ack.Status == "fail" || ack.Status == "error" ||
		(ack.Data == nil && ack.Success == nil && ack.Status != "success") {
		return fmt.Errorf("panel did not acknowledge %s", path)
	}
	return nil
}

// InvalidateCache forces a complete refresh after an unsuccessful hot reload.
func (c *APIClient) InvalidateCache() { clear(c.eTags) }

func (c *APIClient) GetNodeInfo() (nodeInfo *api.NodeInfo, err error) {
	path := c.prefix + "config"
	res, err := c.client.R().SetHeader("If-None-Match", c.eTags["node"]).Get(path)
	if err == nil && res.StatusCode() == 304 && (c.prefix != xboardV2 || c.eTags["node"] != "") {
		return nil, errors.New(api.NodeNotModified)
	}
	if failure := checkResponse(res, path, err); failure != nil {
		return nil, fetchError(res, err, failure)
	}
	server := new(serverConfig)
	if json.Unmarshal(res.Body(), server) != nil {
		return nil, errors.New("invalid node configuration")
	}
	if server.ServerPort <= 0 || server.ServerPort > 65535 {
		return nil, errors.New("invalid server port")
	}
	if c.prefix == xboardV2 {
		want := strings.ToLower(c.NodeType)
		if want == "v2ray" {
			want = "vmess"
			if c.EnableVless {
				want = "vless"
			}
		}
		if want != server.Protocol {
			return nil, errors.New("NodeType does not match Xboard node protocol")
		}
	}
	if server.VlessFlow == "none" {
		server.VlessFlow = ""
	}
	if server.Network == "" {
		server.Network = "tcp"
	}
	if server.Tls < 0 || server.Tls > 2 {
		return nil, errors.New("unsupported tls mode")
	}

	switch c.NodeType {
	case "V2ray", "Vmess", "Vless":
		nodeInfo, err = c.parseV2rayNodeResponse(server)
	case "Trojan":
		nodeInfo, err = c.parseTrojanNodeResponse(server)
	case "Shadowsocks":
		nodeInfo, err = c.parseSSNodeResponse(server)
	default:
		return nil, fmt.Errorf("unsupported node type: %s", c.NodeType)
	}

	if err != nil {
		return nil, fmt.Errorf("parse node info failed: %w", err)
	}

	if nodeInfo.TransportProtocol == "xhttp" || nodeInfo.TransportProtocol == "splithttp" {
		nodeInfo.XHTTPMode = server.NetworkSettings.Mode
		nodeInfo.XHTTPExtra, err = xhttpExtra(server.NetworkSettings.Extra)
		if err != nil {
			return nil, err
		}
	}
	c.resp.Store(server)
	c.eTags["node"] = res.Header().Get("ETag")
	return nodeInfo, nil
}

func xhttpExtra(data json.RawMessage) (json.RawMessage, error) {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '"' {
		var value string
		if json.Unmarshal(data, &value) != nil {
			return nil, errors.New("invalid XHTTP extra string")
		}
		data = bytes.TrimSpace([]byte(value))
	}
	if len(data) == 0 || string(data) == "null" || string(data) == "[]" {
		return nil, nil
	}
	if data[0] != '{' || !json.Valid(data) {
		return nil, errors.New("XHTTP extra must be a JSON object")
	}
	return data, nil
}

// GetUserList will pull user form panel
func (c *APIClient) GetUserList() (UserList *[]api.UserInfo, err error) {
	path := c.prefix + "user"
	res, err := c.client.R().SetHeader("If-None-Match", c.eTags["users"]).Get(path)
	if err == nil && res.StatusCode() == 304 && (c.prefix != xboardV2 || c.eTags["users"] != "") {
		_, _ = c.GetUserAlive()
		return nil, errors.New(api.UserNotModified)
	}
	if failure := checkResponse(res, path, err); failure != nil {
		return nil, fetchError(res, err, failure)
	}
	var payload struct {
		Users []user `json:"users"`
	}
	if json.Unmarshal(res.Body(), &payload) != nil || payload.Users == nil {
		return nil, errors.New("expected a users array")
	}
	users := payload.Users
	var deviceLimit int = 0
	userList := make([]api.UserInfo, 0, len(users))
	for _, user := range users {
		if user.Id <= 0 || user.Uuid == "" || user.SpeedLimit < 0 || user.DeviceLimit < 0 {
			return nil, errors.New("invalid user record")
		}
		u := api.UserInfo{
			UID:  user.Id,
			UUID: user.Uuid,
		}
		// Support 1.7.1 speed limit
		if c.SpeedLimit > 0 {
			u.SpeedLimit = uint64(c.SpeedLimit * 1000000 / 8)
		} else {
			u.SpeedLimit = uint64(user.SpeedLimit * 1000000 / 8)
		}
		//Prefer local config
		if c.DeviceLimit > 0 {
			deviceLimit = c.DeviceLimit
		} else {
			deviceLimit = user.DeviceLimit
		}

		u.DeviceLimit = deviceLimit
		u.Email = u.UUID + "@v2board.user"
		if c.NodeType == "Shadowsocks" {
			u.Passwd = u.UUID
		}

		userList = append(userList, u)
	}

	userList, err = uniqueUsers(userList)
	if err != nil {
		return nil, err
	}
	c.eTags["users"] = res.Header().Get("ETag")
	_, _ = c.GetUserAlive()
	return &userList, nil
}

// Traffic is reported by UID. Each counter must be sampled only once, even
// if a panel returns an identical row twice. Never guess between two accounts.
func uniqueUsers(users []api.UserInfo) ([]api.UserInfo, error) {
	seen := make(map[int]int, len(users))
	out := users[:0]
	for _, u := range users {
		if index, exists := seen[u.UID]; exists {
			if out[index] != u {
				return nil, errors.New("conflicting user records")
			}
			continue
		}
		seen[u.UID] = len(out)
		out = append(out, u)
	}
	return out, nil
}

// GetUserAlive will fetch the alive_ip count for users
func (c *APIClient) GetUserAlive() (map[int]int, error) {
	path := c.prefix + "alivelist"
	res, err := c.client.R().Get(path)
	if err := checkResponse(res, path, err); err != nil {
		return nil, err
	}
	// Only replace a valid previous snapshot after successful decoding.
	var snapshot AliveMap
	if json.Unmarshal(res.Body(), &snapshot) != nil || snapshot.Alive == nil {
		return nil, errors.New("invalid alive list")
	}
	c.AliveMap = &snapshot
	return snapshot.Alive, nil
}

// ReportUserTraffic reports the user traffic
func (c *APIClient) ReportUserTraffic(userTraffic *[]api.UserTraffic) error {

	// json structure: {uid1: [u, d], uid2: [u, d], uid1: [u, d], uid3: [u, d]}
	data := make(map[int][]int64, len(*userTraffic))
	for _, traffic := range *userTraffic {
		data[traffic.UID] = []int64{traffic.Upload, traffic.Download}
	}

	return c.post("push", data)
}

// GetNodeRule implements the API interface
func (c *APIClient) GetNodeRule() (*[]api.DetectRule, error) {
	server, ok := c.resp.Load().(*serverConfig)
	if !ok || server == nil {
		return nil, errors.New("node configuration is required before reading rules")
	}
	routes := server.Routes

	ruleList := c.LocalRuleList

	for i := range routes {
		if routes[i].Action == "block" && len(routes[i].Match) > 0 {
			pattern, err := regexp.Compile(strings.Join(routes[i].Match, "|"))
			if err != nil {
				return nil, fmt.Errorf("invalid block rule %d", routes[i].Id)
			}
			ruleList = append(ruleList, api.DetectRule{
				ID:      i,
				Pattern: pattern,
			})
		}
	}

	return &ruleList, nil
}

// ReportNodeStatus implements the API interface
func (c *APIClient) ReportNodeStatus(nodeStatus *api.NodeStatus) (err error) {
	return nil
}

// ReportNodeOnlineUsers implements the API interface
func (c *APIClient) ReportNodeOnlineUsers(onlineUserList *[]api.OnlineUser) error {
	data := make(map[int][]string)
	for _, onlineuser := range *onlineUserList {
		// json structure: { UID1:["ip1","ip2"],UID2:["ip3","ip4"] }
		data[onlineuser.UID] = append(data[onlineuser.UID], onlineuser.IP)
	}

	if len(data) == 0 {
		return nil
	}
	return c.post("alive", data)
}

// ReportIllegal implements the API interface
func (c *APIClient) ReportIllegal(detectResultList *[]api.DetectResult) error {
	return nil
}

// parseTrojanNodeResponse parse the response for the given nodeInfo format
func (c *APIClient) parseTrojanNodeResponse(s *serverConfig) (*api.NodeInfo, error) {
	info, err := c.parseV2rayNodeResponse(s)
	if err != nil {
		return nil, err
	}
	if c.prefix == uniProxy {
		info.EnableTLS = true
	}
	return info, nil
}

// parseSSNodeResponse parse the response for the given nodeInfo format
func (c *APIClient) parseSSNodeResponse(s *serverConfig) (*api.NodeInfo, error) {
	var header json.RawMessage

	if s.Obfs == "http" {
		path := "/"
		if p := s.ObfsSettings.Path; p != "" {
			if strings.HasPrefix(p, "/") {
				path = p
			} else {
				path += p
			}
		}
		h := simplejson.New()
		h.Set("type", "http")
		h.SetPath([]string{"request", "path"}, path)
		header, _ = h.Encode()
	}
	// Create GeneralNodeInfo
	return &api.NodeInfo{
		NodeType:          c.NodeType,
		NodeID:            c.NodeID,
		Port:              uint32(s.ServerPort),
		TransportProtocol: "tcp",
		CypherMethod:      s.Cipher,
		ServerKey:         s.ServerKey, // shadowsocks2022 share key
		NameServerConfig:  s.parseDNSConfig(),
		Header:            header,
	}, nil
}

// parseV2rayNodeResponse parse the response for the given nodeInfo format
func (c *APIClient) parseV2rayNodeResponse(s *serverConfig) (*api.NodeInfo, error) {
	var (
		host          string
		header        json.RawMessage
		enableTLS     bool
		enableREALITY bool
		dest          string
	)
	if s.TlsSettings.Dest != "" {
		dest = s.TlsSettings.Dest
	} else {
		dest = s.TlsSettings.Sni
	}
	if _, _, err := stdnet.SplitHostPort(dest); err != nil && dest != "" {
		port := s.TlsSettings.ServerPort
		if port == 0 {
			port = 443
		}
		dest = stdnet.JoinHostPort(strings.Trim(dest, "[]"), strconv.Itoa(int(port)))
	}
	realityconfig := api.REALITYConfig{
		Dest:             dest,
		ProxyProtocolVer: uint64(s.TlsSettings.Xver),
		ServerNames:      []string{s.TlsSettings.Sni},
		PrivateKey:       s.TlsSettings.PrivateKey,
		ShortIds:         []string{s.TlsSettings.ShortId},
	}
	switch s.Network {
	case "ws", "websocket":
		if s.NetworkSettings.Headers != nil {
			if httpHeader, err := s.NetworkSettings.Headers.MarshalJSON(); err != nil {
				return nil, err
			} else {
				b, _ := simplejson.NewJson(httpHeader)
				host = b.Get("Host").MustString()
			}
		}
	case "tcp", "raw":
		if s.NetworkSettings.Header != nil {
			if httpHeader, err := s.NetworkSettings.Header.MarshalJSON(); err != nil {
				return nil, err
			} else {
				header = httpHeader
			}
		}
	case "httpupgrade", "xhttp", "splithttp":
		if s.NetworkSettings.Headers != nil {
			if httpHeaders, err := s.NetworkSettings.Headers.MarshalJSON(); err != nil {
				return nil, err
			} else {
				b, _ := simplejson.NewJson(httpHeaders)
				host = b.Get("Host").MustString()
			}
		}
		if s.NetworkSettings.Host != "" {
			host = s.NetworkSettings.Host
		}
	}

	if s.Tls != 0 {
		enableTLS = true
		if s.Tls == 2 {
			enableREALITY = true
		}
	}

	// Create GeneralNodeInfo
	return &api.NodeInfo{
		NodeType:          c.NodeType,
		NodeID:            c.NodeID,
		Port:              uint32(s.ServerPort),
		AlterID:           0,
		TransportProtocol: s.Network,
		EnableTLS:         enableTLS,
		Path:              s.NetworkSettings.Path,
		Host:              host,
		EnableVless:       c.EnableVless,
		VlessFlow:         s.VlessFlow,
		Decryption:        s.Decryption,
		ServiceName:       s.NetworkSettings.ServiceName,
		Header:            header,
		EnableREALITY:     enableREALITY,
		REALITYConfig:     &realityconfig,
		NameServerConfig:  s.parseDNSConfig(),
	}, nil
}

func (s *serverConfig) parseDNSConfig() (nameServerList []*conf.NameServerConfig) {
	for i := range s.Routes {
		if s.Routes[i].Action == "dns" {
			nameServerList = append(nameServerList, &conf.NameServerConfig{
				Address: &conf.Address{Address: net.ParseAddress(s.Routes[i].ActionValue)},
				Domains: s.Routes[i].Match,
			})
		}
	}

	return
}

// Intervals returns the last successfully decoded base_config, including after HTTP 304.
func (c *APIClient) Intervals() (pull, push int) {
	if server, ok := c.resp.Load().(*serverConfig); ok {
		return server.BaseConfig.PullInterval, server.BaseConfig.PushInterval
	}
	return 0, 0
}
