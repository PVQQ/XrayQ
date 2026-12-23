package newV2board

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"syscall"
	"time"

	"github.com/go-resty/resty/v2"
	log "github.com/sirupsen/logrus"
	"xrayq/api"
	"xrayq/internal/nodestate"
)

// Only temporary failures fetching configuration/users permit an offline start.
// In particular a TLS verification error, HTTP 4xx or malformed JSON must not.
var ErrUnavailable = errors.New("panel temporarily unavailable")
var ErrDenied = errors.New("panel rejected node credentials")

func fetchError(res *resty.Response, cause, sanitized error) error {
	code := 0
	if res != nil {
		code = res.StatusCode()
	}
	if code == 401 || code == 403 {
		return fmt.Errorf("%w: %v", ErrDenied, sanitized)
	}
	var dns *net.DNSError
	if code == 502 || code == 503 || code == 504 ||
		(code == 0 && (os.IsTimeout(cause) || errors.Is(cause, syscall.ECONNREFUSED) ||
			errors.Is(cause, syscall.EHOSTUNREACH) || errors.Is(cause, syscall.ENETUNREACH) ||
			(errors.As(cause, &dns) && dns.Temporary()))) {
		return fmt.Errorf("%w: %v", ErrUnavailable, sanitized)
	}
	return sanitized
}

type Offline struct {
	*nodestate.Store
	client *APIClient
	ttl    time.Duration
}

type snapshot struct {
	Saved   time.Time
	Server  serverConfig
	Users   []api.UserInfo
	Speed   float64
	Devices int
}

const maxOfflineTTL = 12 * time.Hour

func (c *APIClient) OpenOffline() (*Offline, error) {
	if c.prefix != xboardV2 || c.NodeType != "Vless" {
		return nil, nil
	}
	dir, age := os.Getenv("XRAYQ_OFFLINE_DIR"), os.Getenv("XRAYQ_OFFLINE_TTL")
	if runtime.GOOS != "linux" && dir == "" && age == "" {
		return nil, nil
	}
	ttl := maxOfflineTTL
	if age != "" {
		d, err := time.ParseDuration(age)
		if err == nil && d == 0 {
			return nil, nil
		}
		if err != nil || d < time.Minute || d > 24*time.Hour {
			return nil, errors.New("XRAYQ_OFFLINE_TTL must be 0 (disabled) or 1m to 12h")
		}
		// Keep nodes with valid legacy settings startable on upgrade.
		if d > maxOfflineTTL {
			log.Warn("XRAYQ_OFFLINE_TTL capped at 12h")
		}
		ttl = min(d, maxOfflineTTL)
	}
	if dir == "" {
		var err error
		dir, err = nodestate.DefaultDir("offline")
		if err != nil {
			return nil, fmt.Errorf("configure XRAYQ_OFFLINE_DIR or disable with XRAYQ_OFFLINE_TTL=0: %w", err)
		}
	}
	store, err := nodestate.Open(dir, "vision-offline", c.Describe())
	if err != nil {
		return nil, err
	}
	return &Offline{Store: store, client: c, ttl: ttl}, nil
}

// Deadline bounds live access even when writing the last snapshot fails.
func (o *Offline) Deadline(verified time.Time) time.Time {
	server, _ := o.client.resp.Load().(*serverConfig)
	if !eligible(server) {
		return time.Time{}
	}
	return verified.Add(o.ttl)
}

// Leave time for a refresh even if a short local TTL would expire before
// the panel's next scheduled pull.
func (o *Offline) PullInterval(pull time.Duration) time.Duration {
	return min(pull, o.ttl/2)
}

func eligible(s *serverConfig) bool {
	return s != nil && s.Protocol == "vless" && s.Tls == 2 && s.VlessFlow == "xtls-rprx-vision" && (s.Network == "tcp" || s.Network == "raw") && s.ServerPort > 0 && s.ServerPort <= 65535
}

// Save only after a complete pull was successfully applied. A cache hit is
// never a pull and must never refresh the timestamp.
func (o *Offline) Record(users []api.UserInfo, now time.Time) error {
	c := o.client
	server, _ := c.resp.Load().(*serverConfig)
	if !eligible(server) {
		return o.Clear()
	}
	return o.Save(snapshot{Saved: now, Server: *server, Users: users, Speed: c.SpeedLimit, Devices: c.DeviceLimit})
}

func (o *Offline) Restore(now time.Time) (*api.NodeInfo, *[]api.UserInfo, time.Time, error) {
	var data snapshot
	if err := o.Load(&data); err != nil {
		return nil, nil, time.Time{}, err
	}
	c := o.client
	until := data.Saved.Add(o.ttl)
	live, _ := c.resp.Load().(*serverConfig)
	if now.Before(data.Saved) || !now.Before(until) || !eligible(&data.Server) ||
		data.Speed != c.SpeedLimit || data.Devices != c.DeviceLimit ||
		(live != nil && !sameConfig(live, &data.Server)) {
		return nil, nil, time.Time{}, errors.New("offline snapshot expired or incompatible")
	}
	node, err := c.parseV2rayNodeResponse(&data.Server)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	data.Users, err = uniqueUsers(data.Users)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	c.resp.Store(&data.Server)
	c.InvalidateCache()
	return node, &data.Users, until, nil
}

// Compare the representation used on disk. In particular an omitted
// RawMessage becomes an explicit null when a snapshot is read back.
func sameConfig(a, b *serverConfig) bool {
	left, errA := json.Marshal(a)
	right, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(left, right)
}
