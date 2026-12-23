package controller

import (
	"errors"
	"fmt"
	"reflect"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"

	"xrayq/api"
	"xrayq/api/newV2board"
	"xrayq/app/mydispatcher"
	"xrayq/common/limiter"
	"xrayq/common/mylego"
	"xrayq/common/serverstatus"
	"xrayq/internal/targetmux"
)

type LimitInfo struct {
	end               int64
	currentSpeedLimit int
	originSpeedLimit  uint64
}

type Controller struct {
	targets       *targetmux.Mux
	offline       *newV2board.Offline
	offlineUntil  time.Time
	retryRevokeAt time.Time
	restored      bool
	monitorMu     sync.Mutex
	server        *core.Instance
	config        *Config
	clientInfo    api.ClientInfo
	apiClient     api.API
	nodeInfo      *api.NodeInfo
	Tag           string
	userList      *[]api.UserInfo
	tasks         []periodicTask
	limitedUsers  map[api.UserInfo]LimitInfo
	warnedUsers   map[api.UserInfo]int
	panelType     string
	ibm           inbound.Manager
	obm           outbound.Manager
	stm           stats.Manager
	dispatcher    *mydispatcher.DefaultDispatcher
	stop          chan struct{}
	done          chan struct{}
	stopOnce      sync.Once
	journal       *newV2board.TrafficJournal
	lastReport    time.Time
	logger        *log.Entry
}

type periodicTask struct {
	tag string
	*task.Periodic
}

// New return a Controller service with default parameters.
func New(server *core.Instance, api api.API, config *Config, panelType string) *Controller {
	logger := log.NewEntry(log.StandardLogger()).WithFields(log.Fields{
		"Host": api.Describe().APIHost,
		"Type": api.Describe().NodeType,
		"ID":   api.Describe().NodeID,
	})
	controller := &Controller{
		server:     server,
		config:     config,
		apiClient:  api,
		panelType:  panelType,
		ibm:        server.GetFeature(inbound.ManagerType()).(inbound.Manager),
		obm:        server.GetFeature(outbound.ManagerType()).(outbound.Manager),
		stm:        server.GetFeature(stats.ManagerType()).(stats.Manager),
		dispatcher: server.GetFeature(routing.DispatcherType()).(*mydispatcher.DefaultDispatcher),
		stop:       make(chan struct{}),
		logger:     logger,
	}

	return controller
}

func (c *Controller) refreshAlive() {
	// Update alive user list
	if v2b, ok := c.apiClient.(*newV2board.APIClient); ok {
		if v, ok := c.dispatcher.Limiter.InboundInfo.Load(c.Tag); ok {
			inboundinfo := v.(*limiter.InboundInfo)
			inboundinfo.SetAliveList(v2b.AliveMap.Alive)
		}
	}
}

// Start implement the Start() function of the service interface
func (c *Controller) Start() error {
	if err := c.config.ValidateIntervals(); err != nil {
		return err
	}
	if _, err := c.config.RealityFallbackLimit(); err != nil {
		return err
	}
	c.clientInfo = c.apiClient.Describe()
	if client, ok := c.apiClient.(*newV2board.APIClient); ok {
		state, err := client.OpenOffline()
		if err != nil {
			return err
		}
		c.offline = state
		if state != nil {
			defer func() {
				if c.done == nil {
					state.Close()
				}
			}()
		}
	}
	newNodeInfo, userInfo, err := c.initialData()
	if err != nil {
		return err
	}
	if newNodeInfo.Port == 0 {
		return errors.New("server port must > 0")
	}
	defer func() {
		if c.done == nil {
			c.targets.Stop()
		}
	}()
	c.nodeInfo = newNodeInfo
	c.Tag = c.buildNodeTag()

	// Add new tag
	err = c.addNewTag(newNodeInfo)
	if err != nil {
		c.logger.Panic(err)
		return err
	}
	// Update user
	if userInfo == nil {
		userInfo, err = c.apiClient.GetUserList()
		if err != nil {
			return err
		}
	}

	// sync controller userList
	c.userList = userInfo

	err = c.addNewUser(userInfo, newNodeInfo)
	if err != nil {
		return err
	}

	// Add Limiter
	if err := c.AddInboundLimiter(c.Tag, newNodeInfo.SpeedLimit, userInfo, c.config.GlobalDeviceLimitConfig); err != nil {
		c.logger.Print(err)
	}

	c.refreshAlive()

	// Add Rule Manager
	if !c.config.DisableGetRule {
		if ruleList, err := c.apiClient.GetNodeRule(); err != nil {
			c.logger.Printf("Get rule list filed: %s", err)
		} else if ruleList != nil {
			if err := c.UpdateRule(c.Tag, *ruleList); err != nil {
				c.logger.Print(err)
			}
		}
	}

	if c.offlineUntil.IsZero() {
		c.saveOffline()
	}

	// Init AutoSpeedLimitConfig
	if c.config.AutoSpeedLimitConfig == nil {
		c.config.AutoSpeedLimitConfig = &AutoSpeedLimitConfig{0, 0, 0, 0}
	}
	if c.config.AutoSpeedLimitConfig.Limit > 0 {
		c.limitedUsers = make(map[api.UserInfo]LimitInfo)
		c.warnedUsers = make(map[api.UserInfo]int)
	}

	if err := c.openJournal(); err != nil {
		return err
	}
	c.done = make(chan struct{})
	c.lastReport = time.Now()
	go c.syncLoop()

	// Check cert service in need
	if c.nodeInfo.EnableTLS && !useREALITY(c.config, c.nodeInfo) && c.config.CertConfig != nil {
		c.tasks = append(c.tasks, periodicTask{
			tag: "cert monitor",
			Periodic: &task.Periodic{
				Interval: time.Duration(c.config.UpdatePeriodic) * time.Second * 60,
				Execute:  c.certMonitor,
			}})
	}

	// Start periodic tasks
	for i := range c.tasks {
		c.logger.Printf("Start %s periodic task", c.tasks[i].tag)
		go c.tasks[i].Start()
	}

	return nil
}

// Close implement the Close() function of the service interface
func (c *Controller) Close() error {
	c.stopOnce.Do(func() { close(c.stop) })
	if c.done != nil {
		<-c.done
	}
	c.targets.Stop()
	if c.offline != nil {
		c.offline.Close()
		c.offline = nil
	}
	for i := range c.tasks {
		if c.tasks[i].Periodic != nil {
			if err := c.tasks[i].Periodic.Close(); err != nil {
				c.logger.Panicf("%s periodic task close failed: %s", c.tasks[i].tag, err)
			}
		}
	}

	if c.journal != nil {
		if err := c.checkpoint(nil); err != nil {
			c.logger.Error(err)
		}
		c.journal.Close()
		c.journal = nil
	}
	return nil
}

func (c *Controller) nodeInfoMonitor() (err error) {
	c.monitorMu.Lock()
	defer c.monitorMu.Unlock()

	// First fetch Node Info
	var nodeInfoChanged = true
	newNodeInfo, err := c.apiClient.GetNodeInfo()
	if err != nil {
		if err.Error() == api.NodeNotModified {
			nodeInfoChanged = false
			newNodeInfo = c.nodeInfo
		} else {
			c.rejectOffline(err)
			c.logger.Print(err)
			return nil
		}
	}
	if newNodeInfo.Port == 0 {
		return errors.New("server port must > 0")
	}

	// Update User
	var usersChanged = true
	newUserInfo, err := c.apiClient.GetUserList()
	// ETags describe the panel response. Force a full fetch next time when
	// the corresponding node and user configuration could not be applied.
	applied := false
	defer func() {
		if !applied {
			if client, ok := c.apiClient.(interface{ InvalidateCache() }); ok {
				client.InvalidateCache()
			}
			// After expiry there is no valid lease for a partially applied
			// user batch. Revoke even if the next pull never reaches the panel.
			now := time.Now()
			if c.offline != nil && !c.offlineUntil.After(now) && !c.offline.Deadline(now).IsZero() && len(*c.userList) > 0 {
				c.expireOffline()
			}
		}
	}()

	c.refreshAlive()
	if err != nil {
		if err.Error() == api.UserNotModified {
			usersChanged = false
			newUserInfo = c.userList
		} else {
			c.rejectOffline(err)
			c.logger.Print(err)
			return nil
		}
	}

	if nodeInfoChanged || usersChanged {
		c.clearOffline()
	}
	// If nodeInfo changed
	if nodeInfoChanged {
		if !reflect.DeepEqual(c.nodeInfo, newNodeInfo) {
			// Validate before tearing down a working listener.
			if len(c.config.AdditionalRealityTargets) > 0 || c.config.RequireREALITY || newNodeInfo.NodeType != "Shadowsocks-Plugin" {
				if _, err := InboundBuilder(c.config, newNodeInfo, c.Tag); err != nil {
					c.logger.Print(err)
					return nil
				}
			}
			// Keep the previous node and its users until the new listener works.
			if err := c.checkpoint(nil); err != nil {
				c.logger.Error(err)
			}
			oldTag, oldNode := c.Tag, c.nodeInfo
			err := c.removeOldTag(oldTag)
			if err != nil {
				c.logger.Print(err)
				return nil
			}
			if c.nodeInfo.NodeType == "Shadowsocks-Plugin" {
				err = c.removeOldTag(fmt.Sprintf("dokodemo-door_%s+1", c.Tag))
			}
			if err != nil {
				c.logger.Print(err)
				return nil
			}
			// Add new tag
			c.nodeInfo = newNodeInfo
			c.Tag = c.buildNodeTag()
			err = c.addNewTag(newNodeInfo)
			if err == nil {
				if err = c.addNewUser(newUserInfo, newNodeInfo); err != nil {
					if newNodeInfo.NodeType == "Shadowsocks-Plugin" {
						_ = c.removeOldTag(fmt.Sprintf("dokodemo-door_%s+1", c.Tag))
					}
					_ = c.removeOldTag(c.Tag)
				}
			}
			if err != nil {
				c.logger.Printf("node reload failed, restoring previous listener: %v", err)
				c.nodeInfo, c.Tag = oldNode, oldTag
				if restoreErr := c.addNewTag(oldNode); restoreErr != nil {
					c.logger.Printf("failed to restore listener: %v", restoreErr)
				} else if restoreErr := c.addNewUser(c.userList, oldNode); restoreErr != nil {
					c.logger.Printf("failed to restore users: %v", restoreErr)
				}
				return nil
			}
			nodeInfoChanged = true
			// Remove Old limiter
			if err = c.DeleteInboundLimiter(oldTag); err != nil {
				c.logger.Print(err)
				return nil
			}
		} else {
			nodeInfoChanged = false
		}
	}

	// Check Rule
	if !c.config.DisableGetRule {
		if ruleList, err := c.apiClient.GetNodeRule(); err != nil {
			if err.Error() != api.RuleNotModified {
				c.logger.Printf("Get rule list filed: %s", err)
			}
		} else if ruleList != nil {
			if err := c.UpdateRule(c.Tag, *ruleList); err != nil {
				c.logger.Print(err)
			}
		}
	}

	if nodeInfoChanged {
		// Add Limiter
		if err := c.AddInboundLimiter(c.Tag, newNodeInfo.SpeedLimit, newUserInfo, c.config.GlobalDeviceLimitConfig); err != nil {
			c.logger.Print(err)
			return nil
		}

	} else {
		var deleted, added []api.UserInfo
		if usersChanged {
			deleted, added = compareUserList(c.userList, newUserInfo)
			if len(deleted) > 0 {
				deletedEmail := make([]string, len(deleted))
				for i, u := range deleted {
					deletedEmail[i] = c.buildUserTag(&u)
				}
				if err := c.removeUsers(deletedEmail, c.Tag); err != nil {
					return fmt.Errorf("failed to revoke users: %w", err)
				}
			}
			if len(added) > 0 {
				// Install limits before credentials. Keep a precise inventory if
				// only part of the batch can be added.
				if err := c.UpdateInboundLimiter(c.Tag, &added); err != nil {
					return err
				}
				live := *c.userList
				err := c.installUsers(&added, c.nodeInfo, func(i int) {
					live = append(live, added[i])
				})
				c.userList = &live
				if err != nil {
					return errors.New("could not apply all users, will retry")
				}
			}
		}
		c.logger.Printf("%d user deleted, %d user added", len(deleted), len(added))
	}
	if nodeInfoChanged {
		clear(c.limitedUsers)
		clear(c.warnedUsers)
		c.refreshAlive()
	}
	c.userList = newUserInfo
	c.saveOffline()
	applied = true
	return nil
}

func (c *Controller) removeOldTag(oldTag string) (err error) {
	err = c.removeInbound(oldTag)
	if err != nil {
		return err
	}
	err = c.removeOutbound(oldTag)
	if err != nil {
		return err
	}
	return nil
}

func (c *Controller) addNewTag(node *api.NodeInfo) error {
	if node.NodeType != "Shadowsocks-Plugin" {
		return c.addTagPair(node, c.Tag)
	}
	// Both ports belong to one plugin. If the upper port is busy the
	// regular listener must not survive and block the next panel poll.
	base := *node
	base.TransportProtocol = "tcp"
	base.EnableTLS = false
	if err := c.addTagPair(&base, c.Tag); err != nil {
		return err
	}
	upper := *node
	upper.Port++
	upper.NodeType = "dokodemo-door"
	if err := c.addTagPair(&upper, fmt.Sprintf("dokodemo-door_%s+1", c.Tag)); err != nil {
		_ = c.removeOldTag(c.Tag)
		return err
	}
	return nil
}

func (c *Controller) addTagPair(node *api.NodeInfo, tag string) error {
	var pending *targetmux.Mux
	if len(c.config.AdditionalRealityTargets) > 0 {
		entries, err := c.config.targetsFor(node)
		if err != nil {
			return err
		}
		pending, err = targetmux.Start(entries)
		if err != nil {
			return err
		}
		defer func() {
			if pending != nil {
				pending.Stop()
			}
		}()
		cloned := *node
		r := *node.REALITYConfig
		r.Dest = pending.Addr().String()
		r.ServerNames = nil
		for _, entry := range entries {
			r.ServerNames = append(r.ServerNames, entry.ServerName)
		}
		cloned.REALITYConfig = &r
		node = &cloned
	}
	in, err := buildInbound(c.config, node, tag)
	if err != nil {
		return err
	}
	out, err := OutboundBuilder(c.config, node, tag)
	if err != nil {
		return err
	}
	if err := c.addInbound(in); err != nil {
		return err
	}
	if err := c.addOutbound(out); err != nil {
		_ = c.removeInbound(tag)
		return err
	}
	if pending != nil {
		c.targets.Stop()
		c.targets = pending
		pending = nil
	}
	return nil
}

func (c *Controller) addNewUser(userInfo *[]api.UserInfo, nodeInfo *api.NodeInfo) (err error) {
	return c.installUsers(userInfo, nodeInfo, nil)
}

func (c *Controller) installUsers(userInfo *[]api.UserInfo, nodeInfo *api.NodeInfo, applied func(int)) error {
	var users []*protocol.User
	switch nodeInfo.NodeType {
	case "V2ray", "Vmess", "Vless":
		if nodeInfo.NodeType == "Vless" || (nodeInfo.NodeType == "V2ray" && nodeInfo.EnableVless) {
			users = c.buildVlessUser(userInfo)
		} else {
			users = c.buildVmessUser(userInfo)
		}
	case "Trojan":
		users = c.buildTrojanUser(userInfo)
	case "Shadowsocks":
		users = c.buildSSUser(userInfo, nodeInfo.CypherMethod)
	case "Shadowsocks-Plugin":
		users = c.buildSSPluginUser(userInfo)
	default:
		return fmt.Errorf("unsupported node type: %s", nodeInfo.NodeType)
	}

	if err := c.addUsers(users, c.Tag, applied); err != nil {
		return err
	}
	c.logger.Printf("Added %d new users", len(*userInfo))
	return nil
}

func compareUserList(old, new *[]api.UserInfo) (deleted, added []api.UserInfo) {
	mSrc := make(map[api.UserInfo]byte) // 按源数组建索引
	mAll := make(map[api.UserInfo]byte) // 源+目所有元素建索引

	var set []api.UserInfo // 交集

	// 1.源数组建立map
	for _, v := range *old {
		mSrc[v] = 0
		mAll[v] = 0
	}
	// 2.目数组中，存不进去，即重复元素，所有存不进去的集合就是并集
	for _, v := range *new {
		l := len(mAll)
		mAll[v] = 1
		if l != len(mAll) { // 长度变化，即可以存
			l = len(mAll)
		} else { // 存不了，进并集
			set = append(set, v)
		}
	}
	// 3.遍历交集，在并集中找，找到就从并集中删，删完后就是补集（即并-交=所有变化的元素）
	for _, v := range set {
		delete(mAll, v)
	}
	// 4.此时，mall是补集，所有元素去源中找，找到就是删除的，找不到的必定能在目数组中找到，即新加的
	for v := range mAll {
		_, exist := mSrc[v]
		if exist {
			deleted = append(deleted, v)
		} else {
			added = append(added, v)
		}
	}

	return deleted, added
}

func limitUser(c *Controller, user api.UserInfo, silentUsers *[]api.UserInfo) {
	c.limitedUsers[user] = LimitInfo{
		end:               time.Now().Unix() + int64(c.config.AutoSpeedLimitConfig.LimitDuration*60),
		currentSpeedLimit: c.config.AutoSpeedLimitConfig.LimitSpeed,
		originSpeedLimit:  user.SpeedLimit,
	}
	c.logger.Printf("Limit User: %s Speed: %d End: %s", c.buildUserTag(&user), c.config.AutoSpeedLimitConfig.LimitSpeed, time.Unix(c.limitedUsers[user].end, 0).Format("01-02 15:04:05"))
	user.SpeedLimit = uint64((c.config.AutoSpeedLimitConfig.LimitSpeed * 1000000) / 8)
	*silentUsers = append(*silentUsers, user)
}

func (c *Controller) userInfoMonitor() (err error) {
	c.monitorMu.Lock()
	defer c.monitorMu.Unlock()

	// Xboard nodes only exchange configuration, usage and online devices.
	if _, nodeOnly := c.apiClient.(*newV2board.APIClient); !nodeOnly {
		// Get server status
		CPU, Mem, Disk, Uptime, err := serverstatus.GetSystemInfo()
		if err != nil {
			c.logger.Print(err)
		}
		err = c.apiClient.ReportNodeStatus(
			&api.NodeStatus{
				CPU:    CPU,
				Mem:    Mem,
				Disk:   Disk,
				Uptime: Uptime,
			})
		if err != nil {
			c.logger.Print(err)
		}
	}
	// Unlock users
	if c.config.AutoSpeedLimitConfig.Limit > 0 && len(c.limitedUsers) > 0 {
		c.logger.Printf("Limited users:")
		toReleaseUsers := make([]api.UserInfo, 0)
		for user, limitInfo := range c.limitedUsers {
			if time.Now().Unix() > limitInfo.end {
				user.SpeedLimit = limitInfo.originSpeedLimit
				toReleaseUsers = append(toReleaseUsers, user)
				c.logger.Printf("User: %s Speed: %d End: nil (Unlimit)", c.buildUserTag(&user), user.SpeedLimit)
				delete(c.limitedUsers, user)
			} else {
				c.logger.Printf("User: %s Speed: %d End: %s", c.buildUserTag(&user), limitInfo.currentSpeedLimit, time.Unix(c.limitedUsers[user].end, 0).Format("01-02 15:04:05"))
			}
		}
		if len(toReleaseUsers) > 0 {
			if err := c.UpdateInboundLimiter(c.Tag, &toReleaseUsers); err != nil {
				c.logger.Print(err)
			}
		}
	}

	// Get User traffic
	var userTraffic []api.UserTraffic
	var counters []sample
	AutoSpeedLimit := int64(c.config.AutoSpeedLimitConfig.Limit)
	now := time.Now()
	elapsed := max(int64(1), int64(now.Sub(c.lastReport).Seconds()))
	c.lastReport = now
	limitedUsers := make([]api.UserInfo, 0)
	for _, user := range *c.userList {
		up, down, upCounter, downCounter := c.getTraffic(c.buildUserTag(&user))
		if up > 0 || down > 0 {
			// Over speed users
			if AutoSpeedLimit > 0 {
				if down > AutoSpeedLimit*1000000*elapsed/8 || up > AutoSpeedLimit*1000000*elapsed/8 {
					if _, ok := c.limitedUsers[user]; !ok {
						if c.config.AutoSpeedLimitConfig.WarnTimes == 0 {
							limitUser(c, user, &limitedUsers)
						} else {
							c.warnedUsers[user] += 1
							if c.warnedUsers[user] > c.config.AutoSpeedLimitConfig.WarnTimes {
								limitUser(c, user, &limitedUsers)
								delete(c.warnedUsers, user)
							}
						}
					}
				} else {
					delete(c.warnedUsers, user)
				}
			}
			userTraffic = append(userTraffic, api.UserTraffic{
				UID:      user.UID,
				Email:    user.Email,
				Upload:   up,
				Download: down})

			if upCounter != nil {
				counters = append(counters, sample{upCounter, up})
			}
			if downCounter != nil {
				counters = append(counters, sample{downCounter, down})
			}
		} else {
			delete(c.warnedUsers, user)
		}
	}
	if len(limitedUsers) > 0 {
		if err := c.UpdateInboundLimiter(c.Tag, &limitedUsers); err != nil {
			c.logger.Print(err)
		}
	}

	if err := c.record(userTraffic, counters); err != nil {
		c.logger.Error(err)
	} else if c.journal != nil {
		if err := c.journal.Flush(c.apiClient); err != nil {
			if errors.Is(err, newV2board.ErrDenied) {
				c.rejectOffline(err)
			}
			c.logger.Warn(err)
		}
	}

	// Report Online info
	if onlineDevice, err := c.GetOnlineDevice(c.Tag); err != nil {
		c.logger.Print(err)
	} else if len(*onlineDevice) > 0 {
		// Only report user has traffic > 100kb to allow ping test
		var result []api.OnlineUser
		var nocountUID = make(map[int]struct{})
		for _, traffic := range userTraffic {
			total := traffic.Upload + traffic.Download
			if total < int64(c.config.DeviceOnlineMinTraffic*1000) {
				nocountUID[traffic.UID] = struct{}{}
			}
		}
		for _, online := range *onlineDevice {
			if _, ok := nocountUID[online.UID]; !ok {
				result = append(result, online)
			}
		}

		if err = c.apiClient.ReportNodeOnlineUsers(&result); err != nil {
			log.Print(err)
		} else {
			log.Printf("Total %d online users, %d Reported", len(*onlineDevice), len(result))
		}
	}

	// Report Illegal user
	if detectResult, err := c.GetDetectResult(c.Tag); err != nil {
		c.logger.Print(err)
	} else if len(*detectResult) > 0 {
		if err = c.apiClient.ReportIllegal(detectResult); err != nil {
			c.logger.Print(err)
		} else {
			c.logger.Printf("Report %d illegal behaviors", len(*detectResult))
		}

	}
	return nil
}

func (c *Controller) buildNodeTag() string {
	return fmt.Sprintf("%s_%s_%d", c.nodeInfo.NodeType, c.config.ListenIP, c.nodeInfo.Port)
}

// func (c *Controller) logPrefix() string {
// 	return fmt.Sprintf("[%s] %s(ID=%d)", c.clientInfo.APIHost, c.nodeInfo.NodeType, c.nodeInfo.NodeID)
// }

// Check Cert
func (c *Controller) certMonitor() error {
	c.monitorMu.Lock()
	defer c.monitorMu.Unlock()
	if c.nodeInfo.EnableTLS && !useREALITY(c.config, c.nodeInfo) && c.config.CertConfig != nil {
		switch c.config.CertConfig.CertMode {
		case "dns", "http", "tls":
			lego, err := mylego.New(c.config.CertConfig)
			if err != nil {
				c.logger.Print(err)
				return nil
			}
			// Xray-core supports the OcspStapling certification hot renew
			_, _, _, err = lego.RenewCert()
			if err != nil {
				c.logger.Print(err)
			}
		}
	}
	return nil
}
