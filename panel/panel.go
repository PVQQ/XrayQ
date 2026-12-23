package panel

import (
	"context"
	"errors"
	"log"
	"sync"

	"xrayq/api/bunpanel"
	"xrayq/api/gov2panel"
	"xrayq/api/newV2board"
	"xrayq/app/mydispatcher"
	"xrayq/common/compat"

	"dario.cat/mergo"
	"github.com/r3labs/diff/v2"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf"

	"xrayq/api"
	"xrayq/api/pmpanel"
	"xrayq/api/proxypanel"
	"xrayq/api/sspanel"
	"xrayq/api/v2raysocks"
	_ "xrayq/cmd/distro/all"
	"xrayq/service"
	"xrayq/service/controller"
)

// Panel Structure
type Panel struct {
	access      sync.Mutex
	panelConfig *Config
	files       compat.JSONFiles
	Server      *core.Instance
	cancelCore  context.CancelFunc
	Service     []service.Service
	Running     bool
}

func New(panelConfig *Config) *Panel {
	return &Panel{panelConfig: panelConfig, files: make(compat.JSONFiles)}
}

// RestartCopy constructs a new instance from a retired panel. Do not reread
// JSON that may have been edited in place along with the YAML file.
func (p *Panel) RestartCopy() *Panel {
	return &Panel{panelConfig: p.panelConfig, files: p.files}
}

func (p *Panel) loadCore(ctx context.Context, panelConfig *Config) *core.Instance {
	// Log Config
	coreLogConfig := &conf.LogConfig{}
	logConfig := getDefaultLogConfig()
	if panelConfig.LogConfig != nil {
		if _, err := diff.Merge(logConfig, panelConfig.LogConfig, logConfig); err != nil {
			log.Panicf("Read Log config failed: %s", err)
		}
	}
	coreLogConfig.LogLevel = logConfig.Level
	coreLogConfig.AccessLog = logConfig.AccessPath
	coreLogConfig.ErrorLog = logConfig.ErrorPath

	var geo mydispatcher.GeoConfig
	if err := p.files.ReadJSON(panelConfig.DnsConfigPath, &geo.DNS); err != nil {
		log.Panic(err)
	}
	if err := p.files.ReadJSON(panelConfig.RouteConfigPath, &geo.Route); err != nil {
		log.Panic(err)
	}
	// Custom Inbound config
	coreCustomInboundConfig, filters, err := p.files.LoadInbounds(panelConfig.InboundConfigPath)
	if err != nil {
		log.Panic(err)
	}
	var inBoundConfig []*core.InboundHandlerConfig
	for _, config := range coreCustomInboundConfig {
		oc, err := config.Build()
		if err != nil {
			log.Panicf("Failed to understand Inbound config, Please check: https://xtls.github.io/config/inbound.html for help: %s", err)
		}
		inBoundConfig = append(inBoundConfig, oc)
	}
	// Custom Outbound config
	coreCustomOutboundConfig, policies, err := p.files.LoadOutbounds(panelConfig.OutboundConfigPath)
	if err != nil {
		log.Panic(err)
	}
	var outBoundConfig []*core.OutboundHandlerConfig
	for _, config := range coreCustomOutboundConfig {
		oc, err := config.Build()
		if err != nil {
			log.Panicf("Failed to understand Outbound config, Please check: https://xtls.github.io/config/outbound.html for help: %s", err)
		}
		outBoundConfig = append(outBoundConfig, oc)
	}
	// Policy config
	levelPolicyConfig := parseConnectionConfig(panelConfig.ConnectionConfig)
	corePolicyConfig := &conf.PolicyConfig{}
	corePolicyConfig.Levels = map[uint32]*conf.Policy{0: levelPolicyConfig}
	policyConfig, _ := corePolicyConfig.Build()
	// Build Core Config
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(coreLogConfig.Build()),
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(policyConfig),
			serial.ToTypedMessage(&mydispatcher.Config{}),
		},
		Inbound:  inBoundConfig,
		Outbound: outBoundConfig,
	}
	geo.Policies, geo.Filters = policies, filters
	server, err := core.NewWithContext(mydispatcher.WithGeo(ctx, &geo), config)
	if err != nil {
		log.Panicf("failed to create instance: %s", err)
	}
	log.Printf("Xray Core Version: %s", core.Version())

	return server
}

// ReloadGeo does not stop controllers, listeners or the traffic counters.
func (p *Panel) ReloadGeo(verify func() error) error {
	p.access.Lock()
	defer p.access.Unlock()
	if !p.Running {
		return errors.New("panel is not active")
	}
	return p.Server.GetFeature(routing.DispatcherType()).(*mydispatcher.DefaultDispatcher).ReloadGeo(verify)
}

// Start the panel
func (p *Panel) Start() {
	p.access.Lock()
	defer p.access.Unlock()
	log.Print("Start the panel..")
	// Read every configured token before starting listeners or panel clients.
	credentials := make([]*api.Config, len(p.panelConfig.NodesConfig))
	for i, node := range p.panelConfig.NodesConfig {
		cfg, err := node.ResolvedAPIConfig()
		if err != nil {
			log.Panicf("Nodes[%d]: %v", i, err)
		}
		credentials[i] = cfg
	}
	// Load Core
	ctx, cancel := context.WithCancel(context.Background())
	p.cancelCore = cancel
	server := p.loadCore(ctx, p.panelConfig)
	// A failed Start can leave an earlier listener bound. Keep the server
	// reachable so a rejected reload can release all partial resources.
	p.Server = server
	if err := server.Start(); err != nil {
		log.Panicf("Failed to start instance: %s", err)
	}

	// Load Nodes config
	for i, nodeConfig := range p.panelConfig.NodesConfig {
		apiConfig := credentials[i]
		var apiClient api.API
		switch nodeConfig.PanelType {
		case "SSpanel":
			apiClient = sspanel.New(apiConfig)
		case "Xboard":
			apiClient = newV2board.NewXboard(apiConfig)
		case "NewV2board", "V2board":
			apiClient = newV2board.New(apiConfig)
		case "PMpanel":
			apiClient = pmpanel.New(apiConfig)
		case "Proxypanel":
			apiClient = proxypanel.New(apiConfig)
		case "V2RaySocks":
			apiClient = v2raysocks.New(apiConfig)
		case "GoV2Panel":
			apiClient = gov2panel.New(apiConfig)
		case "BunPanel":
			apiClient = bunpanel.New(apiConfig)
		default:
			log.Panicf("Unsupport panel type: %s", nodeConfig.PanelType)
		}
		var controllerService service.Service
		// Register controller service
		controllerConfig := getDefaultControllerConfig()
		if nodeConfig.ControllerConfig != nil {
			if err := mergo.Merge(controllerConfig, nodeConfig.ControllerConfig, mergo.WithOverride); err != nil {
				log.Panicf("Read Controller Config Failed")
			}
		}
		controllerService = controller.New(server, apiClient, controllerConfig, nodeConfig.PanelType)
		p.Service = append(p.Service, controllerService)

	}

	// Start all the service
	for _, s := range p.Service {
		err := s.Start()
		if err != nil {
			log.Panicf("Panel Start failed: %s", err)
		}
	}
	p.Running = true
	return
}

// Close the panel
func (p *Panel) Close() {
	p.access.Lock()
	defer p.access.Unlock()
	// Closing listeners alone leaves established sessions forwarding after
	// their controller has stopped collecting traffic. Cancel this generation
	// before the controllers shut down.
	if p.cancelCore != nil {
		p.cancelCore()
		p.cancelCore = nil
	}
	for _, s := range p.Service {
		err := s.Close()
		if err != nil {
			log.Panicf("Panel Close failed: %s", err)
		}
	}
	p.Service = nil
	if p.Server != nil {
		p.Server.Close()
	}
	p.Running = false
	return
}

func parseConnectionConfig(c *ConnectionConfig) (policy *conf.Policy) {
	connectionConfig := getDefaultConnectionConfig()
	if c != nil {
		if _, err := diff.Merge(connectionConfig, c, connectionConfig); err != nil {
			log.Panicf("Read ConnectionConfig failed: %s", err)
		}
	}
	policy = &conf.Policy{
		StatsUserUplink:   true,
		StatsUserDownlink: true,
		Handshake:         &connectionConfig.Handshake,
		ConnectionIdle:    &connectionConfig.ConnIdle,
		UplinkOnly:        &connectionConfig.UplinkOnly,
		DownlinkOnly:      &connectionConfig.DownlinkOnly,
		BufferSize:        &connectionConfig.BufferSize,
	}

	return
}
