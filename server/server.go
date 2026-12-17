package server

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime/pprof"
	"strconv"
	"sync"

	"github.com/itzg/mc-router/botguard"
	"github.com/itzg/mc-router/lobby"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"
	"k8s.io/client-go/tools/cache"
)

type Server struct {
	ctx                context.Context
	config             *Config
	connector          *Connector
	reloadConfigChan   chan struct{}
	doneChan           chan struct{}
	routesConfigLoader *RoutesConfigLoader
	routes             IRoutes
	webhookScaler      *WebhookScaler
	guard              *botguard.Guard // nil: bot-join protection off
	apiMu              sync.Mutex      // a handover's abort sets api while the signal loop reads it
	api                *ApiServer      // nil until the API serves
	ready              <-chan struct{}
}

func NewServer(ctx context.Context, config *Config) (*Server, error) {
	return newServer(ctx, config, false, prometheus.DefaultRegisterer)
}

// NewServerForHandover is NewServer for a process that takes over in a handover: it
// starts the informers and the bot guard but binds nothing. Its listeners come from
// the old process: UseInheritedListener for the game port, then Run, and ServeApi.
func NewServerForHandover(ctx context.Context, config *Config) (*Server, error) {
	return newServer(ctx, config, true, prometheus.DefaultRegisterer)
}

// newServer builds the server; reg takes the bot guard's and the lobbies'
// metrics (mc-router's /metrics serves the default registry, api_server.go).
func newServer(ctx context.Context, config *Config, handover bool, reg prometheus.Registerer) (*Server, error) {
	if config.DynamicProxyProtocol && (config.ReceiveProxyProtocol || config.UseProxyProtocol) {
		return nil, fmt.Errorf("--dynamic-proxy-protocol cannot be combined with --receive-proxy-protocol or --use-proxy-protocol")
	}

	if config.CpuProfile != "" {
		cpuProfileFile, err := os.Create(config.CpuProfile)
		if err != nil {
			return nil, fmt.Errorf("could not create cpu profile file: %w", err)
		}
		//goland:noinspection GoUnhandledErrorResult
		defer cpuProfileFile.Close()

		logrus.WithField("file", config.CpuProfile).Info("Starting cpu profiling")
		err = pprof.StartCPUProfile(cpuProfileFile)
		if err != nil {
			return nil, fmt.Errorf("could not start cpu profile: %w", err)
		}
		defer pprof.StopCPUProfile()
	}

	var err error

	var autoScaleAllowDenyConfig *AllowDenyConfig = nil
	if config.AutoScale.AllowDeny != "" {
		autoScaleAllowDenyConfig, err = ParseAllowDenyConfig(config.AutoScale.AllowDeny)
		if err != nil {
			return nil, fmt.Errorf("could not parse autoscale allow-deny-list: %w", err)
		}
	}

	metricsBuilder := NewMetricsBuilder(config.MetricsBackend, &config.MetricsBackendConfig)

	routes := NewRoutes(ctx)

	// Bot-join protection (uniz fork): off when no store address is set.
	var botGuard *botguard.Guard
	var botStore *botguard.Store
	var botMetrics *botguard.Metrics
	if config.BotStoreAddr != "" {
		if err := validateBotConfig(config); err != nil {
			return nil, err
		}
		botStore, err = botguard.NewStore(botguard.NewStoreClient(config.BotStoreAddr, config.BotStorePassword))
		if err != nil {
			return nil, err
		}
		botMetrics = botguard.NewMetrics(reg, "mc_router", false)
		botGuard = botguard.New(botguard.Config{Router: "mc-router", Node: config.NodeName,
			Defaults: botguard.LegacySettings(config.BotJavaMitigation, false, config.BotK, config.BotFloor,
				config.ConnectionRateLimit, config.ConnRateLimitPerIP)},
			botStore, botMetrics)
		routes.WithBotTracker(botGuard)
		go botGuard.Run(ctx)
		logrus.WithField("store", config.BotStoreAddr).WithField("node", config.NodeName).
			Info("Bot-join protection on")
	}

	webhookScalerConfigured := config.AutoScale.Webhook.Url != ""
	downScalerEnabled := (config.AutoScale.Down && (config.InKubeCluster || config.KubeConfig != "" || config.InDocker || config.InDockerSwarm)) || webhookScalerConfigured
	downScalerDelay := config.AutoScale.DownAfter
	var downscaler IDownScaler
	if downScalerEnabled {
		downscaler = NewDownScaler(downScalerEnabled, downScalerDelay)
		routes.WithDownScaler(downscaler)

		downscaler.HandleContextDone(ctx)
	}

	// Build the webhook scaler and hand it to the objects that register static
	// routes so they pick up its waker/sleeper. Discovery-based routes
	// (Docker/Kubernetes) supply their own and are unaffected. A nil scaler
	// (unconfigured) is fine: routeFuncs is nil-safe.
	var webhookScaler *WebhookScaler
	if webhookScalerConfigured {
		webhookScaler = NewWebhookScaler(
			config.AutoScale.Webhook.Url,
			config.AutoScale.Webhook.Headers,
			config.AutoScale.Webhook.Timeout,
			config.AutoScale.Webhook.WakeTimeout,
		)
		logrus.WithField("url", config.AutoScale.Webhook.Url).
			Info("Using webhook autoscaler for static routes")
	}

	var routesConfigLoader *RoutesConfigLoader
	if config.Routes.Config != "" {
		routesConfigLoader = NewRoutesConfigLoader(webhookScaler, routes)
		err := routesConfigLoader.Load(config.Routes.Config)
		if err != nil {
			return nil, fmt.Errorf("could not load routes config file: %w", err)
		}

		if config.Routes.ConfigWatch {
			err := routesConfigLoader.WatchForChanges(ctx)
			if err != nil {
				return nil, fmt.Errorf("could not watch for changes to routes config file: %w", err)
			}
		}
	}

	routes.BulkRegister(webhookScaler, config.Mapping)
	if config.Default != "" {
		waker, sleeper, scalingTarget := webhookScaler.routeFuncs("", config.Default)
		routes.SetDefaultRoute(config.Default, scalingTarget, waker, sleeper, "", "")
	}

	connector := NewConnector(ctx, routes, downscaler, metricsBuilder.BuildConnectorMetrics(), config.UseProxyProtocol, config.RecordLogins, autoScaleAllowDenyConfig, config.AutoScale.StatusResetsDownTimer)

	connector.UseBackendDialTimeout(config.BackendDialTimeout)
	var lobbies *Lobbies // nil: no lobby routing
	if botGuard != nil {
		connector.UseBotGuard(botGuard, botStore, botMetrics)
		// Lobbies (uniz fork) need the store: their keys and switches live there.
		// Every lobby stays off until the settings key turns it on.
		lobbies = NewLobbies(config.LobbyWaitingService, config.LobbyBotService)
		lobbyMetrics := lobby.NewMetrics(reg, "mc-router", "mc_router")
		waiting := lobby.NewChecker("waiting", lobbyMetrics, lobbies.target("waiting"))
		bot := lobby.NewChecker("bot", lobbyMetrics, lobbies.target("bot"))
		go waiting.Run(ctx)
		go bot.Run(ctx)
		connector.UseLobbies(lobbies, lobbyMetrics, waiting, bot)
		followLobbySwitches(botGuard, lobbyMetrics)
	}
	connector.UseAsleepMOTD(config.AutoScale.AsleepMOTD)
	connector.UseLoadingMOTD(config.AutoScale.LoadingMOTD)

	clientFilter, err := NewClientFilter(config.ClientsToAllow, config.ClientsToDeny)
	if err != nil {
		return nil, fmt.Errorf("could not create client filter: %w", err)
	}
	connector.UseClientFilter(clientFilter)

	if config.Webhook.Url != "" {
		logrus.WithField("url", config.Webhook.Url).
			WithField("require-user", config.Webhook.RequireUser).
			Info("Using webhook for connection status notifications")
		notifier := NewWebhookNotifier(config.Webhook.Url, config.Webhook.RequireUser, config.Webhook.Timeout, config.Webhook.Events)
		connector.UseConnectionNotifier(notifier)
		routes.WithListener(notifier)
	}

	if config.Ngrok.Token != "" {
		connector.UseNgrok(config.Ngrok)
	}

	if config.ReceiveProxyProtocol || config.DynamicProxyProtocol {
		trustedIpNets := make([]*net.IPNet, 0)
		for _, ip := range config.TrustedProxies {
			_, ipNet, err := net.ParseCIDR(ip)
			if err != nil {
				return nil, fmt.Errorf("could not parse trusted proxy CIDR block: %w", err)
			}
			trustedIpNets = append(trustedIpNets, ipNet)
		}

		if config.DynamicProxyProtocol {
			connector.UseDynamicProxyProtocol(trustedIpNets)
		} else {
			connector.UseReceiveProxyProto(trustedIpNets)
		}
	}

	var api *ApiServer
	if config.ApiBinding != "" && !handover {
		api, err = StartApiServer(ctx, config.ApiBinding, routes, routesConfigLoader, webhookScaler)
		if err != nil {
			return nil, fmt.Errorf("could not start API server: %w", err)
		}
	}

	routeWatchers := make([]RouteFinder, 0)

	if config.InKubeCluster {
		k8sWatcher, err := NewK8sWatcherInCluster()
		if err != nil {
			return nil, fmt.Errorf("could not create in-cluster k8s watcher: %w", err)
		}
		k8sWatcher.WithAutoScale(config.AutoScale.Up, config.AutoScale.Down)
		k8sWatcher.WithNamespace(config.KubeNamespace)
		k8sWatcher.WithLobbies(lobbies)
		routeWatchers = append(routeWatchers, k8sWatcher)
	} else if config.KubeConfig != "" {
		k8sWatcher, err := NewK8sWatcherWithConfig(config.KubeConfig)
		if err != nil {
			return nil, fmt.Errorf("could not create k8s watcher with kube config: %w", err)
		}
		k8sWatcher.WithAutoScale(config.AutoScale.Up, config.AutoScale.Down)
		k8sWatcher.WithNamespace(config.KubeNamespace)
		k8sWatcher.WithLobbies(lobbies)
		routeWatchers = append(routeWatchers, k8sWatcher)
	}

	if config.DockerRefreshInterval != 0 {
		logrus.WithField("value", config.DockerRefreshInterval).
			Warn("--docker-refresh-interval is deprecated and ignored; Docker discovery is now event-driven")
	}

	// TODO convert to RouteFinder
	if config.InDocker {
		watcher := NewDockerWatcher(config.DockerSocket, config.DockerTimeout, config.AutoScale.Up, config.AutoScale.Down, config.DockerApiVersion, routes)
		err = watcher.Start(ctx)
		if err != nil {
			return nil, fmt.Errorf("could not start docker integration: %w", err)
		}
	}

	// TODO convert to RouteFinder
	if config.InDockerSwarm {
		watcher := NewDockerSwarmWatcher(config.DockerSocket, config.DockerTimeout, config.AutoScale.Up, config.AutoScale.Down, config.DockerApiVersion, routes)
		err = watcher.Start(ctx)
		if err != nil {
			return nil, fmt.Errorf("could not start docker swarm integration: %w", err)
		}
	}

	for _, watcher := range routeWatchers {
		err := watcher.Start(ctx, routes)
		if err != nil {
			return nil, fmt.Errorf("could not start route watcher %s: %w", watcher, err)
		}
	}

	var synced []cache.InformerSynced
	for _, watcher := range routeWatchers {
		if w, ok := watcher.(interface{ HasSynced() bool }); ok {
			synced = append(synced, w.HasSynced)
		}
	}
	var settingsLoaded <-chan struct{}
	if botGuard != nil {
		settingsLoaded = botGuard.SettingsLoaded()
	}

	routes.SimplifySRV(config.SimplifySRV)

	err = metricsBuilder.Start(ctx)
	if err != nil {
		return nil, fmt.Errorf("could not start metrics reporter: %w", err)
	}

	return &Server{
		ctx:                ctx,
		config:             config,
		connector:          connector,
		routes:             routes,
		routesConfigLoader: routesConfigLoader,
		webhookScaler:      webhookScaler,
		guard:              botGuard,
		api:                api,
		ready:              waitReady(ctx, synced, settingsLoaded),
		reloadConfigChan:   make(chan struct{}),
		doneChan:           make(chan struct{}),
	}, nil
}

// waitReady returns a channel closed once every informer has synced and the bot
// settings (when settingsLoaded is not nil) have loaded.
func waitReady(ctx context.Context, synced []cache.InformerSynced, settingsLoaded <-chan struct{}) <-chan struct{} {
	ready := make(chan struct{})
	go func() {
		if !cache.WaitForCacheSync(ctx.Done(), synced...) {
			return
		}
		if settingsLoaded != nil {
			select {
			case <-settingsLoaded:
			case <-ctx.Done():
				return
			}
		}
		close(ready)
	}()
	return ready
}

// Ready is closed once the route informers, the StatefulSet informer and the bot
// settings have loaded: before then a wake kicks the player and starts nothing.
func (s *Server) Ready() <-chan struct{} { return s.ready }

// Connector is the game connection handler, for a handover.
func (s *Server) Connector() *Connector { return s.connector }

// Guard is the bot-join guard; nil when the protection is off.
func (s *Server) Guard() *botguard.Guard { return s.guard }

// Api is the API server; nil when there is none or it is not serving yet.
func (s *Server) Api() *ApiServer {
	s.apiMu.Lock()
	defer s.apiMu.Unlock()
	return s.api
}

// ServeApi serves the API on the listener socket f, such as one handed over, and
// closes f. A handover also uses it to bring the API back after an abort.
func (s *Server) ServeApi(f *os.File) error {
	defer f.Close()
	ln, err := net.FileListener(f)
	if err != nil {
		return err
	}
	api, err := StartApiServerOn(s.ctx, ln, s.routes, s.routesConfigLoader, s.webhookScaler)
	if err != nil {
		_ = ln.Close()
		return err
	}
	s.apiMu.Lock()
	s.api = api
	s.apiMu.Unlock()
	return nil
}

// ReloadConfig indicates that an external request, such as a SIGHUP,
// is requesting the routes config file to be reloaded, if enabled
func (s *Server) ReloadConfig() {
	s.reloadConfigChan <- struct{}{}
}

// AcceptConnection provides a way to externally supply a connection to consume
// Notes:
// - this will bypass rate limiting
// - this function returns immediately by starting its own go routine to handle the connection
func (s *Server) AcceptConnection(conn net.Conn) {
	logrus.
		WithField("remoteAddr", conn.RemoteAddr()).
		Debug("Accepting connection from external source")
	s.connector.AcceptConnection(conn)
}

func (s *Server) WithRoutesListener(listener RoutesListener) {
	s.routes.WithListener(listener)
}

// Run will run the server until the context is done or a fatal error occurs, so this should be
// in a go routine.
func (s *Server) Run() {
	connRateLimit, connRateLimitPerIP := s.config.ConnectionRateLimit, s.config.ConnRateLimitPerIP
	if s.guard != nil {
		// the store's settings key overrides the flags; a handover's Reload has read it
		st := s.guard.Settings()
		connRateLimit, connRateLimitPerIP = st.ConnRateLimit, st.ConnRateLimitPerIP
	}
	err := s.connector.StartAcceptingConnections(
		net.JoinHostPort("", strconv.Itoa(s.config.Port)),
		connRateLimit,
		connRateLimitPerIP,
		s.config.MetricsRateLimitPeriod,
	)
	if err != nil {
		logrus.WithError(err).Error("Could not start accepting connections")
		return
	}
	if s.guard != nil {
		followGuardRates(s.guard, s.connector.connRateLimiter)
	}

	for {
		select {
		case <-s.reloadConfigChan:
			if err := s.routesConfigLoader.Reload(); err != nil {
				logrus.WithError(err).
					Error("Could not re-read the routes config file")
			}

		case <-s.ctx.Done():
			logrus.Info("Router server stopping. Waiting for connections to complete...")
			s.connector.WaitForConnections()
			logrus.Info("Router server stopped")
			return
		}
	}

}

// validateBotConfig checks the bot-join flags when the protection is on.
func validateBotConfig(config *Config) error {
	if config.NodeName == "" {
		return fmt.Errorf("--bot-store-addr needs --node-name (NODE_NAME)")
	}
	// the same ranges the API enforces on the settings key
	if !(config.BotK >= 2 && config.BotK <= 20) { // written so NaN fails too
		return fmt.Errorf("--bot-k must be between 2 and 20, got %v", config.BotK)
	}
	if !(config.BotFloor >= 1 && config.BotFloor <= 100) {
		return fmt.Errorf("--bot-floor must be between 1 and 100, got %d", config.BotFloor)
	}
	return nil
}

// followGuardRates applies the guard's connection rate limits to l now (OnSettings
// replays them) and after each settings poll that changes them.
func followGuardRates(g *botguard.Guard, l *connRateLimiter) {
	g.OnSettings(func(st botguard.Settings) {
		if !l.SetRates(st.ConnRateLimit, st.ConnRateLimitPerIP) {
			return // another setting changed
		}
		logrus.WithField("perSecond", st.ConnRateLimit).WithField("perSecondPerIP", st.ConnRateLimitPerIP).
			Info("Limiting new connections")
	})
}

// followLobbySwitches keeps the lobby_switch gauges on the settings key's
// switches, as a second settings subscriber (followGuardRates is the first).
func followLobbySwitches(g *botguard.Guard, m *lobby.Metrics) {
	g.OnSettings(func(st botguard.Settings) {
		for name, on := range map[string]bool{"waiting": st.Lobby.JavaWaiting, "bot": st.Lobby.Bot} {
			v := 0.0
			if on {
				v = 1
			}
			m.Switch.WithLabelValues(name).Set(v)
		}
	})
}
