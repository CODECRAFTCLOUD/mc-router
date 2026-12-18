package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/avast/retry-go/v5"
	"github.com/pires/go-proxyproto"
	"golang.ngrok.com/ngrok"
	"golang.ngrok.com/ngrok/config"

	"github.com/itzg/mc-router/mcproto"
	"github.com/sirupsen/logrus"
)

const (
	handshakeTimeout = 5 * time.Second
	// backendDialTimeout bounds how long we wait to establish the TCP
	// connection to a backend. Without it, dialing a Service whose backing
	// StatefulSet is scaled to 0 (no endpoints) can hang on the OS SYN-retry
	// timeout (~30s) — long enough that a client's server-list ping gives up
	// before the auto-scale asleep MOTD is served from the dial-failure
	// fallback below. A healthy backend accepts the TCP connection almost
	// instantly, so this bound only trips on unreachable/asleep backends.
	// Overridable via --backend-dial-timeout: operators whose backends are
	// reachable faster (e.g. on-cluster Services) can lower it so the asleep
	// MOTD / scale-up fallback fires sooner.
	defaultBackendDialTimeout = 2 * time.Second
)

const (
	backendReadyRetryDelay     = 500 * time.Millisecond
	backendReadyConnectTimeout = 250 * time.Millisecond
	backendReadyRetryMaxDelay  = 1 * time.Second
)

var noDeadline time.Time

type ActiveConnections struct {
	sync.RWMutex
	// activeConnections key is either a backend address or scaling target key depending on metrics usage
	activeConnections map[string]int
}

func NewActiveConnections() *ActiveConnections {
	return &ActiveConnections{
		activeConnections: make(map[string]int),
	}
}

func (sm *ActiveConnections) Increment(key string) {
	sm.Lock()
	defer sm.Unlock()
	if _, ok := sm.activeConnections[key]; !ok {
		sm.activeConnections[key] = 1
		return
	}
	sm.activeConnections[key] += 1
}

func (sm *ActiveConnections) Decrement(key string) {
	sm.Lock()
	defer sm.Unlock()
	if activeConnections, ok := sm.activeConnections[key]; ok && activeConnections <= 0 {
		sm.activeConnections[key] = 0
		return
	}
	sm.activeConnections[key] -= 1
}

func (sm *ActiveConnections) GetCount(backendAddress string) int {
	sm.Lock()
	defer sm.Unlock()
	if activeConnections, ok := sm.activeConnections[backendAddress]; ok {
		return activeConnections
	}
	return 0
}

func NewConnector(ctx context.Context, routes IRoutes, downScaler IDownScaler, metrics ConnectorMetrics, sendProxyProto bool, recordLogins bool, autoScaleUpAllowDenyConfig *AllowDenyConfig, statusResetsDownTimer bool) *Connector {

	return &Connector{
		ctx:                        ctx,
		routes:                     routes,
		downScaler:                 downScaler,
		metrics:                    metrics,
		sendProxyProto:             sendProxyProto,
		connectionsCond:            sync.NewCond(&sync.Mutex{}),
		recordLogins:               recordLogins,
		autoScaleUpAllowDenyConfig: autoScaleUpAllowDenyConfig,
		statusResetsDownTimer:      statusResetsDownTimer,
		activeConnections:          NewActiveConnections(),
		scaleActiveConnections:     NewActiveConnections(),
		wakingServers:              NewActiveConnections(),
		backendDialTimeout:         defaultBackendDialTimeout,
	}
}

// UseBackendDialTimeout overrides the timeout for establishing the TCP
// connection to a backend (values <= 0 keep the default). Backends that are
// reachable quickly — e.g. on-cluster Services — can use a shorter timeout so
// the asleep-MOTD / scale-up fallback fires promptly on a scaled-to-zero
// backend instead of waiting the full default.
func (c *Connector) UseBackendDialTimeout(d time.Duration) {
	if d > 0 {
		c.backendDialTimeout = d
	}
}

type NgrokConnector struct {
	token      string
	remoteAddr string
}

type Connector struct {
	ctx    context.Context
	state  mcproto.State
	routes IRoutes
	// downScaler is used to scale up and down the number of backend connections. nil if disabled.
	downScaler                 IDownScaler
	statusResetsDownTimer      bool
	metrics                    ConnectorMetrics
	sendProxyProto             bool
	receiveProxyProto          bool
	dynamicProxyProto          bool
	recordLogins               bool
	trustedProxyNets           []*net.IPNet
	totalActiveConnections     int32
	activeConnections          *ActiveConnections
	scaleActiveConnections     *ActiveConnections
	wakingServers              *ActiveConnections
	connectionsCond            *sync.Cond
	ngrok                      NgrokConnector
	clientFilter               *ClientFilter
	autoScaleUpAllowDenyConfig *AllowDenyConfig
	connectionNotifier         ConnectionNotifier
	asleepMOTD                 string
	loadingMOTD                string
	backendDialTimeout         time.Duration
	connRateLimiter            *connRateLimiter
	bot                        *botJoin // nil: bot-join protection off
	lobby                      *lobbies // nil: no lobby routing (lobbyjoin.go)

	// zero-drop handover (uniz fork), guarded by sessMu
	sessMu            sync.Mutex
	sessions          map[*Session]struct{}
	handshakes        map[net.Conn]struct{} // connections before the clean point
	listener          net.Listener
	keptListener      *os.File // StopAccepting's dup, for ResumeAccepting
	acceptDone        chan struct{}
	stopped           bool
	onCopyPhase       func(*Session)
	lateHooks         int      // OnCopyPhase calls still running
	inheritedListener *os.File // set before createListener; not guarded
}

func (c *Connector) UseConnectionNotifier(notifier ConnectionNotifier) {
	c.connectionNotifier = notifier
}

func (c *Connector) UseClientFilter(filter *ClientFilter) {
	c.clientFilter = filter
}

func (c *Connector) StartAcceptingConnections(listenAddress string, connRateLimit, connRateLimitPerIP int, metricsPeriod time.Duration) error {
	ln, err := c.createListener(listenAddress)
	if err != nil {
		return err
	}

	c.connRateLimiter = newConnRateLimiter(connRateLimit, connRateLimitPerIP)
	logrus.
		WithField("perSecond", connRateLimit).
		WithField("perSecondPerIP", connRateLimitPerIP).
		Info("Limiting new connections")

	go c.acceptConnections(ln, metricsPeriod)

	return nil
}

func (c *Connector) createListener(listenAddress string) (net.Listener, error) {
	if c.ngrok.token != "" {
		ngrokTun, err := ngrok.Listen(c.ctx,
			config.TCPEndpoint(
				config.WithRemoteAddr(c.ngrok.remoteAddr),
			),
			ngrok.WithAuthtoken(c.ngrok.token),
		)
		if err != nil {
			logrus.WithError(err).Fatal("Unable to start ngrok tunnel")
			return nil, err
		}
		logrus.WithField("ngrokUrl", ngrokTun.URL()).Info("Listening for Minecraft client connections via ngrok tunnel")
		return ngrokTun, nil
	}

	listener, err := c.openListener(listenAddress)
	if err != nil {
		logrus.WithError(err).Fatal("Unable to start listening")
		return nil, err
	}
	logrus.WithField("listenAddress", listenAddress).Info("Listening for Minecraft client connections")

	return c.wrapListener(listener), nil
}

// wrapListener applies the PROXY protocol listener when it is configured.
func (c *Connector) wrapListener(listener net.Listener) net.Listener {
	if c.receiveProxyProto {
		proxyListener := &proxyproto.Listener{
			Listener:   listener,
			ConnPolicy: c.createProxyProtoPolicy(),
		}
		logrus.Info("Using PROXY protocol listener")
		return proxyListener
	}

	return listener
}

func (c *Connector) createProxyProtoPolicy() proxyproto.ConnPolicyFunc {
	return func(connPolicyOptions proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
		trustedIpNets := c.trustedProxyNets

		if len(trustedIpNets) == 0 {
			logrus.Debug("No trusted proxy networks configured, using the PROXY header by default")
			return proxyproto.USE, nil
		}

		upstream := connPolicyOptions.Upstream
		upstreamIP := upstream.(*net.TCPAddr).IP
		for _, ipNet := range trustedIpNets {
			if ipNet.Contains(upstreamIP) {
				logrus.WithField("upstream", upstream).Debug("IP is in trusted proxies, using the PROXY header")
				return proxyproto.USE, nil
			}
		}

		logrus.WithField("upstream", upstream).Debug("IP is not in trusted proxies, discarding PROXY header")
		return proxyproto.IGNORE, nil
	}
}

// proxyHeaderTo is the PROXY v2 header a backend dial sends for clientAddr,
// with our end of the client's connection as the destination.
func proxyHeaderTo(frontendConn net.Conn, clientAddr net.Addr) (*proxyproto.Header, error) {
	// Determine transport protocol for the PROXY header by "analyzing" the frontend connection's address
	transportProtocol := proxyproto.TCPv4
	ourHostIpPart, _, err := net.SplitHostPort(frontendConn.LocalAddr().String())
	if err != nil {
		return nil, err
	}
	ourFrontendIp := net.ParseIP(ourHostIpPart)
	if ourFrontendIp.To4() == nil {
		transportProtocol = proxyproto.TCPv6
	}
	return &proxyproto.Header{
		Version:           2,
		Command:           proxyproto.PROXY,
		TransportProtocol: transportProtocol,
		SourceAddr:        clientAddr,
		DestinationAddr:   frontendConn.LocalAddr(), // our end of the client's connection
	}, nil
}

func frontendProxyHeader(conn net.Conn) *proxyproto.Header {
	if proxyConn, ok := conn.(*proxyproto.Conn); ok {
		return proxyConn.ProxyHeader()
	}
	return nil
}

func (c *Connector) WaitForConnections() {
	c.connectionsCond.L.Lock()
	defer c.connectionsCond.L.Unlock()

	for {
		count := atomic.LoadInt32(&c.totalActiveConnections)
		if count > 0 {
			logrus.Infof("Waiting on %d connection(s)", count)
			c.connectionsCond.Wait()
		} else {
			return
		}
	}
}

// AcceptConnection provides a way to externally supply a connection to consume.
func (c *Connector) AcceptConnection(conn net.Conn) {
	go c.HandleConnection(conn)
}

func (c *Connector) acceptConnections(ln net.Listener, metricsPeriod time.Duration) {
	done, ok := c.registerListener(ln)
	if !ok {
		_ = ln.Close()
		return
	}
	c.acceptLoop(ln, done, metricsPeriod)
}

// registerListener makes ln the listener StopAccepting stops; false once stopped.
func (c *Connector) registerListener(ln net.Listener) (done chan struct{}, ok bool) {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	if c.stopped {
		return nil, false
	}
	done = make(chan struct{})
	c.listener, c.acceptDone = ln, done
	return done, true
}

// acceptLoop accepts on ln, registered with done, until ctx ends or StopAccepting.
func (c *Connector) acceptLoop(ln net.Listener, done chan struct{}, metricsPeriod time.Duration) {
	//noinspection GoUnhandledErrorResult
	defer ln.Close()
	defer close(done)

	if metricsPeriod > 0 {
		go c.rateLimitMetrics(metricsPeriod)
	}

	// The accept loop is never throttled — see connRateLimiter. Draining the
	// kernel's accept queue promptly is what keeps a flood from queueing ahead
	// of legitimate joins; over-limit connections are dropped in
	// HandleConnection once the source is known.
	for {
		select {
		case <-c.ctx.Done():
			return
		default:
		}

		conn, err := ln.Accept()
		if err != nil {
			if c.ctx.Err() != nil || c.acceptStopped(ln) {
				return
			}
			logrus.WithError(err).Error("Failed to accept connection")
			// A persistent accept error (fd exhaustion, listener wedged) would
			// otherwise spin this loop at full CPU.
			time.Sleep(10 * time.Millisecond)
			continue
		}

		// counted here, not in the goroutine, so WaitHandshakes right after StopAccepting sees it
		c.trackHandshake(conn)
		go c.HandleConnection(conn)
	}
}

func (c *Connector) rateLimitMetrics(period time.Duration) {
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			if c.connRateLimiter == nil {
				continue
			}
			if tokens, ok := c.connRateLimiter.globalTokens(); ok {
				c.metrics.SetRateLimitAvailable(int64(tokens))
			}
		}
	}
}

func (c *Connector) HandleConnection(frontendConn net.Conn) {
	c.metrics.IncrementConnectionsFrontend()
	c.trackHandshake(frontendConn)
	defer c.leaveHandshake(frontendConn)
	// a handed-over session's conn stays open: its fd now belongs to the adopting process
	handedOver := false
	defer func() {
		if !handedOver {
			_ = frontendConn.Close()
		}
	}()

	clientAddr := frontendConn.RemoteAddr()

	if tcpAddr, ok := clientAddr.(*net.TCPAddr); ok {
		if c.clientFilter != nil {
			allow := c.clientFilter.Allow(tcpAddr.AddrPort())
			if !allow {
				logrus.WithField("client", clientAddr).Debug("Client is blocked")
				return
			}
		}

		if c.connRateLimiter != nil {
			allow, scope, logIt := c.connRateLimiter.allow(tcpAddr.AddrPort().Addr(), time.Now())
			if !allow {
				c.metrics.IncrementErrors("rate_limited")
				if logIt {
					logrus.
						WithField("client", clientAddr).
						WithField("scope", scope).
						Warn("Connection rate limit exceeded, dropping connection")
				}
				return
			}
		}
	} else {
		logrus.WithField("client", clientAddr).Warn("Remote address is not a TCP address, skipping filtering")
	}

	logrus.
		WithField("client", clientAddr).
		Debug("Got connection")
	defer logrus.WithField("client", clientAddr).Debug("Closing frontend connection")

	// Tee-off the inspected content to a buffer so that we can retransmit it to the backend connection
	inspectionBuffer := new(bytes.Buffer)
	inspectionReader := io.TeeReader(frontendConn, inspectionBuffer)

	bufferedReader := bufio.NewReader(inspectionReader)

	if err := frontendConn.SetReadDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		logrus.
			WithError(err).
			WithField("client", clientAddr).
			Error("Failed to set read deadline")
		c.metrics.IncrementErrors("read_deadline")
		return
	}
	packet, err := mcproto.ReadPacket(bufferedReader, clientAddr, c.state)
	if err != nil {
		logrus.WithError(err).WithField("clientAddr", clientAddr).Error("Failed to read packet")
		c.metrics.IncrementErrors("read")
		return
	}

	logrus.
		WithField("client", clientAddr).
		WithField("length", packet.Length).
		WithField("packetID", packet.PacketID).
		Debug("Got packet")

	if packet.PacketID == mcproto.PacketIdHandshake {
		handshake, err := mcproto.DecodeHandshake(packet.Data)
		if err != nil {
			logrus.WithError(err).WithField("clientAddr", clientAddr).
				Error("Failed to read handshake")
			c.metrics.IncrementErrors("read")
			return
		}

		logrus.
			WithField("client", clientAddr).
			WithField("handshake", handshake).
			WithField("nextState", handshake.NextState).
			Debug("Got handshake")

		var playerInfo *PlayerInfo = nil
		if handshake.NextState == mcproto.StateLogin || handshake.NextState == mcproto.StateTransfer {
			playerInfo, err = c.readPlayerInfo(handshake.ProtocolVersion, bufferedReader, clientAddr, mcproto.StateLogin)
			if err != nil {
				if errors.Is(err, io.EOF) {
					logrus.
						WithError(err).
						WithField("clientAddr", clientAddr).
						WithField("player", playerInfo).
						Warn("Truncated buffer while reading player info")
				} else {
					logrus.
						WithError(err).
						WithField("clientAddr", clientAddr).
						Error("Failed to read user info")
					c.metrics.IncrementErrors("read")
					return
				}
			}
			logrus.
				WithField("client", clientAddr).
				WithField("player", playerInfo).
				Debug("Got user info")
		}

		handedOver = c.findAndConnectBackend(frontendConn, clientAddr, inspectionBuffer, packet.Length, handshake.ServerAddress, playerInfo, handshake.NextState, false, int(handshake.ProtocolVersion))

	} else if packet.PacketID == mcproto.PacketIdLegacyServerListPing {
		handshake, ok := packet.Data.(*mcproto.LegacyServerListPing)
		if !ok {
			logrus.
				WithField("client", clientAddr).
				WithField("packet", packet).
				Warn("Unexpected data type for PacketIdLegacyServerListPing")
			c.metrics.IncrementErrors("unexpected_content")
			return
		}

		logrus.
			WithField("client", clientAddr).
			WithField("handshake", handshake).
			Debug("Got legacy server list ping")

		serverAddress := handshake.ServerAddress

		handedOver = c.findAndConnectBackend(frontendConn, clientAddr, inspectionBuffer, 0, serverAddress, nil, mcproto.StateStatus, true, 0)
	} else {
		logrus.
			WithField("client", clientAddr).
			WithField("packetID", packet.PacketID).
			Error("Unexpected packetID, expected handshake")
		c.metrics.IncrementErrors("unexpected_content")
		return
	}
}

// serveStatus writes a predefined status JSON and optionally handles ping/pong
func (c *Connector) serveStatus(frontendConn net.Conn, reader *bufio.Reader, serverAddress string, clientProtocol int, wakeable bool) {
	motd := ""
	loading := c.isWakeInProgress(serverAddress)
	if loading {
		motd = c.getLoadingMOTD(serverAddress, wakeable)
	} else {
		motd = c.getAsleepMOTD(serverAddress, wakeable)
	}
	if motd == "" {
		return
	}
	description := map[string]interface{}{"text": motd}
	if clientProtocol >= minHexColorProtocol {
		if component := c.motdComponent(serverAddress, loading); component != "" {
			var parsed map[string]interface{}
			if json.Unmarshal([]byte(component), &parsed) == nil {
				description = parsed
			}
		}
	}

	// Consume Status Request (0x00) if present; some clients may send Ping (0x01) directly
	_ = frontendConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	firstPkt, err := mcproto.ReadPacket(reader, frontendConn.RemoteAddr(), mcproto.StateStatus)
	var pingPending bool
	var pingVal int64
	if err == nil && firstPkt != nil {
		if firstPkt.PacketID == mcproto.PacketIdPingRequest {
			if payload, ok := firstPkt.Data.(*mcproto.PingPayload); ok {
				pingPending = true
				pingVal = payload.Timestamp
				logrus.WithFields(logrus.Fields{
					"client":   frontendConn.RemoteAddr(),
					"ping_val": pingVal,
				}).Debug("Predefined status: received immediate ping")
			}
		}
		// else 0x00 is the normal status request; proceed to write response
	} else if err != nil {
		logrus.WithFields(logrus.Fields{
			"client": frontendConn.RemoteAddr(),
			"error":  err,
		}).Warn("Predefined status: error reading initial status packet")
	}

	// Build and write Status Response
	viName, viProto := c.getVersionInfo(serverAddress, clientProtocol)
	var status mcproto.StatusResponse
	status.Version.Name = viName
	status.Version.Protocol = viProto
	status.Players.Max = 1
	status.Players.Online = 0
	status.Description = description

	// Write Status Response
	_ = frontendConn.SetWriteDeadline(time.Now().Add(handshakeTimeout))
	if err := mcproto.WriteStatusFromStruct(frontendConn, status); err != nil {
		logrus.WithError(err).Warn("Failed to write predefined status response")
		return
	}

	// If we didn't already get a ping, briefly wait for one
	if !pingPending {
		_ = frontendConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if nextPkt, err2 := mcproto.ReadPacket(reader, frontendConn.RemoteAddr(), mcproto.StateStatus); err2 == nil && nextPkt != nil {
			if nextPkt.PacketID == mcproto.PacketIdPingRequest {
				if payload, ok := nextPkt.Data.(*mcproto.PingPayload); ok {
					pingPending = true
					pingVal = payload.Timestamp
					logrus.WithFields(logrus.Fields{
						"client":   frontendConn.RemoteAddr(),
						"ping_val": pingVal,
					}).Debug("Predefined status: received ping after status")
				}
			}
		} else if err2 != nil {
			logrus.WithFields(logrus.Fields{
				"client": frontendConn.RemoteAddr(),
				"error":  err2,
			}).Debug("Predefined status: error/timeout reading ping after status")
		}
	}
	if pingPending {
		if err := mcproto.WritePongPacket(frontendConn, pingVal); err != nil {
			logrus.WithFields(logrus.Fields{
				"client": frontendConn.RemoteAddr(),
				"error":  err,
			}).Warn("Predefined status: failed to write pong")
		} else {
			logrus.WithFields(logrus.Fields{
				"client":   frontendConn.RemoteAddr(),
				"ping_val": pingVal,
			}).Debug("Predefined status: wrote pong")
		}
	} else {
		logrus.WithFields(logrus.Fields{
			"client": frontendConn.RemoteAddr(),
		}).Debug("Predefined status: no ping received, closing")
	}
}

// serveLegacyStatus writes a simple legacy SLP response and closes the connection
func (c *Connector) serveLegacyStatus(frontendConn net.Conn, serverAddress string, wakeable bool) {
	motd := ""
	if c.isWakeInProgress(serverAddress) {
		motd = c.getLoadingMOTD(serverAddress, wakeable)
	} else {
		motd = c.getAsleepMOTD(serverAddress, wakeable)
	}
	if motd == "" {
		return
	}
	_ = frontendConn.SetWriteDeadline(time.Now().Add(handshakeTimeout))
	// 127 protocol for legacy response per spec; version name and motd from predefined JSON if available
	// write a basic response: protocol=127, version="1.7+", motd, online=0, max=1
	if err := mcproto.WriteLegacySLPResponse(frontendConn, 127, "1.7+", motd, 0, 1); err != nil {
		logrus.WithError(err).Warn("Failed to write legacy SLP response")
	}
}

func (c *Connector) readPlayerInfo(protocolVersion mcproto.ProtocolVersion, bufferedReader *bufio.Reader, clientAddr net.Addr, state mcproto.State) (*PlayerInfo, error) {
	loginPacket, err := mcproto.ReadPacket(bufferedReader, clientAddr, state)
	if err != nil {
		return nil, fmt.Errorf("failed to read login packet: %w", err)
	}

	if loginPacket.PacketID == mcproto.PacketIdLogin {
		loginStart, err := mcproto.DecodeLoginStart(protocolVersion, loginPacket.Data)
		if err != nil {
			return nil, fmt.Errorf("failed to decode login start: %w", err)
		}
		return &PlayerInfo{
			Name: loginStart.Name,
			Uuid: loginStart.PlayerUuid,
		}, nil
	} else {
		return nil, fmt.Errorf("expected login packet, got %d", loginPacket.PacketID)
	}
}

func sanitizeUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "")
}

func (c *Connector) cleanupBackendConnection(
	clientAddr net.Addr,
	serverAddress string,
	playerInfo *PlayerInfo,
	backendHostPort string,
	scalingTarget ScalingTarget,
	cleanupMetrics bool,
	checkScaleDown bool,
) {
	if c.connectionNotifier != nil {
		err := c.connectionNotifier.NotifyDisconnected(c.ctx, clientAddr, serverAddress, playerInfo, backendHostPort)
		if err != nil {
			logrus.WithError(err).Warn("failed to notify disconnected")
		}
	}

	if cleanupMetrics {
		c.uncountActive(serverAddress, backendHostPort, scalingTarget, playerInfo)
	}
	logrus.
		WithField("client", clientAddr).
		WithField("backendHostPort", backendHostPort).
		WithField("player", playerInfo).
		WithField("connectionCount", c.activeConnections.GetCount(backendHostPort)).
		Info("Closed connection to backend")
	if scalingTarget != nil && checkScaleDown {
		scaleCount := c.scaleActiveConnections.GetCount(scalingTarget.ScalingKey())
		logrus.WithField("scalingTarget", scalingTarget).
			WithField("scaleActiveConnections", scaleCount).
			Debug("Evaluating scale-down after connection close")
		if c.downScaler != nil && scaleCount <= 0 {
			c.downScaler.Start(c.ctx, scalingTarget, c.routes)
		}
	}
	c.connectionsCond.Signal()
}

func (c *Connector) findAndConnectBackend(frontendConn net.Conn,
	clientAddr net.Addr, preReadContent io.Reader, handshakeBytes int, serverAddress string, playerInfo *PlayerInfo, nextState mcproto.State, isLegacy bool, clientProtocol int) (handedOver bool) {

	backendHostPort, resolvedHost, scalingTarget, waker, _ := c.routes.FindBackendForServerAddress(c.ctx, serverAddress)
	cleanupMetrics := false
	cleanupCheckScaleDown := false

	defer func() {
		if handedOver {
			return // runCopyPhase released its counts; the rest is the adopter's
		}
		c.cleanupBackendConnection(clientAddr, serverAddress, playerInfo, backendHostPort, scalingTarget, cleanupMetrics, cleanupCheckScaleDown)
	}()

	// bot-join protection (uniz fork): count the join attempt and, under an
	// attack, challenge it before any probe, dial or wake; the lobby table
	// (lobbyjoin.go) then picks a lobby or today's code. Status pings skip it.
	var botID, botSrc string
	var botSrcOK bool
	var awake *bool // the lobby table's probe answer, when it ran one
	if c.bot != nil && isJoinIntent(nextState) {
		if botID, _ = c.routes.GetBotGuardInfo(resolvedHost); botID != "" {
			botSrc, botSrcOK = c.botSource(frontendConn, clientAddr)
			// no name (a truncated or empty Login Start, or an intent past 3): the wait is the source's
			name := ""
			if playerInfo != nil {
				name = playerInfo.Name
			}
			j := &join{front: frontendConn, clientAddr: clientAddr, preRead: preReadContent,
				serverAddress: serverAddress, resolvedHost: resolvedHost, player: playerInfo, intent: nextState,
				protocol: clientProtocol, serverID: botID, src: botSrc, srcOK: botSrcOK, name: name,
				waker: waker, scalingTarget: scalingTarget, backendHostPort: backendHostPort}
			var proceed bool
			if proceed, handedOver, awake = c.guardJoin(j); !proceed {
				return handedOver
			}
			preReadContent = j.preRead
		}
	}

	if waker != nil && nextState > mcproto.StateStatus {
		// wake-ux (uniz fork): probe the backend to distinguish awake vs asleep.
		// The kick MUST fire only when the dial genuinely fails (asleep) — gating
		// on "waker != nil" (true even when the server is awake) would loop-kick a
		// live server (rejoin → kicked → rejoin …).
		if awake == nil {
			up := c.probe(backendHostPort)
			awake = &up
		}
		if *awake {
			// Backend already reachable (awake) → fall through to the existing
			// wake+dial+pump below; a live server is never kicked.
		} else {
			// Backend unreachable (asleep): gate WAKING on the per-server allowlist,
			// fire the wake in the BACKGROUND (the k8s waker blocks up to waitTimeout,
			// so a synchronous call would outlast the client's login timeout), then
			// kick with a clear message instead of silently holding.
			// Look up by the normalized host routing resolved, not the raw handshake
			// address (case, trailing dot, Forge suffix would miss the allowlist).
			if !c.playerAllowedToWake(resolvedHost, playerInfo) {
				_ = mcproto.WriteLoginDisconnect(frontendConn, kickJSON(kickDeny, clientProtocol))
				return
			}
			logrus.WithField("serverAddress", serverAddress).Info("Waking backend; kicking player to rejoin")
			c.fireWake(serverAddress, scalingTarget, waker)
			_ = mcproto.WriteLoginDisconnect(frontendConn, wakeMessageJSON(c.routes.GetWakeMessage(resolvedHost), clientProtocol))
			return
		}

		serverAllowsPlayer := c.autoScaleUpAllowDenyConfig.ServerAllowsPlayer(serverAddress, playerInfo)
		logrus.
			WithField("client", clientAddr).
			WithField("server", serverAddress).
			WithField("player", playerInfo).
			WithField("serverAllowsPlayer", serverAllowsPlayer).
			Debug("checked if player is allowed to wake up the server")
		// A route can carry a waker with no scaling target (config/API routes):
		// waking must still work, and dereferencing the nil target here would
		// panic the whole router.
		if serverAllowsPlayer && (scalingTarget == nil || scalingTarget.StartScaling()) {
			if scalingTarget != nil {
				defer scalingTarget.EndScaling()
			}

			// Cancel down scaler if active before scale up
			if c.downScaler != nil && scalingTarget != nil {
				c.downScaler.Cancel(scalingTarget)
			}
			// Note: cleanupCheckScaleDown is intentionally NOT set here. If the dial
			// fails after a successful wake (backend still booting), we must not
			// immediately schedule a scale-down — the server was just started. The
			// scale-down timer is only armed below once a connection is established.

			logrus.WithField("serverAddress", serverAddress).
				WithField("scalingTarget", scalingTarget).
				Info("Scaling up backend server")
			c.wakingServers.Increment(wakeKey(serverAddress))
			newBackendHostPort, err := waker(c.ctx)
			c.wakingServers.Decrement(wakeKey(serverAddress))
			if err != nil {
				logrus.WithFields(logrus.Fields{"serverAddress": serverAddress}).WithError(err).Error("failed to wake up backend")
				c.metrics.IncrementErrors("wakeup_failed")
				return
			}
			if newBackendHostPort == "" {
				logrus.WithFields(logrus.Fields{"serverAddress": serverAddress}).Warn("waker did not return a backend address")
				c.metrics.IncrementErrors("wakeup_no_address")
				return
			}
			backendHostPort = newBackendHostPort
			logrus.WithFields(logrus.Fields{
				"serverAddress":   serverAddress,
				"backendHostPort": backendHostPort,
			}).Info("Woke up backend server")
		}
	}

	if backendHostPort == "" || (c.isWakeInProgress(serverAddress) && nextState == mcproto.StateStatus) {
		if waker == nil {
			logrus.
				WithField("serverAddress", serverAddress).
				WithField("resolvedHost", resolvedHost).
				WithField("player", playerInfo).
				Warn("Unable to find registered backend")
			c.metrics.IncrementErrors("missing_backend")
		}

		if c.connectionNotifier != nil {
			err := c.connectionNotifier.NotifyMissingBackend(c.ctx, clientAddr, serverAddress, playerInfo)
			if err != nil {
				logrus.WithError(err).Warn("failed to notify missing backend")
			}
		}

		// If status request and configured, serve predefined response
		if nextState == mcproto.StateStatus && c.routes.HasRoute(serverAddress) {
			logrus.WithFields(logrus.Fields{
				"client":   clientAddr,
				"server":   serverAddress,
				"isLegacy": isLegacy,
			}).Debug("Missing backend: serving predefined status response")

			// continue from content already buffered during handshake inspection,
			// skipping the handshake frame, then fall through to the live connection
			_, _ = io.CopyN(io.Discard, preReadContent, int64(handshakeBytes))
			br := bufio.NewReader(io.MultiReader(preReadContent, frontendConn))
			if isLegacy {
				c.serveLegacyStatus(frontendConn, serverAddress, waker != nil)
			} else {
				c.serveStatus(frontendConn, br, serverAddress, clientProtocol, waker != nil)
			}
		}
		return
	}

	if c.isWakeInProgress(serverAddress) {
		logrus.
			WithField("serverAddress", serverAddress).
			WithField("resolvedHost", resolvedHost).
			WithField("player", playerInfo).
			Debug("Waiting for backend to wake up before connecting")
		// TODO: replace with event-based notification
		for c.isWakeInProgress(serverAddress) {
			time.Sleep(500 * time.Millisecond)
		}
	}

	logrus.
		WithField("client", clientAddr).
		WithField("server", serverAddress).
		WithField("backendHostPort", backendHostPort).
		WithField("player", playerInfo).
		Info("Connecting to backend")

	//goland:noinspection GoResourceLeak ownership transferred to pumpConnections and closed with return statements below
	backendConn, err := net.DialTimeout("tcp", backendHostPort, c.backendDialTimeout)
	if err != nil {
		logrus.
			WithError(err).
			WithField("client", clientAddr).
			WithField("serverAddress", serverAddress).
			WithField("backend", backendHostPort).
			WithField("player", playerInfo).
			Warn("Unable to connect to backend")
		c.metrics.IncrementErrors("backend_failed")

		if waker != nil {
			logrus.WithField("serverAddress", serverAddress).
				WithField("backend", backendHostPort).
				Debug("Backend not ready after wake; scale-down timer will not be started")
		}

		if c.connectionNotifier != nil {
			notifyErr := c.connectionNotifier.NotifyFailedBackendConnection(c.ctx, clientAddr, serverAddress, playerInfo, backendHostPort, err)
			if notifyErr != nil {
				logrus.WithError(notifyErr).Warn("failed to notify failed backend connection")
			}
		}

		// A backend that cannot be woken still has something to say: its per-route MOTD
		// explains why it is down. Gating this on a waker silently discarded that
		// message and closed the connection with zero bytes, so the player's server
		// list showed only "can't connect". getAsleepMOTD keeps the global wake
		// invitation restricted to routes that can actually wake.
		if nextState == mcproto.StateStatus {
			logrus.WithFields(logrus.Fields{
				"client":   clientAddr,
				"server":   serverAddress,
				"isLegacy": isLegacy,
			}).Debug("Scalable backend unreachable: serving predefined status response")

			// Continue from content already buffered during handshake inspection,
			// skipping the handshake frame, then fall through to the live connection
			_, _ = io.CopyN(io.Discard, preReadContent, int64(handshakeBytes))
			br := bufio.NewReader(io.MultiReader(preReadContent, frontendConn))
			if isLegacy {
				c.serveLegacyStatus(frontendConn, resolvedHost, waker != nil)
			} else {
				c.serveStatus(frontendConn, br, resolvedHost, clientProtocol, waker != nil)
			}
		}

		return
	}

	if c.connectionNotifier != nil {
		err := c.connectionNotifier.NotifyConnected(c.ctx, clientAddr, serverAddress, playerInfo, backendHostPort)
		if err != nil {
			logrus.WithError(err).Warn("failed to notify connected")
		}
	}

	c.metrics.IncrementConnectionsBackend(sanitizeUTF8(resolvedHost))

	// shared with AdoptSession, so an adopted session is counted the same way
	c.countActive(serverAddress, backendHostPort, scalingTarget, playerInfo)
	// Status connections only reset the timer when explicitly configured.
	if scalingTarget != nil && (nextState == mcproto.StateLogin || nextState == mcproto.StateTransfer || (nextState == mcproto.StateStatus && c.statusResetsDownTimer)) && c.downScaler != nil {
		// The Docker event that fires during wake-up may have started a new
		// timer after our pre-wake Cancel call.
		c.downScaler.Cancel(scalingTarget)
		cleanupCheckScaleDown = true
	}

	if c.recordLogins && playerInfo != nil {
		logrus.
			WithField("client", clientAddr).
			WithField("player", playerInfo).
			WithField("serverAddress", serverAddress).
			Info("Player attempted to login to server")

		c.metrics.IncrementServerLogins(
			sanitizeUTF8(playerInfo.Name),
			sanitizeUTF8(playerInfo.Uuid.String()),
			sanitizeUTF8(serverAddress))
	}

	cleanupMetrics = true

	// PROXY protocol implementation
	var header *proxyproto.Header
	if c.sendProxyProto {
		if header, err = proxyHeaderTo(frontendConn, clientAddr); err != nil {
			logrus.
				WithError(err).
				WithField("localAddr", frontendConn.LocalAddr()).
				Error("Failed to extract host part of our address")
			_ = backendConn.Close()
			return
		}
	} else if c.dynamicProxyProto {
		header = frontendProxyHeader(frontendConn)
	}

	if header != nil {
		_, err = header.WriteTo(backendConn)
		if err != nil {
			logrus.
				WithError(err).
				WithField("clientAddr", header.SourceAddr).
				WithField("destAddr", header.DestinationAddr).
				Error("Failed to write PROXY header")
			c.metrics.IncrementErrors("proxy_write")
			_ = backendConn.Close()
			return
		}
	}

	amount, err := io.Copy(backendConn, preReadContent)
	if err != nil {
		logrus.WithError(err).Error("Failed to write handshake to backend connection")
		c.metrics.IncrementErrors("backend_failed")
		_ = backendConn.Close()
		return
	}

	logrus.WithField("amount", amount).Debug("Relayed handshake to backend")
	if err = frontendConn.SetReadDeadline(noDeadline); err != nil {
		logrus.
			WithError(err).
			WithField("client", clientAddr).
			Error("Failed to clear read deadline")
		c.metrics.IncrementErrors("read_deadline")
		_ = backendConn.Close()
		return
	}

	// The clean point: from here on the session is its two fds and these facts.
	facts := SessionFacts{
		ServerAddress:         serverAddress,
		ResolvedHost:          resolvedHost,
		BackendHostPort:       backendHostPort,
		ScalingKey:            safeScalingKey(scalingTarget),
		Began:                 time.Now(),
		CleanupMetrics:        cleanupMetrics,
		CleanupCheckScaleDown: cleanupCheckScaleDown,
	}
	if clientAddr != nil {
		facts.ClientAddr = clientAddr.String()
	}
	if playerInfo != nil {
		facts.PlayerName, facts.PlayerUUID = playerInfo.Name, playerInfo.Uuid.String()
	}
	mint := botID != "" && botSrcOK
	if mint {
		facts.BotID, facts.BotSrc, facts.Began = botID, botSrc, c.bot.now()
	}
	s := newSession(facts, frontendConn, backendConn, clientAddr, playerInfo, scalingTarget)
	if botID != "" { // a join to a bot-guard route: learn the server's mode from its first packet
		s.b2c.observe = c.bot.modeObserver(botID)
	}
	if c.runCopyPhase(s) {
		return true
	}
	if mint {
		c.bot.mint(c.ctx, c.routes, resolvedHost, botID, botSrc, facts.Began)
	}
	return false
}

// pumpConnections copies both directions of s until the first one ends, then closes
// the backend. A session paused by PauseAll and handed over keeps both conns open and
// returns true. late, when set, is told about s once its copy loops run.
func (c *Connector) pumpConnections(s *Session, late func(*Session)) (handedOver bool) {
	errorsChan := make(chan error, 2)

	go c.pumpFrames(s.b2c, errorsChan, "backend", "frontend", s.clientAddr, s.playerInfo)
	go c.pumpFrames(s.c2b, errorsChan, "frontend", "backend", s.clientAddr, s.playerInfo)
	if late != nil {
		go late(s)
	}

	var err error
	select {
	case err = <-errorsChan:
	case <-c.ctx.Done():
		logrus.Debug("Connector observed context cancellation")
	}

	s.mu.Lock()
	pausing := s.state == sessionPausing
	if !pausing {
		s.state = sessionEnding
	}
	s.mu.Unlock()
	if pausing {
		if <-s.verdict {
			return true
		}
		// not handed over: report what stopped the session, not the pause
		err = s.relayErr()
	}

	if err != nil && err != io.EOF && !errors.Is(err, errPaused) {
		logrus.WithError(err).
			WithField("client", s.clientAddr).
			Error("Error observed on connection relay")
		c.metrics.IncrementErrors("relay")
	}
	logrus.WithField("client", s.clientAddr).Debug("Closing backend connection")
	//noinspection GoUnhandledErrorResult
	s.Back.Close()
	return false
}

func (c *Connector) pumpFrames(relay *relayDir, errors chan<- error, from, to string,
	clientAddr net.Addr, playerInfo *PlayerInfo) {
	amount, err := relay.Run()
	logrus.
		WithField("client", clientAddr).
		WithField("amount", amount).
		WithField("player", playerInfo).
		Infof("Finished relay %s->%s", from, to)

	c.metrics.AddBytesTransmitted(amount)

	if err != nil {
		errors <- err
	} else {
		// Run returns nil at EOF, like io.Copy; send EOF to trigger the outer handling
		errors <- io.EOF
	}
}

func (c *Connector) UseNgrok(config NgrokConfig) {
	c.ngrok.token = config.Token
	c.ngrok.remoteAddr = config.RemoteAddr
}

func (c *Connector) UseReceiveProxyProto(trustedProxyNets []*net.IPNet) {
	c.trustedProxyNets = trustedProxyNets
	c.receiveProxyProto = true
}

func (c *Connector) UseDynamicProxyProtocol(trustedProxyNets []*net.IPNet) {
	c.trustedProxyNets = trustedProxyNets
	c.receiveProxyProto = true
	c.dynamicProxyProto = true
}

// UseAsleepMOTD configures a predefined MOTD to serve when backends are asleep
func (c *Connector) UseAsleepMOTD(motd string) {
	c.asleepMOTD = motd
}

// UseLoadingMOTD configures a predefined MOTD to serve when backends are waking up
func (c *Connector) UseLoadingMOTD(motd string) {
	c.loadingMOTD = motd
}

// wakeMessageJSON is the wake kick (uniz fork): the per-server wakeMessage
// annotation goes out exactly as stored, else the styled uniz kick (style.go).
func wakeMessageJSON(msg string, protocol int) string {
	if msg == "" {
		return kickJSON(kickWake, protocol)
	}
	b, _ := json.Marshal(map[string]string{"text": msg})
	return string(b)
}

// playerAllowedToWake reports whether playerInfo may WAKE serverAddress. A
// non-empty per-server wake allowlist (from the mc-router.itzg.me/autoScaleUpAllowList
// annotation) admits only listed usernames; an empty/absent allowlist falls back
// to the existing file-based allow/deny config (a nil config = allow-all). This
// gates WAKING (and thus billing) — it must NEVER be used to block a connection
// to an already-awake server.
func (c *Connector) playerAllowedToWake(serverAddress string, playerInfo *PlayerInfo) bool {
	allowlist := c.routes.GetWakeAllowlist(serverAddress)
	if len(allowlist) > 0 {
		if playerInfo == nil {
			return false
		}
		for _, name := range allowlist {
			if name == playerInfo.Name {
				return true
			}
		}
		return false
	}
	return c.autoScaleUpAllowDenyConfig.ServerAllowsPlayer(serverAddress, playerInfo)
}

// probe reports whether the backend accepts a TCP connection within
// backendDialTimeout (wake-ux: awake, else asleep).
func (c *Connector) probe(backendHostPort string) bool {
	conn, err := net.DialTimeout("tcp", backendHostPort, c.backendDialTimeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// fireWake starts waker in the background, as the wake kick does: the k8s
// waker blocks up to its wait timeout, longer than a client's login timeout.
func (c *Connector) fireWake(serverAddress string, scalingTarget ScalingTarget, waker WakerFunc) {
	// The down-scaler is nil whenever --auto-scale-down is off (our prod
	// case: the API owns idle-sleep), so guard it like every other call
	// site does — an unguarded Cancel here panicked the whole router on
	// every wake login.
	if c.downScaler != nil && scalingTarget != nil {
		c.downScaler.Cancel(scalingTarget)
	}
	// Mark the wake in progress so concurrent status pings serve the
	// loading MOTD (they check isWakeInProgress). Decrement when the
	// background waker returns (on reachability or waitTimeout). The
	// waker decrements ~as the backend becomes reachable, i.e. exactly
	// when an awake rejoin can proceed, so any hold this causes for a
	// concurrent awake login is sub-second.
	c.wakingServers.Increment(wakeKey(serverAddress))
	go func() {
		defer c.wakingServers.Decrement(wakeKey(serverAddress))
		_, _ = waker(c.ctx)
	}()
}

func (c *Connector) isWakeInProgress(serverAddress string) bool {
	if serverAddress == "" {
		return false
	}

	return c.wakingServers.GetCount(wakeKey(serverAddress)) > 0
}

// wakeKey is the wake-in-progress key for a handshake host: cut at "?", as the
// route lookup does, so a join and a status ping agree whatever query each carries.
func wakeKey(serverAddress string) string {
	k, _, _ := strings.Cut(serverAddress, "?")
	return k
}

// getAsleepMOTD resolves the message shown for a backend that cannot be reached.
//
// A per-route MOTD is always authoritative: it is set per server to explain WHY the
// server is unavailable (the owner stopped it, billing gated it, it failed to boot),
// and such a server is deliberately not wakeable. The global asleep MOTD invites the
// player to join in order to wake the server, so it is only truthful for a route that
// can actually wake — serving it for a non-wakeable route would tell the player to do
// something that cannot work.
func (c *Connector) getAsleepMOTD(serverAddress string, wakeable bool) string {
	if motd := c.routes.GetAsleepMOTD(serverAddress); motd != "" {
		return motd
	}
	if wakeable {
		return c.asleepMOTD
	}
	return ""
}

func (c *Connector) getLoadingMOTD(serverAddress string, wakeable bool) string {
	motd := c.routes.GetLoadingMOTD(serverAddress)
	if motd == "" {
		motd = c.loadingMOTD
	}
	// If no specific loading MOTD, fall back to asleep MOTD
	if motd == "" {
		return c.getAsleepMOTD(serverAddress, wakeable)
	}
	return motd
}

// minHexColorProtocol is 1.16, the first protocol whose text components take
// "#rrggbb" colours; older clients get the plain § MOTD.
const minHexColorProtocol = 735

// motdComponent returns the component paired with the plain MOTD that
// getLoadingMOTD / getAsleepMOTD served: a route's component only goes out
// with that route's own plain text, never with a router-level fallback.
func (c *Connector) motdComponent(serverAddress string, loading bool) string {
	if loading {
		if c.routes.GetLoadingMOTD(serverAddress) != "" {
			return c.routes.GetLoadingMOTDComponent(serverAddress)
		}
		if c.loadingMOTD != "" {
			return ""
		}
	}
	if c.routes.GetAsleepMOTD(serverAddress) != "" {
		return c.routes.GetAsleepMOTDComponent(serverAddress)
	}
	return ""
}

// getVersionInfo falls back to client protocol and a derived name but in future
// could be extended to cache server-reported versions
func (c *Connector) getVersionInfo(_ string, clientProtocol int) (string, int) {
	// no cache; use client protocol
	return protocolToName(clientProtocol), clientProtocol
}

// protocolToName maps protocol numbers to a friendly name; falls back to "1.7+"
func protocolToName(proto int) string {
	switch proto {
	// TODO: expand this mapping as needed
	default:
		return "1.7+"
	}
}

func waitForBackend(ctx context.Context, endpoint string, waitTimeout time.Duration) (string, error) {
	// Apply overall deadline to retries
	retryCtx, retryCancel := context.WithTimeout(ctx, waitTimeout)
	defer retryCancel()

	retryErr := retry.New(
		retry.Context(retryCtx),
		retry.DelayType(retry.BackOffDelay),
		retry.Delay(backendReadyRetryDelay),
		retry.MaxDelay(backendReadyRetryMaxDelay),
		retry.UntilSucceeded(),
		retry.OnRetry(func(n uint, err error) {
			logrus.
				WithField("endpoint", endpoint).
				WithField("attempt", n).
				WithError(err).
				Debug("Retrying K8s backend reachability")
		}),
	).Do(func() error {
		conn, err := net.DialTimeout("tcp", endpoint, backendReadyConnectTimeout)
		if err == nil {
			_ = conn.Close()
			logrus.WithField("endpoint", endpoint).Debug("K8s backend is now reachable")
			return nil
		}
		return err
	})
	if errors.Is(retryErr, context.DeadlineExceeded) {
		return endpoint, fmt.Errorf("timeout waiting for K8s backend to become reachable at %s", endpoint)
	} else if retryErr != nil {
		return endpoint, fmt.Errorf("error waiting for K8s backend to become reachable at %s: %w", endpoint, retryErr)
	}

	return endpoint, nil

}
