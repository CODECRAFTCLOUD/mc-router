package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/itzg/mc-router/botguard"
	"github.com/itzg/mc-router/nethernet"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigDefaults(t *testing.T) {
	c, err := parseConfig([]string{"--public-ip", "82.26.104.95", "--api-url", "http://uniz-api.game.svc", "--api-token", "t"})
	require.NoError(t, err)
	assert.Equal(t, 19132, c.SignalPort)
	assert.Equal(t, 19132, c.UdpPort)
	assert.Equal(t, 30000, c.LegacyPortMin)
	assert.Equal(t, 31000, c.LegacyPortMax)
	assert.Equal(t, []string{"uniz.host", "mc.uniz.host"}, c.TlsDomains)
	assert.Equal(t, "game", c.Namespace)
	assert.Equal(t, "uniz-lobby-velocity", c.LobbyWaitingService, "ruling C1")
	assert.Equal(t, 25*time.Second, c.WakeHold)
	assert.Equal(t, 300*time.Millisecond, c.ProbeTimeout)
	assert.Equal(t, "https://authorization.franchise.minecraft-services.net/.well-known/keys", c.IdentityJwksUrl)
	assert.Equal(t, 4096, c.MaxSessions)
	assert.Equal(t, 256, c.MaxSessionsPerServer)
	assert.Equal(t, 16, c.MaxSessionsPerIpPerServer)
	assert.Equal(t, 60*time.Second, c.UnboundTtl)
	assert.Equal(t, 30*time.Second, c.IdleTimeout)
	assert.Equal(t, time.Duration(0), c.HardReap)
	assert.Equal(t, ":8080", c.MetricsBinding)
}

// Spec §6.8: every limit is a flag. The signaling limits default to the values
// they had as constants, and each flag reaches the signal server.
func TestConfigSignalingLimitsReachSignalOptions(t *testing.T) {
	base := []string{"--public-ip", "82.26.104.95", "--api-url", "http://api", "--api-token", "t"}
	c, err := parseConfig(base)
	require.NoError(t, err)
	o := c.signalOptions()
	assert.Equal(t, 5, o.PerIPRate)
	assert.Equal(t, 200, o.GlobalRate)
	assert.Equal(t, 200, o.LegacyRate, "the legacy bucket defaults to the global one's size")
	assert.Equal(t, int64(1048576), o.MaxBody)
	assert.Equal(t, 5*time.Second, o.RequestTimeout)

	c, err = parseConfig(append(base, "--signal-rate-per-ip", "7", "--signal-rate-global", "300", "--signal-rate-legacy", "250",
		"--max-body", "65536", "--request-timeout", "8s"))
	require.NoError(t, err)
	o = c.signalOptions()
	assert.Equal(t, 7, o.PerIPRate)
	assert.Equal(t, 300, o.GlobalRate)
	assert.Equal(t, 250, o.LegacyRate)
	assert.Equal(t, int64(65536), o.MaxBody)
	assert.Equal(t, 8*time.Second, o.RequestTimeout)

	t.Setenv("NETHERNET_SIGNAL_RATE_PER_IP", "9")
	t.Setenv("NETHERNET_SIGNAL_RATE_GLOBAL", "400")
	t.Setenv("NETHERNET_SIGNAL_RATE_LEGACY", "350")
	t.Setenv("NETHERNET_MAX_BODY", "2048")
	t.Setenv("NETHERNET_REQUEST_TIMEOUT", "3s")
	c, err = parseConfig(base)
	require.NoError(t, err)
	o = c.signalOptions()
	assert.Equal(t, 9, o.PerIPRate)
	assert.Equal(t, 400, o.GlobalRate)
	assert.Equal(t, 350, o.LegacyRate)
	assert.Equal(t, int64(2048), o.MaxBody)
	assert.Equal(t, 3*time.Second, o.RequestTimeout)
}

func TestConfigWakeLimitsReachSignalOptions(t *testing.T) {
	base := []string{"--public-ip", "82.26.104.95", "--api-url", "http://api", "--api-token", "t"}
	c, err := parseConfig(base)
	require.NoError(t, err)
	o := c.signalOptions()
	assert.Equal(t, 5, o.WakesPerPlayer)
	assert.Equal(t, time.Hour, o.WakeWindow)
	assert.Equal(t, 5*time.Second, o.WakeBackoff)

	c, err = parseConfig(append(base, "--wake-limit-per-player", "3", "--wake-limit-window", "30m", "--wake-backoff", "10s"))
	require.NoError(t, err)
	o = c.signalOptions()
	assert.Equal(t, 3, o.WakesPerPlayer)
	assert.Equal(t, 30*time.Minute, o.WakeWindow)
	assert.Equal(t, 10*time.Second, o.WakeBackoff)

	t.Setenv("NETHERNET_WAKE_LIMIT_PER_PLAYER", "7")
	t.Setenv("NETHERNET_WAKE_LIMIT_WINDOW", "2h")
	t.Setenv("NETHERNET_WAKE_BACKOFF", "3s")
	c, err = parseConfig(base)
	require.NoError(t, err)
	o = c.signalOptions()
	assert.Equal(t, 7, o.WakesPerPlayer)
	assert.Equal(t, 2*time.Hour, o.WakeWindow)
	assert.Equal(t, 3*time.Second, o.WakeBackoff)
}

func TestConfigRejectsUnusableSignalingLimits(t *testing.T) {
	base := []string{"--public-ip", "82.26.104.95", "--api-url", "http://api", "--api-token", "t"}
	for _, bad := range [][]string{
		{"--max-body", "0"}, {"--request-timeout", "0s"}, {"--signal-rate-per-ip", "-1"}, {"--signal-rate-global", "-1"},
		{"--signal-rate-legacy", "-1"},
		{"--wake-limit-per-player", "0"}, {"--wake-limit-window", "0s"}, {"--wake-backoff", "0s"},
	} {
		_, err := parseConfig(append(slices.Clone(base), bad...))
		assert.ErrorContains(t, err, strings.TrimPrefix(bad[0], "--"), bad)
	}
}

func TestConfigRejectsAHostnamePublicIP(t *testing.T) {
	_, err := parseConfig([]string{"--public-ip", "relay.uniz.host", "--api-url", "http://api", "--api-token", "t"})
	assert.ErrorContains(t, err, "public-ip")
	_, err = parseConfig([]string{"--api-url", "http://api", "--api-token", "t"})
	assert.ErrorContains(t, err, "public-ip", "it is required")
}

func TestConfigRejectsInvertedLegacyRange(t *testing.T) {
	_, err := parseConfig([]string{"--public-ip", "82.26.104.95", "--api-url", "http://api", "--api-token", "t",
		"--legacy-port-min", "31000", "--legacy-port-max", "30000"})
	assert.ErrorContains(t, err, "legacy")
	_, err = parseConfig([]string{"--public-ip", "82.26.104.95", "--api-url", "http://api", "--api-token", "t",
		"--legacy-port-min", "19000", "--legacy-port-max", "20000"})
	assert.ErrorContains(t, err, "signal-port", "the signal port must not fall inside the legacy range")
}

func TestConfigRefusesAnEmptyApiToken(t *testing.T) {
	_, err := parseConfig([]string{"--public-ip", "82.26.104.95", "--api-url", "http://api"})
	assert.ErrorContains(t, err, "api-token", "without a token the API refuses every wake")
}

func TestConfigRejectsABadTrustedProxy(t *testing.T) {
	_, err := parseConfig([]string{"--public-ip", "82.26.104.95", "--api-url", "http://api", "--api-token", "t",
		"--trusted-proxies", "10.77.77.0/24,not-a-cidr"})
	assert.ErrorContains(t, err, "trusted-proxies")
}

func TestConfigReadsPrefixedEnv(t *testing.T) {
	t.Setenv("NETHERNET_PUBLIC_IP", "82.26.104.95")
	t.Setenv("NETHERNET_API_URL", "http://uniz-api.game.svc")
	t.Setenv("NETHERNET_API_TOKEN", "from-env")
	t.Setenv("NETHERNET_TRUSTED_PROXIES", "10.77.77.0/24,192.168.1.215/32")
	t.Setenv("NETHERNET_MAX_SESSIONS_PER_IP_PER_SERVER", "8")
	c, err := parseConfig(nil)
	require.NoError(t, err)
	assert.Equal(t, "82.26.104.95", c.PublicIp)
	assert.Equal(t, "from-env", c.ApiToken)
	assert.Equal(t, []string{"10.77.77.0/24", "192.168.1.215/32"}, c.TrustedProxies)
	assert.Equal(t, 8, c.MaxSessionsPerIpPerServer)
}

// writePair writes a self-signed certificate with serial, and its key, as PEM.
func writePair(t *testing.T, dir string, serial int64) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "*.uniz.host"},
		DNSNames: []string{"*.uniz.host"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	kder, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	cert, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	require.NoError(t, os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600))
	later := time.Now().Add(time.Duration(serial) * time.Minute) // a distinct mtime per pair
	require.NoError(t, os.Chtimes(cert, later, later))
	require.NoError(t, os.Chtimes(keyFile, later, later))
	return cert, keyFile
}

// servedSerial runs one TLS handshake against the loader and returns the
// serial of the certificate the server presented.
func servedSerial(t *testing.T, l *certLoader) int64 {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() { _ = tls.Server(a, &tls.Config{GetCertificate: l.get}).Handshake() }()
	c := tls.Client(b, &tls.Config{ServerName: "play.uniz.host", InsecureSkipVerify: true}) // the test inspects the served cert itself
	require.NoError(t, c.Handshake())
	return c.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
}

func newFailures() prometheus.Counter {
	return prometheus.NewCounter(prometheus.CounterOpts{Name: "f"})
}

func TestTLSReloadsARenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	cert, key := writePair(t, dir, 1)
	failures := newFailures()
	l, err := newCertLoader(cert, key, 0, failures)
	require.NoError(t, err)
	assert.Equal(t, int64(1), servedSerial(t, l))

	writePair(t, dir, 2) // cert-manager renewed the Secret; the kubelet swapped the files
	assert.Equal(t, int64(2), servedSerial(t, l), "the next handshake serves the renewed pair")
	assert.Equal(t, 0.0, testutil.ToFloat64(failures))
}

func TestTLSKeepsTheLastGoodPairOnABadFile(t *testing.T) {
	dir := t.TempDir()
	cert, key := writePair(t, dir, 1)
	failures := newFailures()
	l, err := newCertLoader(cert, key, 0, failures)
	require.NoError(t, err)
	require.Equal(t, int64(1), servedSerial(t, l))

	require.NoError(t, os.WriteFile(cert, []byte("not a certificate"), 0o600))
	later := time.Now().Add(time.Hour)
	require.NoError(t, os.Chtimes(cert, later, later))
	assert.Equal(t, int64(1), servedSerial(t, l), "a pair that fails to load keeps the last good one")
	assert.Equal(t, 1.0, testutil.ToFloat64(failures), "and is counted")
}

func TestTLSChecksTheFilesAtMostEveryInterval(t *testing.T) {
	dir := t.TempDir()
	cert, key := writePair(t, dir, 1)
	l, err := newCertLoader(cert, key, time.Hour, newFailures())
	require.NoError(t, err)
	writePair(t, dir, 2)
	assert.Equal(t, int64(1), servedSerial(t, l), "no re-read inside the interval")
}

func TestTLSRefusesToStartWithABadPair(t *testing.T) {
	dir := t.TempDir()
	cert, key := writePair(t, dir, 1)
	require.NoError(t, os.WriteFile(key, []byte("garbage"), 0o600))
	_, err := newCertLoader(cert, key, 0, newFailures())
	assert.Error(t, err)
}

func TestConfigBotJoinFlags(t *testing.T) {
	base := []string{"--public-ip", "82.26.104.95", "--api-url", "http://api", "--api-token", "t"}
	c, err := parseConfig(base)
	require.NoError(t, err)
	assert.Empty(t, c.BotStoreAddr)
	assert.Equal(t, 6.0, c.BotK)
	assert.Equal(t, 5, c.BotFloor)
	assert.False(t, c.BotBedrockMitigation)

	t.Setenv("NETHERNET_BOT_STORE_ADDR", "router-state:6379")
	t.Setenv("NETHERNET_BOT_STORE_PASSWORD", "pw")
	t.Setenv("NETHERNET_BOT_K", "4.5")
	t.Setenv("NETHERNET_BOT_FLOOR", "7")
	t.Setenv("NETHERNET_BOT_BEDROCK_MITIGATION", "true")
	_, err = parseConfig(base)
	assert.ErrorContains(t, err, "--node-name", "a store without a node name would share one state key across replicas")

	t.Setenv("NETHERNET_NODE_NAME", "worker-1")
	c, err = parseConfig(base)
	require.NoError(t, err)
	assert.Equal(t, "router-state:6379", c.BotStoreAddr)
	assert.Equal(t, "pw", c.BotStorePassword)
	assert.Equal(t, "worker-1", c.NodeName)
	assert.Equal(t, 4.5, c.BotK)
	assert.Equal(t, 7, c.BotFloor)
	assert.True(t, c.BotBedrockMitigation)
}

// An empty store address turns the feature off: no bot-join series, and the
// router behaves as before it existed.
func TestBotJoinOffWithoutStoreAddr(t *testing.T) {
	c, err := parseConfig([]string{"--public-ip", "82.26.104.95", "--api-url", "http://api", "--api-token", "t"})
	require.NoError(t, err)
	reg := prometheus.NewRegistry()
	bot, err := newBotJoin(c, reg, nil)
	require.NoError(t, err)
	assert.Nil(t, bot)
	families, err := reg.Gather()
	require.NoError(t, err)
	assert.Empty(t, families)
}

func TestBotJoinOnWithStoreAddr(t *testing.T) {
	c, err := parseConfig([]string{"--public-ip", "82.26.104.95", "--api-url", "http://api", "--api-token", "t",
		"--bot-store-addr", "127.0.0.1:1", "--node-name", "worker-1", "--bot-bedrock-mitigation"})
	require.NoError(t, err)
	reg := prometheus.NewRegistry()
	bot, err := newBotJoin(c, reg, nil)
	require.NoError(t, err)
	require.NotNil(t, bot)
	assert.True(t, bot.Guard.Settings().Bedrock.Mitigation, "the CLI default holds until the settings key is read")
	assert.NotNil(t, bot.Metrics.VerifyShadowDropped, "the NetherNet-only series are registered")
}

// Review M8: the CLI defaults obey the same ranges as the settings key.
func TestConfigRejectsBotKAndFloorOutOfRange(t *testing.T) {
	base := []string{"--public-ip", "82.26.104.95", "--api-url", "http://api", "--api-token", "t",
		"--bot-store-addr", "127.0.0.1:1", "--node-name", "worker-1"}
	for _, args := range [][]string{
		{"--bot-k", "1.9"}, {"--bot-k", "20.1"}, {"--bot-floor", "0"}, {"--bot-floor", "101"},
	} {
		_, err := parseConfig(append(slices.Clone(base), args...))
		assert.Error(t, err, args)
	}
	for _, args := range [][]string{
		{"--bot-k", "2"}, {"--bot-k", "20"}, {"--bot-floor", "1"}, {"--bot-floor", "100"},
	} {
		_, err := parseConfig(append(slices.Clone(base), args...))
		assert.NoError(t, err, args)
	}
}

// A NaN k fails every comparison, so the bounds are written to refuse it.
func TestConfigRefusesNaNBotK(t *testing.T) {
	_, err := parseConfig([]string{"--public-ip", "82.26.104.95", "--api-url", "http://api", "--api-token", "t",
		"--bot-store-addr", "127.0.0.1:1", "--node-name", "worker-1", "--bot-k", "NaN"})
	assert.Error(t, err)
}

// Readiness review m13: as on mc-router, k and the floor are checked only when
// bot-join protection is on, so a feature that is off never stops the router.
func TestConfigIgnoresBotKAndFloorWithoutStore(t *testing.T) {
	_, err := parseConfig([]string{"--public-ip", "82.26.104.95", "--api-url", "http://api", "--api-token", "t",
		"--bot-k", "NaN", "--bot-floor", "0"})
	assert.NoError(t, err)
}

// A store whose settings key has no lobby object (the API before part 1, or
// after a rollback) leaves the waiting lobby off: its switch gauge reads 0,
// the health gauge is exported at 0, and the join path sees the lobby off,
// so a held join keeps today's 503 (nethernet's TestBedrockLobbyFallbacks
// "switch" case drives that join end to end).
func TestNethernetLobbyInertWithoutSettings(t *testing.T) {
	mr := miniredis.RunT(t)
	require.NoError(t, mr.Set("settings", `{"javaMitigation":false,"bedrockMitigation":false,"k":6,"floor":5}`))
	c, err := parseConfig([]string{"--public-ip", "82.26.104.95", "--api-url", "http://api", "--api-token", "t",
		"--bot-store-addr", mr.Addr(), "--node-name", "worker-1"})
	require.NoError(t, err)
	reg := prometheus.NewRegistry()
	bot, err := newBotJoin(c, reg, nethernet.NewRouteTable())
	require.NoError(t, err)
	hooks, checker := newLobbyHooks(reg, bot, &nethernet.LobbyTable{})
	require.NotNil(t, hooks)
	require.NotNil(t, checker)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { bot.Guard.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	<-bot.Guard.SettingsLoaded()

	assert.Equal(t, 0.0, testutil.ToFloat64(hooks.Metrics.Switch.WithLabelValues("waiting")))
	assert.Equal(t, 0.0, testutil.ToFloat64(hooks.Metrics.Healthy.WithLabelValues("waiting")))
	n, err := testutil.GatherAndCount(reg, "lobby_healthy", "nethernet_lobby_switch")
	require.NoError(t, err)
	assert.Equal(t, 2, n, "both exported")
	on, reason := hooks.Settings().On(botguard.LobbyBedrockWaiting, "65f0c0ffee")
	assert.False(t, on)
	assert.Equal(t, "switch", reason)
	assert.False(t, hooks.Healthy(), "no lobby Service: never healthy")
}

func TestNoLobbyWithoutBotStore(t *testing.T) {
	reg := prometheus.NewRegistry()
	hooks, checker := newLobbyHooks(reg, nil, &nethernet.LobbyTable{})
	assert.Nil(t, hooks)
	assert.Nil(t, checker)
	families, err := reg.Gather()
	require.NoError(t, err)
	assert.Empty(t, families)
}

// Fix round 1, M-4: a real join through run's own wiring, with a settings key
// that has no lobby object. The join comes on an annotated server's lobby
// name: the lobby is off, so it is answered by the server itself as today,
// and the lobby's "switch" fallback is counted, which only a signal server
// with the lobby hooks can do. The relay carries the same hooks.
func TestNethernetLobbyInertJoinThroughRunWiring(t *testing.T) {
	mr := miniredis.RunT(t)
	require.NoError(t, mr.Set("settings", `{"javaMitigation":false,"bedrockMitigation":false,"k":6,"floor":5}`))
	c, err := parseConfig([]string{"--public-ip", "82.26.104.95", "--api-url", "http://127.0.0.1:1", "--api-token", "t",
		"--bot-store-addr", mr.Addr(), "--node-name", "worker-1", "--identity-jwks-url", "http://127.0.0.1:1/keys"})
	require.NoError(t, err)
	reg := prometheus.NewRegistry()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = udp.Close() })
	rt, err := buildRouter(c, reg, nethernet.NewMetrics(reg), []*net.UDPConn{udp}, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, rt.signalOpts.Lobby, "the signal server has the lobby hooks")
	assert.Same(t, rt.signalOpts.Lobby, rt.relayOpts.Lobby, "the relay has the same hooks")
	assert.NotNil(t, rt.checker)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { rt.bot.Guard.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	<-rt.bot.Guard.SettingsLoaded()

	answer, err := os.ReadFile("../../nethernet/testdata/answer-bds-1.26.52.3.sdp")
	require.NoError(t, err)
	offer, err := os.ReadFile("../../nethernet/testdata/offer-win-1.26.52.sdp")
	require.NoError(t, err)
	var posts atomic.Int32
	bds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		w.Header().Set("Content-Type", "application/sdp")
		_, _ = w.Write(answer)
	}))
	t.Cleanup(bds.Close)
	rt.routes.Upsert("game/mc-a", []string{"survival.uniz.host", "survival.lobby.uniz.host"}, nethernet.Backend{
		ServerID: "65f0c0ffee", Addr: netip.MustParseAddrPort(bds.Listener.Addr().String()),
		PodIPs: []netip.Addr{netip.MustParseAddr("10.0.0.3")}, LegacyPort: 30042,
		WaitingLobby: "on", LobbyHost: "survival.lobby.uniz.host",
	})

	l, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go rt.server.ServeConn(ctx, conn, c.SignalPort)
		}
	}()
	conn, err := net.Dial("tcp4", l.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	req, err := http.NewRequest(http.MethodPost, "http://survival.lobby.uniz.host/v1/join/1234567890", bytes.NewReader(offer))
	require.NoError(t, err)
	require.NoError(t, req.Write(conn))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, string(body), "82.26.104.95 19132 typ host", "today's answer, rewritten")
	assert.Equal(t, int32(1), posts.Load(), "the server's own BDS answered")
	n, err := testutil.GatherAndCount(reg, "nethernet_lobby_routes_total")
	require.NoError(t, err)
	assert.Equal(t, 0, n, "no lobby route")
	assert.Equal(t, 1.0, testutil.ToFloat64(rt.signalOpts.Lobby.Metrics.Fallbacks.WithLabelValues("waiting", "switch")))
}
