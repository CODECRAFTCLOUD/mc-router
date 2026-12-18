package nethernet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/itzg/mc-router/botguard"
	"github.com/itzg/mc-router/lobby"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testPair = "2c69:QXyz"

// A DTLS 1.2 application-data record header plus a few bytes.
var dtlsData = []byte{0x17, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 7, 0, 3, 'a', 'b', 'c'}

type fakeBDS struct {
	addr netip.AddrPort
	got  chan []byte
}

// startBDS echoes every datagram back to its sender and reports what it got.
func startBDS(t *testing.T) *fakeBDS {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	b := &fakeBDS{addr: conn.LocalAddr().(*net.UDPAddr).AddrPort(), got: make(chan []byte, 64)}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				if isClosed(err) {
					return
				}
				continue
			}
			b.got <- append([]byte(nil), buf[:n]...)
			_, _ = conn.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	return b
}

func (b *fakeBDS) expect(t *testing.T, want []byte) {
	t.Helper()
	select {
	case got := <-b.got:
		assert.Equal(t, want, got)
	case <-time.After(2 * time.Second):
		t.Fatal("BDS got nothing")
	}
}

func (b *fakeBDS) expectNothing(t *testing.T) {
	t.Helper()
	select {
	case got := <-b.got:
		t.Fatalf("BDS got an unexpected %d-byte packet", len(got))
	case <-time.After(200 * time.Millisecond):
	}
}

// startRelay serves a relay on loopback; tweak may adjust it before it serves.
func startRelay(t *testing.T, local, shared Registry, opt RelayOptions, tweak ...func(*Relay)) (*Relay, netip.AddrPort) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	r, err := NewRelay(conn, local, shared, opt)
	require.NoError(t, err)
	for _, fn := range tweak {
		fn(r)
	}
	done := make(chan struct{})
	go func() { _ = r.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done; _ = conn.Close() })
	return r, conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func defaultOpts(m *Metrics) RelayOptions {
	return RelayOptions{UnboundTTL: time.Minute, IdleTimeout: time.Minute, MaxSessions: 100, MaxSessionsPerServer: 100, MaxPerIPPerServer: 100, Metrics: m}
}

func newClient(t *testing.T) *net.UDPConn {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func clientAddr(c *net.UDPConn) netip.AddrPort { return c.LocalAddr().(*net.UDPAddr).AddrPort() }

func send(t *testing.T, c *net.UDPConn, to netip.AddrPort, pkt []byte) {
	t.Helper()
	_, err := c.WriteToUDPAddrPort(pkt, to)
	require.NoError(t, err)
}

func expectReply(t *testing.T, c *net.UDPConn, from netip.AddrPort, want []byte) {
	t.Helper()
	require.NoError(t, c.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 2048)
	n, src, err := c.ReadFromUDPAddrPort(buf)
	require.NoError(t, err, "client got no reply")
	assert.Equal(t, from, src)
	assert.Equal(t, want, buf[:n])
}

// retransmit sends pkt every 50 ms, as ICE and DTLS do, until BDS gets it and
// the client gets the echo, then drains the duplicates a late resend produced.
func retransmit(t *testing.T, c *net.UDPConn, to netip.AddrPort, pkt []byte, bds *fakeBDS) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for got := false; !got; {
		require.True(t, time.Now().Before(deadline), "BDS never got the retransmitted packet")
		send(t, c, to, pkt)
		select {
		case b := <-bds.got:
			assert.Equal(t, pkt, b)
			got = true
		case <-time.After(50 * time.Millisecond):
		}
	}
	expectReply(t, c, to, pkt)
	time.Sleep(150 * time.Millisecond)
	for len(bds.got) > 0 {
		<-bds.got
	}
	buf := make([]byte, 2048)
	for {
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
		if _, _, err := c.ReadFromUDPAddrPort(buf); err != nil {
			return
		}
	}
}

func session(b *fakeBDS) Session { return Session{ServerID: "srv-1", Target: b.addr, IcePwd: testPwd} }

func TestRelayForwardsAfterAVerifiedBind(t *testing.T) {
	bds := startBDS(t)
	r, relayAddr := startRelay(t, NewMemoryRegistry(), NewMemoryRegistry(), defaultOpts(nil))
	require.NoError(t, r.Register(t.Context(), testPair, session(bds)))

	c := newClient(t)
	stunPkt := signedBinding(testPair, testPwd)
	send(t, c, relayAddr, stunPkt)
	bds.expect(t, stunPkt)
	expectReply(t, c, relayAddr, stunPkt)

	send(t, c, relayAddr, dtlsData)
	bds.expect(t, dtlsData)
	expectReply(t, c, relayAddr, dtlsData)
}

// With an SO_REUSEPORT group, every socket is read, and a session answers
// through the socket its client's datagrams arrive on.
func TestRelayServesEverySocketOfItsGroup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SO_REUSEPORT groups are Linux only here")
	}
	socks, err := ListenUDP(0, 2)
	require.NoError(t, err)
	require.Len(t, socks, 2)
	opt := defaultOpts(nil)
	opt.Sockets = socks[1:]
	r, err := NewRelay(socks[0], NewMemoryRegistry(), NewMemoryRegistry(), opt)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = r.Serve(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		<-done
		for _, c := range socks {
			_ = c.Close()
		}
	})
	relayAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(socks[0].LocalAddr().(*net.UDPAddr).Port))

	// Whichever socket the kernel hands each client to, its echo comes back from the relay's port.
	used := map[*net.UDPConn]bool{}
	for i := range 8 {
		bds := startBDS(t)
		pair := fmt.Sprintf("2c7%d:QXyz", i)
		require.NoError(t, r.Register(t.Context(), pair, session(bds)))
		c := newClient(t)
		stunPkt := signedBinding(pair, testPwd)
		send(t, c, relayAddr, stunPkt)
		bds.expect(t, stunPkt)
		expectReply(t, c, relayAddr, stunPkt)
		r.mu.Lock()
		used[r.byPair[pair].out] = true
		r.mu.Unlock()
	}
	t.Logf("the kernel spread 8 clients over %d of 2 sockets", len(used))

	// A client bound through the second socket gets its replies through it.
	bds := startBDS(t)
	require.NoError(t, r.Register(t.Context(), "2c79:QXyz", session(bds)))
	c := newClient(t)
	rs, reason := r.bind(socks[1], clientAddr(c), "2c79:QXyz", session(bds), true)
	require.NotNil(t, rs, reason)
	assert.Same(t, socks[1], rs.out)
	_, err = rs.upstream.Write(dtlsData) // the stand-in BDS echoes it to the relay, which pipes it to the client
	require.NoError(t, err)
	bds.expect(t, dtlsData)
	expectReply(t, c, relayAddr, dtlsData)
}

// A session replies through the socket its client's datagrams arrive on, and
// follows the client to another socket. Two plain sockets on different ports
// make the replying socket visible in the reply's source port; inside one
// SO_REUSEPORT group every socket shares the port. Runs on every OS.
func TestRelayRepliesThroughTheSocketItsClientUses(t *testing.T) {
	a, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	b, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	opt := defaultOpts(nil)
	opt.Sockets = []*net.UDPConn{b}
	r, err := NewRelay(a, NewMemoryRegistry(), NewMemoryRegistry(), opt)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = r.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done; _ = a.Close(); _ = b.Close() })
	addrA := a.LocalAddr().(*net.UDPAddr).AddrPort()
	addrB := b.LocalAddr().(*net.UDPAddr).AddrPort()

	for i, to := range []netip.AddrPort{addrA, addrB} {
		bds := startBDS(t)
		pair := fmt.Sprintf("2c8%d:QXyz", i)
		require.NoError(t, r.Register(t.Context(), pair, session(bds)))
		c := newClient(t)
		stunPkt := signedBinding(pair, testPwd)
		send(t, c, to, stunPkt)
		bds.expect(t, stunPkt)
		expectReply(t, c, to, stunPkt) // from the socket the client used, not the relay's first
		send(t, c, to, dtlsData)
		bds.expect(t, dtlsData)
		expectReply(t, c, to, dtlsData)

		if i == 0 { // the same client moves to the other socket: its replies move with it
			send(t, c, addrB, dtlsData)
			bds.expect(t, dtlsData)
			expectReply(t, c, addrB, dtlsData)
		}
	}
}

func TestRelayDropsSTUNWithABadIntegrity(t *testing.T) {
	bds := startBDS(t)
	m := NewMetrics(prometheus.NewRegistry())
	r, relayAddr := startRelay(t, NewMemoryRegistry(), NewMemoryRegistry(), defaultOpts(m))
	require.NoError(t, r.Register(t.Context(), testPair, session(bds)))

	c := newClient(t)
	send(t, c, relayAddr, signedBinding(testPair, "not-the-ice-password-000"))
	bds.expectNothing(t)
	assert.Equal(t, 1.0, testutil.ToFloat64(m.UDPDropped.WithLabelValues("bad_integrity")))
	_, bound := r.boundPair(clientAddr(c))
	assert.False(t, bound)
}

func TestRelayDropsUnknownNonSTUN(t *testing.T) {
	bds := startBDS(t)
	m := NewMetrics(prometheus.NewRegistry())
	r, relayAddr := startRelay(t, NewMemoryRegistry(), NewMemoryRegistry(), defaultOpts(m))
	require.NoError(t, r.Register(t.Context(), testPair, session(bds)))

	c := newClient(t)
	send(t, c, relayAddr, dtlsData)
	bds.expectNothing(t)
	assert.Equal(t, 1.0, testutil.ToFloat64(m.UDPDropped.WithLabelValues("unknown_peer")))
}

func TestRelayRebindsOnAVerifiedCheckFromANewAddress(t *testing.T) {
	bds := startBDS(t)
	r, relayAddr := startRelay(t, NewMemoryRegistry(), NewMemoryRegistry(), defaultOpts(nil))
	require.NoError(t, r.Register(t.Context(), testPair, session(bds)))

	old := newClient(t)
	first := signedBinding(testPair, testPwd)
	send(t, old, relayAddr, first)
	bds.expect(t, first)
	expectReply(t, old, relayAddr, first)

	moved := newClient(t)
	second := signedBinding(testPair, testPwd)
	send(t, moved, relayAddr, second)
	bds.expect(t, second)
	expectReply(t, moved, relayAddr, second)

	send(t, old, relayAddr, dtlsData)
	bds.expectNothing(t)
	_, bound := r.boundPair(clientAddr(old))
	assert.False(t, bound)
	pair, bound := r.boundPair(clientAddr(moved))
	assert.True(t, bound)
	assert.Equal(t, testPair, pair)
}

func TestRelayIgnoresADTLSAlertFromTheClientSide(t *testing.T) {
	bds := startBDS(t)
	r, relayAddr := startRelay(t, NewMemoryRegistry(), NewMemoryRegistry(), defaultOpts(nil))
	require.NoError(t, r.Register(t.Context(), testPair, session(bds)))

	c := newClient(t)
	stunPkt := signedBinding(testPair, testPwd)
	send(t, c, relayAddr, stunPkt)
	bds.expect(t, stunPkt)

	alert := []byte{0x15, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 9, 0, 2, 2, 0}
	send(t, c, relayAddr, alert)
	bds.expect(t, alert)
	send(t, c, relayAddr, dtlsData)
	bds.expect(t, dtlsData)
	pair, bound := r.boundPair(clientAddr(c))
	assert.True(t, bound)
	assert.Equal(t, testPair, pair)
}

func sharedRedis(t *testing.T) (*miniredis.Miniredis, Registry) {
	mr := miniredis.RunT(t)
	return mr, newTestRedisRegistry(t, mr.Addr())
}

func TestRelayRelaysASessionSignaledOnAnotherReplica(t *testing.T) {
	bds := startBDS(t)
	_, shared := sharedRedis(t)
	a, _ := startRelay(t, NewMemoryRegistry(), shared, defaultOpts(nil))
	_, bAddr := startRelay(t, NewMemoryRegistry(), shared, defaultOpts(nil))
	require.NoError(t, a.Register(t.Context(), testPair, session(bds)))

	c := newClient(t)
	// B learns the pair from the shared registry off its read loop, so the
	// first checks may be dropped; a client retransmits them.
	retransmit(t, c, bAddr, signedBinding(testPair, testPwd), bds)
	send(t, c, bAddr, dtlsData)
	bds.expect(t, dtlsData)
}

func TestRelayForwardsNonSTUNFromAClientBoundOnAnotherReplica(t *testing.T) {
	bds := startBDS(t)
	mr, shared := sharedRedis(t)
	a, aAddr := startRelay(t, NewMemoryRegistry(), shared, defaultOpts(nil))
	_, bAddr := startRelay(t, NewMemoryRegistry(), shared, defaultOpts(nil))
	require.NoError(t, a.Register(t.Context(), testPair, session(bds)))

	c := newClient(t)
	stunPkt := signedBinding(testPair, testPwd)
	send(t, c, aAddr, stunPkt)
	bds.expect(t, stunPkt)
	expectReply(t, c, aAddr, stunPkt)
	assert.Eventually(t, func() bool { return mr.Exists("nn:client:" + clientAddr(c).String()) },
		2*time.Second, 10*time.Millisecond, "bind on A reaches the shared registry")

	// Failover: the next packets of the same client land on B, and they are DTLS.
	retransmit(t, c, bAddr, dtlsData, bds)
}

func TestRelayReapsIdleSessions(t *testing.T) {
	bds := startBDS(t)
	opt := defaultOpts(nil)
	opt.IdleTimeout = 50 * time.Millisecond
	r, relayAddr := startRelay(t, NewMemoryRegistry(), NewMemoryRegistry(), opt)
	require.NoError(t, r.Register(t.Context(), testPair, session(bds)))

	c := newClient(t)
	stunPkt := signedBinding(testPair, testPwd)
	send(t, c, relayAddr, stunPkt)
	bds.expect(t, stunPkt)
	rs := r.activeSession(testPair)
	require.NotNil(t, rs)

	time.Sleep(100 * time.Millisecond)
	assert.Eventually(t, func() bool { _, bound := r.boundPair(clientAddr(c)); return !bound },
		time.Second, 10*time.Millisecond)
	assert.True(t, r.activeSession(testPair) == nil)
	_, err := rs.upstream.Write([]byte{1})
	assert.True(t, isClosed(err), "upstream socket is closed, got %v", err)
}

func TestRelayRefusesBindsBeyondMaxSessions(t *testing.T) {
	bds := startBDS(t)
	m := NewMetrics(prometheus.NewRegistry())
	_, shared := sharedRedis(t)
	opt := defaultOpts(m)
	opt.MaxSessions = 1
	a, _ := startRelay(t, NewMemoryRegistry(), shared, defaultOpts(nil))
	b, bAddr := startRelay(t, NewMemoryRegistry(), shared, opt)

	// Signal time: B holds one session, so B refuses a second.
	require.NoError(t, b.Register(t.Context(), testPair, session(bds)))
	assert.ErrorIs(t, b.Register(t.Context(), "2c69:Abcd", session(bds)), ErrSessionCap)

	// Bind time: a pair signaled on A also counts once it binds on B.
	const other = "2c69:Efgh"
	require.NoError(t, a.Register(t.Context(), other, session(bds)))
	first := newClient(t)
	p1 := signedBinding(testPair, testPwd)
	send(t, first, bAddr, p1)
	bds.expect(t, p1)

	second := newClient(t)
	for range 10 {
		send(t, second, bAddr, signedBinding(other, testPwd))
		time.Sleep(30 * time.Millisecond)
	}
	bds.expectNothing(t)
	assert.GreaterOrEqual(t, testutil.ToFloat64(m.UDPDropped.WithLabelValues("session_cap")), 1.0)
}

func TestRelayRefusesRegisterBeyondThePerServerCap(t *testing.T) {
	opt := defaultOpts(nil)
	opt.MaxSessionsPerServer = 1
	r, _ := startRelay(t, NewMemoryRegistry(), nil, opt)
	require.NoError(t, r.Register(t.Context(), "aaaa:0001", Session{ServerID: "srv-1", IcePwd: testPwd}))
	assert.ErrorIs(t, r.Register(t.Context(), "aaaa:0002", Session{ServerID: "srv-1", IcePwd: testPwd}), ErrSessionCap)
	assert.NoError(t, r.Register(t.Context(), "aaaa:0003", Session{ServerID: "srv-2", IcePwd: testPwd}))
}

// trusted is a session signaled on the main listener, where PROXY v2 gives the player's own IP.
func trusted(b *fakeBDS, server, ip string) Session {
	s := session(b)
	s.ServerID, s.SignalIP, s.SignalIPTrusted = server, netip.MustParseAddr(ip), true
	return s
}

func TestRelayCapsSessionsPerIPPerServer(t *testing.T) {
	bds := startBDS(t)
	opt := defaultOpts(nil)
	opt.MaxPerIPPerServer = 16
	r, _ := startRelay(t, NewMemoryRegistry(), nil, opt)
	for i := range 16 {
		require.NoError(t, r.Register(t.Context(), fmt.Sprintf("2c69:a%03d", i), trusted(bds, "srv-1", "198.51.100.7")))
	}
	assert.ErrorIs(t, r.Register(t.Context(), "2c69:a016", trusted(bds, "srv-1", "198.51.100.7")), ErrSessionCap, "the 17th is refused")
	assert.ErrorIs(t, r.Register(t.Context(), "2c69:a017", trusted(bds, "srv-1", "::ffff:198.51.100.7")), ErrSessionCap,
		"an IPv4-mapped address is the same IPv4 key")
	assert.NoError(t, r.Register(t.Context(), "2c69:b000", trusted(bds, "srv-2", "198.51.100.7")), "another server is unaffected")
	assert.NoError(t, r.Register(t.Context(), "2c69:c000", trusted(bds, "srv-1", "198.51.100.8")), "another IP is unaffected")
}

func TestRelayBindingDoesNotFreeThePerIPSlot(t *testing.T) {
	bds := startBDS(t)
	opt := defaultOpts(nil)
	opt.MaxPerIPPerServer = 2
	r, relayAddr := startRelay(t, NewMemoryRegistry(), nil, opt)
	require.NoError(t, r.Register(t.Context(), testPair, trusted(bds, "srv-1", "198.51.100.7")))
	require.NoError(t, r.Register(t.Context(), "2c69:0002", trusted(bds, "srv-1", "198.51.100.7")))

	c := newClient(t)
	p := signedBinding(testPair, testPwd)
	send(t, c, relayAddr, p)
	bds.expect(t, p)
	assert.ErrorIs(t, r.Register(t.Context(), "2c69:0003", trusted(bds, "srv-1", "198.51.100.7")), ErrSessionCap,
		"a bound session still holds its signaling IP's slot")
}

func TestRelayDoesNotCountUntrustedSessionsPerIP(t *testing.T) {
	bds := startBDS(t)
	opt := defaultOpts(nil)
	opt.MaxPerIPPerServer, opt.MaxSessionsPerServer = 2, 20
	r, _ := startRelay(t, NewMemoryRegistry(), nil, opt)
	legacy := func() Session { // the legacy listener: every player arrives from the relay's address
		s := session(bds)
		s.SignalIP = netip.MustParseAddr("10.200.0.1")
		return s
	}
	for i := range 20 {
		require.NoError(t, r.Register(t.Context(), fmt.Sprintf("2c69:u%03d", i), legacy()))
	}
	assert.ErrorIs(t, r.Register(t.Context(), "2c69:u020", legacy()), ErrSessionCap, "the per-server cap still applies")
}

func TestRelayGroupsIPv6PerSlash64(t *testing.T) {
	bds := startBDS(t)
	opt := defaultOpts(nil)
	opt.MaxPerIPPerServer = 2
	r, _ := startRelay(t, NewMemoryRegistry(), nil, opt)
	require.NoError(t, r.Register(t.Context(), "2c69:v001", trusted(bds, "srv-1", "2001:db8:1:2::1")))
	require.NoError(t, r.Register(t.Context(), "2c69:v002", trusted(bds, "srv-1", "2001:db8:1:2:ffff:ffff:ffff:ffff")))
	assert.ErrorIs(t, r.Register(t.Context(), "2c69:v003", trusted(bds, "srv-1", "2001:db8:1:2::abcd")), ErrSessionCap, "same /64")
	assert.NoError(t, r.Register(t.Context(), "2c69:v004", trusted(bds, "srv-1", "2001:db8:1:3::1")), "another /64")
}

func TestRelayRejectsATrustedSessionWithoutAnIP(t *testing.T) {
	bds := startBDS(t)
	r, _ := startRelay(t, NewMemoryRegistry(), nil, defaultOpts(nil))
	s := session(bds)
	s.SignalIPTrusted = true
	err := r.Register(t.Context(), testPair, s)
	assert.ErrorIs(t, err, ErrInvalidSignalIP)
	assert.NotErrorIs(t, err, ErrSessionCap)
	assert.True(t, r.activeSession(testPair) == nil, "nothing is recorded")
}

func TestRelayReapsSessionsPastHardReap(t *testing.T) {
	bds := startBDS(t)
	opt := defaultOpts(nil)
	opt.HardReap = 100 * time.Millisecond
	r, relayAddr := startRelay(t, NewMemoryRegistry(), nil, opt)
	// Never is registered first, so it is never younger than testPair: the reap
	// pass that drops testPair has already dropped it.
	require.NoError(t, r.Register(t.Context(), "2c69:Never", session(bds)))
	require.NoError(t, r.Register(t.Context(), testPair, session(bds)))

	c := newClient(t)
	stunPkt := signedBinding(testPair, testPwd)
	send(t, c, relayAddr, stunPkt)
	bds.expect(t, stunPkt)
	rs := r.activeSession(testPair)
	require.NotNil(t, rs)

	// The client stays busy, so only the hard reap can end the session.
	deadline := time.Now().Add(time.Second)
	for r.activeSession(testPair) != nil && time.Now().Before(deadline) {
		send(t, c, relayAddr, dtlsData)
		time.Sleep(10 * time.Millisecond)
	}
	assert.True(t, r.activeSession(testPair) == nil, "a busy session is reaped past HardReap")
	assert.True(t, r.activeSession("2c69:Never") == nil, "a signaled session is reaped past HardReap")
	_, err := rs.upstream.Write([]byte{1})
	assert.True(t, isClosed(err), "upstream socket is closed, got %v", err)
}

func TestRelayAdoptionKeepsTheFirstSignalAge(t *testing.T) {
	bds := startBDS(t)
	_, shared := sharedRedis(t)
	m := NewMetrics(prometheus.NewRegistry())
	opt := defaultOpts(m)
	opt.HardReap = 300 * time.Millisecond
	a, _ := startRelay(t, NewMemoryRegistry(), shared, defaultOpts(nil))
	b, bAddr := startRelay(t, NewMemoryRegistry(), shared, opt)

	// Signaled on A 600 ms ago: older than B's HardReap, so B must not adopt it.
	require.NoError(t, a.Register(t.Context(), testPair, session(bds)))
	time.Sleep(600 * time.Millisecond)
	old := newClient(t)
	check := signedBinding(testPair, testPwd)
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		send(t, old, bAddr, check)
	}
	assert.True(t, b.activeSession(testPair) == nil, "an old session is not adopted with a fresh age")
	assert.GreaterOrEqual(t, testutil.ToFloat64(m.UDPDropped.WithLabelValues("hard_reaped")), 1.0)
	select {
	case <-bds.got:
		t.Fatal("BDS got a check of a session past HardReap")
	default:
	}

	// Control: a young session signaled on A is adopted by B.
	const young = "2c69:Yng1"
	require.NoError(t, a.Register(t.Context(), young, session(bds)))
	retransmit(t, newClient(t), bAddr, signedBinding(young, testPwd), bds)
}

func TestRelaySessionsGaugeTracksSignaledAndBound(t *testing.T) {
	bds := startBDS(t)
	m := NewMetrics(prometheus.NewRegistry())
	opt := defaultOpts(m)
	opt.HardReap = 300 * time.Millisecond
	r, relayAddr := startRelay(t, NewMemoryRegistry(), nil, opt)
	gauge := func(state string) float64 {
		return testutil.ToFloat64(m.Sessions.WithLabelValues("srv-1", state, "false"))
	}

	require.NoError(t, r.Register(t.Context(), testPair, session(bds)))
	assert.Equal(t, 1.0, gauge("signaled"))
	assert.Equal(t, 0.0, gauge("bound"))

	for range 2 { // bind, then rebind from a new address
		c := newClient(t)
		p := signedBinding(testPair, testPwd)
		send(t, c, relayAddr, p)
		bds.expect(t, p)
		assert.Equal(t, 0.0, gauge("signaled"))
		assert.Equal(t, 1.0, gauge("bound"))
	}

	assert.Eventually(t, func() bool { return gauge("bound") == 0 }, 2*time.Second, 10*time.Millisecond, "reap")
	assert.Equal(t, 0.0, gauge("signaled"))
}

func TestRelayRegisterSurvivesASharedRegistryOutage(t *testing.T) {
	mr, shared := sharedRedis(t)
	mr.Close()
	m := NewMetrics(prometheus.NewRegistry())
	local := NewMemoryRegistry()
	r, _ := startRelay(t, local, shared, defaultOpts(m))
	require.NoError(t, r.Register(t.Context(), testPair, Session{IcePwd: testPwd}))
	_, ok, err := local.GetSession(t.Context(), testPair)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, 1.0, testutil.ToFloat64(m.RegistryErrors))
}

func TestNewRelayRejectsZeroTimeouts(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer conn.Close()
	for name, zero := range map[string]func(*RelayOptions){
		"UnboundTTL":           func(o *RelayOptions) { o.UnboundTTL = 0 },
		"IdleTimeout":          func(o *RelayOptions) { o.IdleTimeout = 0 },
		"MaxSessions":          func(o *RelayOptions) { o.MaxSessions = 0 },
		"MaxSessionsPerServer": func(o *RelayOptions) { o.MaxSessionsPerServer = -1 },
		"MaxPerIPPerServer":    func(o *RelayOptions) { o.MaxPerIPPerServer = 0 },
	} {
		opt := defaultOpts(nil)
		zero(&opt)
		_, err := NewRelay(conn, NewMemoryRegistry(), nil, opt)
		assert.Error(t, err, name)
	}
	opt := defaultOpts(nil)
	opt.HardReap = 0 // off
	_, err = NewRelay(conn, NewMemoryRegistry(), nil, opt)
	assert.NoError(t, err)
}

// hungRegistry is a shared registry whose every call waits for its context to end,
// like a Dragonfly that accepts and never answers.
type hungRegistry struct{}

func (hungRegistry) PutSession(ctx context.Context, _ string, _ Session, _ time.Duration) error {
	<-ctx.Done()
	return ctx.Err()
}
func (hungRegistry) GetSession(ctx context.Context, _ string) (Session, bool, error) {
	<-ctx.Done()
	return Session{}, false, ctx.Err()
}
func (hungRegistry) BindClient(ctx context.Context, _ netip.AddrPort, _ string, _ time.Duration) error {
	<-ctx.Done()
	return ctx.Err()
}
func (hungRegistry) LookupClient(ctx context.Context, _ netip.AddrPort) (string, bool, error) {
	<-ctx.Done()
	return "", false, ctx.Err()
}
func (hungRegistry) DeleteClient(ctx context.Context, _ netip.AddrPort) error {
	<-ctx.Done()
	return ctx.Err()
}
func (hungRegistry) MarkReached(ctx context.Context, _ string, _ time.Duration) error {
	<-ctx.Done()
	return ctx.Err()
}
func (hungRegistry) Reached(ctx context.Context, _ string) (bool, error) {
	<-ctx.Done()
	return false, ctx.Err()
}

func TestRelayReadLoopNeverWaitsOnASlowSharedRegistry(t *testing.T) {
	bds := startBDS(t)
	r, relayAddr := startRelay(t, NewMemoryRegistry(), hungRegistry{}, defaultOpts(nil))
	require.NoError(t, r.Register(t.Context(), testPair, session(bds)))

	c := newClient(t)
	stunPkt := signedBinding(testPair, testPwd)
	send(t, c, relayAddr, stunPkt)
	bds.expect(t, stunPkt)

	for i := range 20 {
		send(t, newClient(t), relayAddr, dtlsData)
		send(t, newClient(t), relayAddr, signedBinding(fmt.Sprintf("zz%02d:QXyz", i), testPwd))
	}
	start := time.Now()
	send(t, c, relayAddr, dtlsData)
	select {
	case got := <-bds.got:
		assert.Equal(t, dtlsData, got)
		assert.Less(t, time.Since(start), 200*time.Millisecond, "a bound client waited on the shared registry")
	case <-time.After(15 * time.Second):
		t.Fatal("BDS got nothing")
	}
}

// countingRegistry counts lookups of client addresses and of sessions.
type countingRegistry struct {
	Registry
	lookups, gets atomic.Int32
}

func (c *countingRegistry) GetSession(ctx context.Context, pair string) (Session, bool, error) {
	c.gets.Add(1)
	return c.Registry.GetSession(ctx, pair)
}

func (c *countingRegistry) LookupClient(ctx context.Context, client netip.AddrPort) (string, bool, error) {
	c.lookups.Add(1)
	return c.Registry.LookupClient(ctx, client)
}

func TestRelayLooksUpOnlyDTLSShapedStrangersOncePerWindow(t *testing.T) {
	shared := &countingRegistry{Registry: NewMemoryRegistry()}
	_, relayAddr := startRelay(t, NewMemoryRegistry(), shared, defaultOpts(nil))

	raknetPing := []byte{0x01, 0, 0, 0, 0, 0, 0, 0, 1}
	stranger := newClient(t)
	send(t, stranger, relayAddr, raknetPing)
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, int32(0), shared.lookups.Load(), "a non-DTLS stranger costs no lookup")

	for range 5 {
		send(t, stranger, relayAddr, dtlsData)
	}
	assert.Eventually(t, func() bool { return shared.lookups.Load() == 1 }, time.Second, 10*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, int32(1), shared.lookups.Load(), "repeated junk from one address costs one lookup")
}

func TestRelayKeepsABoundAddressOnACheckForAnotherPair(t *testing.T) {
	bds1, bds2 := startBDS(t), startBDS(t)
	m := NewMetrics(prometheus.NewRegistry())
	r, relayAddr := startRelay(t, NewMemoryRegistry(), NewMemoryRegistry(), defaultOpts(m))
	const pair2 = "9f3a:QXyz"
	require.NoError(t, r.Register(t.Context(), testPair, session(bds1)))
	require.NoError(t, r.Register(t.Context(), pair2, Session{ServerID: "srv-2", Target: bds2.addr, IcePwd: testPwd}))

	c := newClient(t)
	first := signedBinding(testPair, testPwd)
	send(t, c, relayAddr, first)
	bds1.expect(t, first)
	expectReply(t, c, relayAddr, first)

	// A correctly signed check for another pair from the bound address (a spoofed
	// takeover, or a reused ip:port) must not move the address.
	send(t, c, relayAddr, signedBinding(pair2, testPwd))
	bds2.expectNothing(t)
	bds1.expectNothing(t)
	assert.Equal(t, 1.0, testutil.ToFloat64(m.UDPDropped.WithLabelValues("pair_mismatch")))

	send(t, c, relayAddr, dtlsData)
	bds1.expect(t, dtlsData)
	pair, bound := r.boundPair(clientAddr(c))
	assert.True(t, bound)
	assert.Equal(t, testPair, pair)
	rs2 := r.activeSession(pair2)
	assert.True(t, rs2 != nil && rs2.upstream == nil, "the other pair stays signaled, not bound")
}

func TestRelayRebindDeletesTheOldClientKey(t *testing.T) {
	bds := startBDS(t)
	mr, shared := sharedRedis(t)
	r, relayAddr := startRelay(t, NewMemoryRegistry(), shared, defaultOpts(nil))
	require.NoError(t, r.Register(t.Context(), testPair, session(bds)))

	old, moved := newClient(t), newClient(t)
	for _, c := range []*net.UDPConn{old, moved} {
		p := signedBinding(testPair, testPwd)
		send(t, c, relayAddr, p)
		bds.expect(t, p)
		expectReply(t, c, relayAddr, p)
	}
	assert.Eventually(t, func() bool {
		return mr.Exists("nn:client:"+clientAddr(moved).String()) && !mr.Exists("nn:client:"+clientAddr(old).String())
	}, 2*time.Second, 10*time.Millisecond, "the shared registry holds only the new address")
}

// slowBindRegistry takes 30 ms per BindClient and records how many ran at once.
type slowBindRegistry struct {
	Registry
	mu            sync.Mutex
	running, peak int
	calls         int
	last          netip.AddrPort
}

func (s *slowBindRegistry) BindClient(ctx context.Context, client netip.AddrPort, pair string, ttl time.Duration) error {
	s.mu.Lock()
	s.running++
	s.calls++
	s.peak = max(s.peak, s.running)
	s.mu.Unlock()
	time.Sleep(30 * time.Millisecond)
	s.mu.Lock()
	s.running--
	s.last = client
	s.mu.Unlock()
	return s.Registry.BindClient(ctx, client, pair, ttl)
}

func TestRelayCoalescesSharedWritesOfARebindingSession(t *testing.T) {
	bds := startBDS(t)
	shared := &slowBindRegistry{Registry: NewMemoryRegistry()}
	r, relayAddr := startRelay(t, NewMemoryRegistry(), shared, defaultOpts(nil))
	require.NoError(t, r.Register(t.Context(), testPair, session(bds)))

	var latest netip.AddrPort
	for range 20 {
		c := newClient(t)
		p := signedBinding(testPair, testPwd)
		send(t, c, relayAddr, p)
		bds.expect(t, p)
		latest = clientAddr(c)
	}
	assert.Eventually(t, func() bool {
		shared.mu.Lock()
		defer shared.mu.Unlock()
		return shared.running == 0 && shared.last == latest
	}, 3*time.Second, 10*time.Millisecond, "the latest address wins")
	shared.mu.Lock()
	defer shared.mu.Unlock()
	assert.Equal(t, 1, shared.peak, "at most one shared write in flight per session")
	assert.Less(t, shared.calls, 20, "rebinds are coalesced")
}

func TestRelayServeLeavesNoGoroutinesWhenItsSocketCloses(t *testing.T) {
	settled := func(limit int) bool {
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if runtime.NumGoroutine() <= limit {
				return true
			}
		}
		return false
	}
	before := runtime.NumGoroutine()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	r, err := NewRelay(conn, NewMemoryRegistry(), NewMemoryRegistry(), defaultOpts(nil))
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- r.Serve(t.Context()) }() // the context stays live
	time.Sleep(50 * time.Millisecond)
	_ = conn.Close()
	select {
	case err := <-done:
		assert.True(t, isClosed(err), "Serve returns the close, got %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return")
	}
	assert.True(t, settled(before), "workers and reaper exit with Serve: %d goroutines, %d before", runtime.NumGoroutine(), before)
}

// bindingWithUsername is an unsigned STUN binding request whose USERNAME is n bytes.
func bindingWithUsername(n int) []byte {
	attr := (4 + n + 3) &^ 3
	pkt := make([]byte, 20+attr)
	binary.BigEndian.PutUint16(pkt[0:], 0x0001)
	binary.BigEndian.PutUint16(pkt[2:], uint16(attr))
	binary.BigEndian.PutUint32(pkt[4:], stunMagicCookie)
	binary.BigEndian.PutUint16(pkt[20:], stunAttrUsername)
	binary.BigEndian.PutUint16(pkt[22:], uint16(n))
	for i := range n {
		pkt[24+i] = 'a'
	}
	return pkt
}

func TestRelayDropsAnOversizedUsernameWithoutALookup(t *testing.T) {
	// RFC 5389 section 15.3: a USERNAME is fewer than 513 bytes.
	for _, tc := range []struct {
		n       int
		dropped bool
	}{{512, false}, {513, true}} {
		t.Run(fmt.Sprint(tc.n), func(t *testing.T) {
			m := NewMetrics(prometheus.NewRegistry())
			local, shared := &countingRegistry{Registry: NewMemoryRegistry()}, &countingRegistry{Registry: NewMemoryRegistry()}
			_, relayAddr := startRelay(t, local, shared, defaultOpts(m))
			pkt := bindingWithUsername(tc.n)
			u, ok := STUNUsername(pkt)
			require.True(t, ok)
			require.Len(t, u, tc.n)

			send(t, newClient(t), relayAddr, pkt)
			if tc.dropped {
				assert.Eventually(t, func() bool { return testutil.ToFloat64(m.UDPDropped.WithLabelValues("bad_username")) == 1 },
					time.Second, 10*time.Millisecond)
				time.Sleep(100 * time.Millisecond)
				assert.Equal(t, int32(0), local.gets.Load()+shared.gets.Load(), "an oversized USERNAME is never a lookup key")
				return
			}
			assert.Eventually(t, func() bool { return shared.gets.Load() == 1 }, time.Second, 10*time.Millisecond,
				"a 512-byte USERNAME is looked up")
			assert.Equal(t, 0.0, testutil.ToFloat64(m.UDPDropped.WithLabelValues("bad_username")))
		})
	}
}

func TestRelayCountsAFullQueueOnItsOwnCounterOncePerRefresh(t *testing.T) {
	bds := startBDS(t)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer conn.Close()
	m := NewMetrics(prometheus.NewRegistry())
	r, err := NewRelay(conn, NewMemoryRegistry(), NewMemoryRegistry(), defaultOpts(m))
	require.NoError(t, err)
	for range sharedQueue { // no Serve, so nothing drains the queue
		r.jobs <- func(context.Context) {}
	}
	up, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(bds.addr))
	require.NoError(t, err)
	defer up.Close()
	rs := &relaySession{pair: testPair, upstream: up}

	r.forward(rs, dtlsData)
	r.forward(rs, dtlsData)
	bds.expect(t, dtlsData)
	bds.expect(t, dtlsData)
	assert.Equal(t, 1.0, testutil.ToFloat64(m.RegistryQueueFull), "one skipped write per retry backoff, not one per datagram")
	assert.Equal(t, 0.0, testutil.ToFloat64(m.UDPDropped.WithLabelValues("queue_full")), "the datagram was forwarded, not dropped")
	assert.Equal(t, 0.0, testutil.ToFloat64(m.RegistryErrors), "a full queue is not a registry error")
}

// failingPutRegistry fails PutSession while fail is set.
type failingPutRegistry struct {
	Registry
	fail atomic.Bool
}

func (f *failingPutRegistry) PutSession(ctx context.Context, pair string, s Session, ttl time.Duration) error {
	if f.fail.Load() {
		return fmt.Errorf("local registry down")
	}
	return f.Registry.PutSession(ctx, pair, s, ttl)
}

func TestRelayRegisterReleasesItsSlotsWhenTheLocalWriteFails(t *testing.T) {
	bds := startBDS(t)
	m := NewMetrics(prometheus.NewRegistry())
	local := &failingPutRegistry{Registry: NewMemoryRegistry()}
	opt := defaultOpts(m)
	opt.MaxSessions, opt.MaxSessionsPerServer, opt.MaxPerIPPerServer = 1, 1, 1
	r, _ := startRelay(t, local, nil, opt)

	local.fail.Store(true)
	require.Error(t, r.Register(t.Context(), testPair, trusted(bds, "srv-1", "198.51.100.7")))
	assert.True(t, r.activeSession(testPair) == nil, "nothing is kept")
	assert.Equal(t, 0.0, testutil.ToFloat64(m.Sessions.WithLabelValues("srv-1", "signaled", "false")))

	local.fail.Store(false)
	assert.NoError(t, r.Register(t.Context(), "2c69:0002", trusted(bds, "srv-1", "198.51.100.7")),
		"the global, per-server and per-IP slots were released")
}

func TestRelayAgesItsOwnSessionsOnTheMonotonicClock(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer conn.Close()
	opt := defaultOpts(nil)
	opt.HardReap = 10 * time.Minute
	r, err := NewRelay(conn, NewMemoryRegistry(), nil, opt)
	require.NoError(t, err)
	require.NoError(t, r.Register(t.Context(), testPair, Session{ServerID: "srv-1", IcePwd: testPwd}))

	// The wall clock steps forward an hour: the wall age of CreatedAt is now past
	// both UnboundTTL and HardReap, while the session is only milliseconds old.
	r.mu.Lock()
	r.byPair[testPair].s.CreatedAt = r.byPair[testPair].s.CreatedAt.Add(-time.Hour)
	r.mu.Unlock()
	r.reap(time.Now())
	assert.NotNil(t, r.activeSession(testPair), "a session this replica created is aged on its own monotonic clock")
}

// A4-1: the reaper ages an adopted session from its first signal on any
// replica, not from the moment this replica adopted it.
func TestRelayReapsAnAdoptedSessionFromItsFirstSignal(t *testing.T) {
	bds := startBDS(t)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer conn.Close()
	opt := defaultOpts(nil)
	opt.HardReap = 10 * time.Minute
	r, err := NewRelay(conn, NewMemoryRegistry(), nil, opt)
	require.NoError(t, err)
	s := session(bds)
	s.CreatedAt = time.Now().UTC().Add(-opt.HardReap + 2*time.Second) // signaled elsewhere, 2 s short of HardReap
	rs, reason := r.bind(r.conn, netip.MustParseAddrPort("127.0.0.1:40000"), testPair, s, true)
	require.NotNil(t, rs, reason)
	r.reap(time.Now().Add(5 * time.Second))
	assert.Nil(t, r.activeSession(testPair), "adopted session is hard-reaped from its first-signal age")
	r.closeAll()
}

// A4-2: lastSeen and lastShared are offsets on the relay's own monotonic
// epoch, never wall-clock nanos, so a wall-clock step on this replica can
// neither idle-reap a live session nor keep a dead one. (A test cannot step the
// process wall clock; it pins the representation the reaper compares.)
func TestRelayStampsClientTrafficOnItsMonotonicEpoch(t *testing.T) {
	bds := startBDS(t)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer conn.Close()
	r, err := NewRelay(conn, NewMemoryRegistry(), NewMemoryRegistry(), defaultOpts(nil))
	require.NoError(t, err)
	rs, reason := r.bind(r.conn, netip.MustParseAddrPort("127.0.0.1:40000"), testPair, session(bds), true)
	require.NotNil(t, rs, reason)
	r.queuePublish(rs)
	r.forward(rs, dtlsData)
	bds.expect(t, dtlsData)

	assert.Less(t, rs.lastSeen.Load(), int64(time.Minute), "lastSeen is an offset on the relay epoch, not wall nanos")
	assert.Less(t, rs.lastShared.Load(), int64(time.Minute), "lastShared is an offset on the relay epoch, not wall nanos")
	r.reap(time.Now())
	assert.NotNil(t, r.activeSession(testPair), "a session that just sent is not idle")
	r.reap(time.Now().Add(2 * time.Minute))
	assert.Nil(t, r.activeSession(testPair), "an idle bound session is still reaped on the monotonic clock")
}

// A4-3 (ruling RN-4 (b)): a refresh skipped on a full queue is retried about a
// second later, not IdleTimeout/2 later, so the shared keys (TTL IdleTimeout)
// keep their one-refresh slack.
func TestRelayRetriesASkippedSharedWriteAfterABackoff(t *testing.T) {
	bds := startBDS(t)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer conn.Close()
	m := NewMetrics(prometheus.NewRegistry())
	r, err := NewRelay(conn, NewMemoryRegistry(), NewMemoryRegistry(), defaultOpts(m)) // IdleTimeout 1 min
	require.NoError(t, err)
	for range sharedQueue { // no Serve, so nothing drains the queue
		r.jobs <- func(context.Context) {}
	}
	up, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(bds.addr))
	require.NoError(t, err)
	defer up.Close()
	rs := &relaySession{pair: testPair, upstream: up}

	r.forward(rs, dtlsData)
	bds.expect(t, dtlsData)
	time.Sleep(sharedRetry + 100*time.Millisecond)
	r.forward(rs, dtlsData)
	bds.expect(t, dtlsData)
	assert.Equal(t, 2.0, testutil.ToFloat64(m.RegistryQueueFull), "the skipped write was retried after the backoff")

	<-r.jobs // room again: the next retry is queued
	time.Sleep(sharedRetry + 100*time.Millisecond)
	r.forward(rs, dtlsData)
	bds.expect(t, dtlsData)
	assert.Equal(t, 2.0, testutil.ToFloat64(m.RegistryQueueFull))
	assert.Len(t, r.jobs, sharedQueue, "the retry took the free slot")
}

// slowClientRegistry answers client lookups only when their context ends, like
// a shared registry swamped by a flood of them; session lookups stay fast.
type slowClientRegistry struct{ Registry }

func (slowClientRegistry) LookupClient(ctx context.Context, _ netip.AddrPort) (string, bool, error) {
	<-ctx.Done()
	return "", false, ctx.Err()
}

// Review I-2 (probe B): DTLS-shaped junk from many source ports fills the
// client-lookup queue, and a session signaled on another replica is still
// adopted at once, because session lookups have a budget, queue and workers of
// their own.
func TestRelayAdoptsASessionUnderAClientLookupFlood(t *testing.T) {
	bds := startBDS(t)
	_, redisReg := sharedRedis(t)
	shared := slowClientRegistry{redisReg}
	s := session(bds)
	s.CreatedAt = time.Now().UTC()
	require.NoError(t, shared.PutSession(t.Context(), testPair, s, time.Minute)) // signaled on replica A

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	m := NewMetrics(prometheus.NewRegistry())
	r, err := NewRelay(conn, NewMemoryRegistry(), shared, defaultOpts(m))
	require.NoError(t, err)
	for i := range sharedQueue + 64 { // the read loop's view of the flood, before any worker runs
		r.handle(t.Context(), r.conn, netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(20000+i)), dtlsData)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = r.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done; _ = conn.Close() })

	start := time.Now()
	retransmit(t, newClient(t), conn.LocalAddr().(*net.UDPAddr).AddrPort(), signedBinding(testPair, testPwd), bds)
	assert.Less(t, time.Since(start), time.Second, "the join's first check waited behind the flood")
	assert.Equal(t, 64.0, testutil.ToFloat64(m.LookupsDropped.WithLabelValues("c")), "each client lookup the full queue refused is counted")
	assert.Equal(t, 0.0, testutil.ToFloat64(m.LookupsDropped.WithLabelValues("s")))
}

// Every lookup dropped because its kind's key budget is spent is counted too.
func TestRelayCountsALookupPastItsKeyBudget(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer conn.Close()
	m := NewMetrics(prometheus.NewRegistry())
	r, err := NewRelay(conn, NewMemoryRegistry(), NewMemoryRegistry(), defaultOpts(m))
	require.NoError(t, err)
	from := netip.MustParseAddrPort("192.0.2.1:20000")
	for i := range maxLookupKeys { // no Serve: the test drains the queue itself
		r.handle(t.Context(), r.conn, from, signedBinding(fmt.Sprintf("%05d:QXyz", i), testPwd))
		r.sessionLookups.lookedUntil = time.Now().Add(time.Hour) // one window for the whole loop
		<-r.sessionLookups.jobs
	}
	r.handle(t.Context(), r.conn, from, signedBinding("extra:QXyz", testPwd))
	assert.Equal(t, 1.0, testutil.ToFloat64(m.LookupsDropped.WithLabelValues("s")), "the key past the budget is counted")
	assert.Equal(t, 0.0, testutil.ToFloat64(m.LookupsDropped.WithLabelValues("c")))
}

// Review M-3: an adopted session whose upstream dial fails gives its cap slots
// back at once, not at the next reap tick.
func TestRelayReleasesAnAdoptedSessionWhoseDialFails(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer conn.Close()
	m := NewMetrics(prometheus.NewRegistry())
	opt := defaultOpts(m)
	opt.MaxSessions = 1
	r, err := NewRelay(conn, NewMemoryRegistry(), nil, opt)
	require.NoError(t, err)
	r.dialUpstream = func(netip.AddrPort) (*net.UDPConn, error) { return nil, errors.New("no route") }
	s := Session{ServerID: "srv-1", Target: netip.MustParseAddrPort("10.0.0.3:19140"), IcePwd: testPwd, CreatedAt: time.Now().UTC()}

	rs, reason := r.bind(r.conn, netip.MustParseAddrPort("192.0.2.1:40000"), testPair, s, true)
	assert.Nil(t, rs)
	assert.Equal(t, "dial_failed", reason)
	assert.Nil(t, r.activeSession(testPair), "the adopted session is not kept")
	assert.Equal(t, 0.0, testutil.ToFloat64(m.Sessions.WithLabelValues("srv-1", "signaled", "false")))
	assert.NoError(t, r.Register(t.Context(), "2c69:0002", s), "its replica slot is free again")
}

// newMintRelay routes srv-1 (funded, mints) and srv-2 (unfunded).
func newMintRelay(t *testing.T) (*Relay, *BotJoin, *miniredis.Miniredis, *RouteTable) {
	t.Helper()
	f := newBotFixture(t, false)
	f.routes.Upsert("game/mc-1", []string{"one.uniz.host"}, Backend{ServerID: "srv-1", Mint: true})
	f.routes.Upsert("game/mc-2", []string{"two.uniz.host"}, Backend{ServerID: "srv-2"})
	return f.relay, f.bot, f.mr, f.routes
}

// mintSession registers a session of server from ip and, when bound, binds
// it, then makes it look open for age.
func mintSession(t *testing.T, r *Relay, bds *fakeBDS, pair, server, ip string, bound bool, age time.Duration) {
	t.Helper()
	s := trusted(bds, server, ip)
	require.NoError(t, r.Register(t.Context(), pair, s))
	if bound {
		rs, reason := r.bind(r.conn, netip.MustParseAddrPort("127.0.0.1:40000"), pair, s, true)
		require.NotNil(t, rs, reason)
	}
	r.mu.Lock()
	r.byPair[pair].created = r.byPair[pair].created.Add(-age)
	r.mu.Unlock()
}

func TestRelayMintsAfterTenMinutesOnlyWhenMint(t *testing.T) {
	bds := startBDS(t)
	r, bot, mr, _ := newMintRelay(t)
	mintSession(t, r, bds, "a:1", "srv-1", "203.0.113.1", true, 11*time.Minute)
	mintSession(t, r, bds, "b:1", "srv-2", "203.0.113.2", true, 11*time.Minute)  // an unfunded server
	mintSession(t, r, bds, "c:1", "srv-1", "203.0.113.3", true, 9*time.Minute)   // too short
	mintSession(t, r, bds, "d:1", "srv-1", "203.0.113.4", false, 11*time.Minute) // never bound
	mintSession(t, r, bds, "e:1", "srv-9", "203.0.113.5", true, 11*time.Minute)  // its route is gone
	r.closeAll()

	require.Eventually(t, func() bool { return mr.Exists("kg:203.0.113.1") }, 2*time.Second, 10*time.Millisecond)
	v, _ := mr.Get("kg:203.0.113.1")
	assert.Equal(t, "srv-1", v, "the entry names the server that qualified it")
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, []string{"kg:203.0.113.1"}, mr.Keys())
	assert.Equal(t, 1.0, testutil.ToFloat64(bot.Metrics.KnownGoodAdded.WithLabelValues("srv-1")))
}

// Review I2: a revoke while a session is open stops its mint at the drop.
func TestRelayDoesNotMintAfterARevoke(t *testing.T) {
	bds := startBDS(t)
	r, _, mr, routes := newMintRelay(t)
	mintSession(t, r, bds, "a:1", "srv-1", "203.0.113.1", true, 11*time.Minute)
	routes.Upsert("game/mc-1", []string{"one.uniz.host"}, Backend{ServerID: "srv-1"}) // annotation removed
	r.closeAll()
	time.Sleep(100 * time.Millisecond)
	assert.Empty(t, mr.Keys(), "no kg: write for a revoked server")
}

// DEVIATIONS #1961: a session that overlaps an attack mints nothing.
func TestRelayDoesNotMintAfterAnAttack(t *testing.T) {
	bds := startBDS(t)
	r, bot, mr, _ := newMintRelay(t)
	mintSession(t, r, bds, "a:1", "srv-1", "203.0.113.1", true, 11*time.Minute)
	bot.Guard.ForceAttackForTest("srv-1")
	before := mr.CommandCount()
	r.closeAll()
	// the attack seen here stops the mint before its first store call, the record read
	assert.Never(t, func() bool { return mr.CommandCount() > before }, 300*time.Millisecond, 5*time.Millisecond,
		"the mint reached the store")
	assert.Empty(t, mr.Keys(), "no kg: write for a session under attack")
}

// Review I1: a session bound on a relay whose guard never saw its server mints
// nothing when another node recorded an attack on it during the session.
func TestRelayDoesNotMintAfterAnotherNodesAttack(t *testing.T) {
	bds := startBDS(t)
	r, bot, mr, _ := newMintRelay(t)
	mintSession(t, r, bds, "a:1", "srv-1", "203.0.113.1", true, 11*time.Minute)

	c := redis.NewClient(&redis.Options{Addr: mr.Addr(), ContextTimeoutEnabled: true})
	t.Cleanup(func() { _ = c.Close() })
	st, err := botguard.NewStore(c)
	require.NoError(t, err)
	st.SetTimeoutForTest(time.Second)
	other := botguard.New(botguard.Config{Router: "nethernet", Node: "node-b",
		Defaults: botguard.LegacySettings(false, false, 6, 5, 0, 0)}, st, botguard.NewMetrics(prometheus.NewRegistry(), "nethernet", true))
	other.ForceAttackForTest("srv-1")
	other.SaveForTest(t.Context())
	require.False(t, bot.Guard.UnderAttack("srv-1"), "this relay's guard never saw the attack")

	before := mr.CommandCount()
	r.closeAll()
	require.Eventually(t, func() bool { return mr.CommandCount() > before }, 3*time.Second, 5*time.Millisecond,
		"the mint read the attack records")
	assert.Never(t, func() bool { return mr.Exists("kg:203.0.113.1") }, 100*time.Millisecond, 5*time.Millisecond)
	assert.False(t, mr.Exists("kg:203.0.113.1"), "no kg: write for a session that overlapped the attack")
	assert.Zero(t, testutil.ToFloat64(bot.Metrics.KnownGoodAdded.WithLabelValues("srv-1")))
}

// lobbyHealth stands for the waiting lobby's checker in relay tests:
// AfterNextCheck answers the next check's (healthy, epoch) at once and counts
// its calls.
type lobbyHealth struct {
	healthy     atomic.Bool
	epoch, next atomic.Uint64
	calls       atomic.Int32
}

func (h *lobbyHealth) hooks(st *botguard.Store, m *lobby.Metrics) *LobbyHooks {
	return &LobbyHooks{Store: st, Metrics: m, Epoch: h.epoch.Load,
		AfterNextCheck: func(context.Context) (bool, uint64) { h.calls.Add(1); return h.healthy.Load(), h.next.Load() }}
}

type lobbyRelayFixture struct {
	mr     *miniredis.Miniredis
	health *lobbyHealth
	lm     *lobby.Metrics
	hooks  *LobbyHooks
}

// newLobbyRelayFixture: a lobby store on miniredis and a healthy lobby whose
// next check passes with the epoch unchanged.
func newLobbyRelayFixture(t *testing.T) *lobbyRelayFixture {
	t.Helper()
	mr := miniredis.RunT(t)
	c := redis.NewClient(&redis.Options{Addr: mr.Addr(), ContextTimeoutEnabled: true})
	t.Cleanup(func() { _ = c.Close() })
	require.NoError(t, c.Ping(t.Context()).Err())
	st, err := botguard.NewStore(c)
	require.NoError(t, err)
	st.SetTimeoutForTest(time.Second)
	f := &lobbyRelayFixture{mr: mr, health: &lobbyHealth{}, lm: lobby.NewMetrics(prometheus.NewRegistry(), "nethernet-router", "nethernet")}
	f.health.healthy.Store(true)
	f.hooks = f.health.hooks(st, f.lm)
	return f
}

const (
	lobbyXUID = "2535400000000001"
	lobbyLWM  = "lwm:srv-1:b:" + lobbyXUID
	lobbyLX   = "lx:" + lobbyXUID
	lobbyLFM  = "lfm:srv-1:b:" + lobbyXUID
)

func lobbySessionOf(b *fakeBDS) Session {
	s := session(b)
	s.Lobby, s.XUID = true, lobbyXUID
	return s
}

// putLobbyKeys writes the marker and the record as the join did, with ttl.
func (f *lobbyRelayFixture) putLobbyKeys(ttl time.Duration) {
	f.mr.Set(lobbyLWM, "1")
	f.mr.Set(lobbyLX, `{"serverId":"srv-1","host":"","source":"127.0.0.1"}`)
	f.mr.SetTTL(lobbyLWM, ttl)
	f.mr.SetTTL(lobbyLX, ttl)
}

func (f *lobbyRelayFixture) failWrites() float64 {
	return testutil.ToFloat64(f.lm.FailWrites.WithLabelValues("waiting"))
}

// bindLobby registers s on r and binds a fresh client through relayAddr.
func bindLobby(t *testing.T, r *Relay, relayAddr netip.AddrPort, bds *fakeBDS, s Session) *net.UDPConn {
	t.Helper()
	require.NoError(t, r.Register(t.Context(), testPair, s))
	c := newClient(t)
	p := signedBinding(testPair, testPwd)
	send(t, c, relayAddr, p)
	bds.expect(t, p)
	expectReply(t, c, relayAddr, p)
	return c
}

// pushToClient makes BDS send the client about total bytes, through the relay.
func pushToClient(t *testing.T, c *net.UDPConn, relayAddr netip.AddrPort, bds *fakeBDS, total int) {
	t.Helper()
	pkt := append(append([]byte(nil), dtlsData...), make([]byte, 1500)...)
	for sent := 0; sent < total; sent += len(pkt) {
		send(t, c, relayAddr, pkt)
		bds.expect(t, pkt)
		expectReply(t, c, relayAddr, pkt)
	}
}

func TestRelayLobbySessionRefreshesKeys(t *testing.T) {
	for _, shared := range []bool{true, false} {
		t.Run(fmt.Sprintf("shared=%v", shared), func(t *testing.T) {
			f := newLobbyRelayFixture(t)
			f.putLobbyKeys(5 * time.Second)
			bds := startBDS(t)
			opt := defaultOpts(nil)
			opt.Lobby = f.hooks
			var reg Registry
			if shared {
				reg = NewMemoryRegistry()
			}
			r, relayAddr := startRelay(t, NewMemoryRegistry(), reg, opt)
			bindLobby(t, r, relayAddr, bds, lobbySessionOf(bds))
			require.Eventually(t, func() bool { return f.mr.TTL(lobbyLWM) == time.Minute && f.mr.TTL(lobbyLX) == time.Minute },
				2*time.Second, 10*time.Millisecond, "the bound replica refreshes both keys on publish")
		})
	}
}

// Ruling R-3: a marker lost while the session is open is written again.
func TestRelayLobbyRefreshRewritesALostMarker(t *testing.T) {
	f := newLobbyRelayFixture(t)
	bds := startBDS(t)
	opt := defaultOpts(nil)
	opt.Lobby = f.hooks
	r, relayAddr := startRelay(t, NewMemoryRegistry(), NewMemoryRegistry(), opt)
	bindLobby(t, r, relayAddr, bds, lobbySessionOf(bds))
	require.Eventually(t, func() bool { return f.mr.Exists(lobbyLWM) }, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, time.Minute, f.mr.TTL(lobbyLWM))
}

// lobbyDropRelay is a relay that reaps a bound session after 200 ms idle.
func lobbyDropRelay(t *testing.T, f *lobbyRelayFixture) (*Relay, netip.AddrPort) {
	opt := defaultOpts(nil)
	opt.IdleTimeout = 200 * time.Millisecond
	opt.Lobby = f.hooks
	return startRelay(t, NewMemoryRegistry(), nil, opt)
}

func TestRelayLobbyDropBelowThresholdWritesFailure(t *testing.T) {
	f := newLobbyRelayFixture(t)
	f.putLobbyKeys(time.Minute)
	bds := startBDS(t)
	r, relayAddr := lobbyDropRelay(t, f)
	bindLobby(t, r, relayAddr, bds, lobbySessionOf(bds))
	require.Eventually(t, func() bool { return f.mr.Exists(lobbyLFM) }, 3*time.Second, 10*time.Millisecond, "failure memory")
	assert.Equal(t, time.Hour, f.mr.TTL(lobbyLFM))
	assert.Equal(t, 1.0, f.failWrites())
	assert.LessOrEqual(t, f.mr.TTL(lobbyLWM), 30*time.Second, "the marker ends with its grace")
	assert.LessOrEqual(t, f.mr.TTL(lobbyLX), 30*time.Second)
}

func TestRelayLobbyReachedWritesNothing(t *testing.T) {
	f := newLobbyRelayFixture(t)
	f.putLobbyKeys(time.Minute)
	bds := startBDS(t)
	opt := defaultOpts(nil)
	opt.Lobby = f.hooks
	r, relayAddr := startRelay(t, NewMemoryRegistry(), nil, opt)
	c := bindLobby(t, r, relayAddr, bds, lobbySessionOf(bds))
	pushToClient(t, c, relayAddr, bds, lobbyReachedBytesBedrock+1)
	r.mu.Lock()
	r.dropLocked(testPair, r.byPair[testPair])
	r.mu.Unlock()
	require.Eventually(t, func() bool { return f.mr.TTL(lobbyLWM) <= 30*time.Second }, 2*time.Second, 10*time.Millisecond, "keys ended")
	time.Sleep(100 * time.Millisecond)
	assert.False(t, f.mr.Exists(lobbyLFM))
	assert.Equal(t, int32(0), f.health.calls.Load(), "a session that reached the game is not judged")
}

func TestRelayExemptLobbyWritesNothing(t *testing.T) {
	f := newLobbyRelayFixture(t)
	f.putLobbyKeys(time.Minute)
	bds := startBDS(t)
	r, relayAddr := lobbyDropRelay(t, f)
	s := lobbySessionOf(bds)
	s.Exempt = true
	bindLobby(t, r, relayAddr, bds, s)
	require.Eventually(t, func() bool { return f.mr.TTL(lobbyLWM) <= 30*time.Second }, 3*time.Second, 10*time.Millisecond, "dropped")
	time.Sleep(100 * time.Millisecond)
	assert.False(t, f.mr.Exists(lobbyLFM))
	assert.Equal(t, 0.0, f.failWrites())
}

// Ruling M5: a failure is judged on the check after the drop, never on the
// cached state, and only with the epoch the session was bound under.
func TestRelayFailureJudgedAfterNextHealthCheck(t *testing.T) {
	t.Run("next check fails", func(t *testing.T) {
		f := newLobbyRelayFixture(t)
		f.health.healthy.Store(true)
		bds := startBDS(t)
		f.hooks.AfterNextCheck = func(context.Context) (bool, uint64) { f.health.calls.Add(1); return false, 1 }
		r, relayAddr := lobbyDropRelay(t, f)
		bindLobby(t, r, relayAddr, bds, lobbySessionOf(bds))
		require.Eventually(t, func() bool { return f.health.calls.Load() == 1 }, 3*time.Second, 10*time.Millisecond)
		time.Sleep(100 * time.Millisecond)
		assert.False(t, f.mr.Exists(lobbyLFM))
	})
	t.Run("epoch moved since bind", func(t *testing.T) {
		f := newLobbyRelayFixture(t)
		bds := startBDS(t)
		r, relayAddr := lobbyDropRelay(t, f)
		f.health.next.Store(1) // healthy again, after an unhealthy spell during the session
		bindLobby(t, r, relayAddr, bds, lobbySessionOf(bds))
		require.Eventually(t, func() bool { return f.health.calls.Load() == 1 }, 3*time.Second, 10*time.Millisecond)
		time.Sleep(100 * time.Millisecond)
		assert.False(t, f.mr.Exists(lobbyLFM))
	})
}

func TestRelayUnboundLobbySessionWritesNothing(t *testing.T) {
	f := newLobbyRelayFixture(t)
	f.putLobbyKeys(time.Minute)
	bds := startBDS(t)
	opt := defaultOpts(nil)
	opt.UnboundTTL = 100 * time.Millisecond
	opt.Lobby = f.hooks
	r, _ := startRelay(t, NewMemoryRegistry(), nil, opt)
	require.NoError(t, r.Register(t.Context(), testPair, lobbySessionOf(bds)))
	require.Eventually(t, func() bool { return r.activeSession(testPair) == nil }, 2*time.Second, 10*time.Millisecond, "reaped")
	time.Sleep(100 * time.Millisecond)
	assert.False(t, f.mr.Exists(lobbyLFM))
	assert.Greater(t, f.mr.TTL(lobbyLWM), 30*time.Second, "keys untouched")
	assert.Equal(t, int32(0), f.health.calls.Load())
}

// Review focus 3: a session that reached the game on replica A is never a
// failure on replica B, which adopts it from the shared registry.
func TestRelayReachedTravelsInSharedSession(t *testing.T) {
	f := newLobbyRelayFixture(t)
	f.putLobbyKeys(time.Minute)
	bds := startBDS(t)
	_, shared := sharedRedis(t)
	optA := defaultOpts(nil)
	optA.Lobby = f.hooks
	a, aAddr := startRelay(t, NewMemoryRegistry(), shared, optA)
	optB := defaultOpts(nil)
	optB.IdleTimeout = 200 * time.Millisecond
	optB.Lobby = f.hooks
	b, bAddr := startRelay(t, NewMemoryRegistry(), shared, optB)

	c := bindLobby(t, a, aAddr, bds, lobbySessionOf(bds))
	pushToClient(t, c, aAddr, bds, lobbyReachedBytesBedrock+1)
	require.Eventually(t, func() bool {
		s, ok, err := shared.GetSession(t.Context(), testPair)
		return err == nil && ok && s.Reached
	}, 2*time.Second, 10*time.Millisecond, "Reached is published at once")

	retransmit(t, c, bAddr, signedBinding(testPair, testPwd), bds) // B adopts the session
	require.NotNil(t, b.activeSession(testPair))
	require.Eventually(t, func() bool { return b.activeSession(testPair) == nil }, 3*time.Second, 10*time.Millisecond, "B drops it")
	time.Sleep(200 * time.Millisecond)
	assert.False(t, f.mr.Exists(lobbyLFM))
}

// Spec I-23: a lobby session never mints a known-good source.
func TestLobbySessionNeverMints(t *testing.T) {
	bds := startBDS(t)
	r, _, mr, _ := newMintRelay(t)
	s := trusted(bds, "srv-1", "203.0.113.1")
	s.Lobby, s.XUID = true, lobbyXUID
	require.NoError(t, r.Register(t.Context(), "a:1", s))
	rs, reason := r.bind(r.conn, netip.MustParseAddrPort("127.0.0.1:40000"), "a:1", s, true)
	require.NotNil(t, rs, reason)
	r.mu.Lock()
	r.byPair["a:1"].created = r.byPair["a:1"].created.Add(-11 * time.Minute)
	r.mu.Unlock()
	r.closeAll()
	time.Sleep(200 * time.Millisecond)
	assert.False(t, mr.Exists("kg:203.0.113.1"))
}

func TestSessionsGaugeLobbyLabel(t *testing.T) {
	bds := startBDS(t)
	m := NewMetrics(prometheus.NewRegistry())
	r, _ := startRelay(t, NewMemoryRegistry(), nil, defaultOpts(m))
	lobbySess := lobbySessionOf(bds)
	require.NoError(t, r.Register(t.Context(), "l:1", lobbySess))
	require.NoError(t, r.Register(t.Context(), "b:1", session(bds)))
	_, reason := r.bind(r.conn, netip.MustParseAddrPort("127.0.0.1:40001"), "l:1", lobbySess, true)
	require.Empty(t, reason)
	_, reason = r.bind(r.conn, netip.MustParseAddrPort("127.0.0.1:40002"), "b:1", session(bds), true)
	require.Empty(t, reason)
	assert.Equal(t, 1.0, testutil.ToFloat64(m.Sessions.WithLabelValues("srv-1", "bound", "true")))
	assert.Equal(t, 1.0, testutil.ToFloat64(m.Sessions.WithLabelValues("srv-1", "bound", "false")))
	assert.Equal(t, 0.0, testutil.ToFloat64(m.Sessions.WithLabelValues("srv-1", "signaled", "true")))
}

// Fix round 1, I-1: one lobby session bound on two replicas. B carries the
// game past the threshold and publishes Reached; A's copy ends later with
// little traffic and must not write a failure.
func TestRelayOtherReplicaReachedWritesNoFailure(t *testing.T) {
	f := newLobbyRelayFixture(t)
	f.putLobbyKeys(time.Minute)
	bds := startBDS(t)
	_, shared := sharedRedis(t)
	release := make(chan struct{})
	var judged atomic.Bool
	hooksA := *f.hooks
	hooksA.AfterNextCheck = func(context.Context) (bool, uint64) { <-release; judged.Store(true); return true, 0 }
	optA := defaultOpts(nil)
	optA.IdleTimeout = 300 * time.Millisecond
	optA.Lobby = &hooksA
	a, aAddr := startRelay(t, NewMemoryRegistry(), shared, optA)
	optB := defaultOpts(nil)
	optB.Lobby = f.hooks
	_, bAddr := startRelay(t, NewMemoryRegistry(), shared, optB)

	bindLobby(t, a, aAddr, bds, lobbySessionOf(bds)) // A's flow: a few bytes, then idle
	c2 := newClient(t)                               // a second candidate of the same client lands on B
	retransmit(t, c2, bAddr, signedBinding(testPair, testPwd), bds)
	pushToClient(t, c2, bAddr, bds, lobbyReachedBytesBedrock+1)
	require.Eventually(t, func() bool {
		s, ok, err := shared.GetSession(t.Context(), testPair)
		return err == nil && ok && s.Reached
	}, 2*time.Second, 10*time.Millisecond, "B published Reached")
	require.Eventually(t, func() bool { return a.activeSession(testPair) == nil }, 3*time.Second, 10*time.Millisecond, "A reaps its copy")
	close(release)
	require.Eventually(t, judged.Load, 2*time.Second, 10*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	assert.False(t, f.mr.Exists(lobbyLFM), "the shared session reached the game")
	assert.Equal(t, 0.0, f.failWrites())
}

// Fix round 1, I-1: a shared registry that cannot be read never lets a
// failure be written.
func TestRelaySharedReadErrorWritesNoFailure(t *testing.T) {
	f := newLobbyRelayFixture(t)
	bds := startBDS(t)
	smr, shared := sharedRedis(t)
	release := make(chan struct{})
	var judged atomic.Bool
	f.hooks.AfterNextCheck = func(context.Context) (bool, uint64) { <-release; judged.Store(true); return true, 0 }
	opt := defaultOpts(nil)
	opt.IdleTimeout = 200 * time.Millisecond
	opt.Lobby = f.hooks
	r, relayAddr := startRelay(t, NewMemoryRegistry(), shared, opt)
	bindLobby(t, r, relayAddr, bds, lobbySessionOf(bds))
	require.Eventually(t, func() bool { return r.activeSession(testPair) == nil }, 3*time.Second, 10*time.Millisecond)
	smr.SetError("registry down")
	close(release)
	require.Eventually(t, judged.Load, 2*time.Second, 10*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	assert.False(t, f.mr.Exists(lobbyLFM))
}

// Fix round 1, M-1: a session first bound on a replica other than the one
// that signalled it is judged against that replica's own bind-time epoch.
func TestRelayAdoptedSessionKeepsTheEpochGuard(t *testing.T) {
	f := newLobbyRelayFixture(t)
	bds := startBDS(t)
	_, shared := sharedRedis(t)
	f.health.next.Store(1) // the lobby blipped unhealthy during the session
	a, _ := startRelay(t, NewMemoryRegistry(), shared, defaultOpts(nil))
	optB := defaultOpts(nil)
	optB.IdleTimeout = 200 * time.Millisecond
	optB.Lobby = f.hooks
	b, bAddr := startRelay(t, NewMemoryRegistry(), shared, optB)
	require.NoError(t, a.Register(t.Context(), testPair, lobbySessionOf(bds)))
	retransmit(t, newClient(t), bAddr, signedBinding(testPair, testPwd), bds) // first bound on B
	require.NotNil(t, b.activeSession(testPair))
	require.Eventually(t, func() bool { return f.health.calls.Load() == 1 }, 3*time.Second, 10*time.Millisecond, "B judged it")
	time.Sleep(200 * time.Millisecond)
	assert.False(t, f.mr.Exists(lobbyLFM), "epoch moved since B bound it")
}

// twoReplicaLobby: replica A binds the lobby session and is judged only when
// release closes; replica B (IdleTimeout idleB) adopts it through a second
// candidate of the same client and carries the game past the threshold.
type twoReplicaLobby struct {
	f        *lobbyRelayFixture
	bds      *fakeBDS
	smr      *miniredis.Miniredis
	shared   Registry
	a        *Relay
	aAddr    netip.AddrPort
	c        *net.UDPConn
	release  chan struct{}
	judged   atomic.Bool
	aRefresh time.Time
}

func startTwoReplicaLobby(t *testing.T, idleA, idleB time.Duration) *twoReplicaLobby {
	t.Helper()
	x := &twoReplicaLobby{f: newLobbyRelayFixture(t), bds: startBDS(t), release: make(chan struct{})}
	x.f.putLobbyKeys(time.Minute)
	x.smr, x.shared = sharedRedis(t)
	hooksA := *x.f.hooks
	hooksA.AfterNextCheck = func(context.Context) (bool, uint64) { <-x.release; x.judged.Store(true); return true, 0 }
	optA := defaultOpts(nil)
	optA.IdleTimeout = idleA
	optA.Lobby = &hooksA
	x.a, x.aAddr = startRelay(t, NewMemoryRegistry(), x.shared, optA)
	optB := defaultOpts(nil)
	optB.IdleTimeout = idleB
	optB.Lobby = x.f.hooks
	_, bAddr := startRelay(t, NewMemoryRegistry(), x.shared, optB)

	x.c = bindLobby(t, x.a, x.aAddr, x.bds, lobbySessionOf(x.bds))
	x.aRefresh = time.Now()
	c2 := newClient(t)
	retransmit(t, c2, bAddr, signedBinding(testPair, testPwd), x.bds)
	pushToClient(t, c2, bAddr, x.bds, lobbyReachedBytesBedrock+1)
	require.Eventually(t, func() bool {
		s, ok, err := x.shared.GetSession(t.Context(), testPair)
		return err == nil && ok && s.Reached
	}, 2*time.Second, 10*time.Millisecond, "B published Reached")
	return x
}

// judgeWritesNothing lets A's copy end and asserts no failure was written. A
// copy that adopted B's flag is never judged (x.judged stays false).
func (x *twoReplicaLobby) judgeWritesNothing(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool { return x.a.activeSession(testPair) == nil }, 5*time.Second, 10*time.Millisecond, "A reaps its copy")
	close(x.release)
	time.Sleep(300 * time.Millisecond)
	assert.False(t, x.f.mr.Exists(lobbyLFM), "B's copy reached the game")
	assert.Equal(t, 0.0, x.f.failWrites())
}

// Fix round 2, R-1 shape 1: A's own refresh, from a datagram on A's flow after
// B reached, writes the shared session back with Reached=false; A's judgement
// must still see that the session reached the game.
func TestRelayOwnRefreshKeepsAnotherReplicasReached(t *testing.T) {
	x := startTwoReplicaLobby(t, time.Second, time.Minute)
	time.Sleep(time.Until(x.aRefresh.Add(600 * time.Millisecond))) // past A's IdleTimeout/2
	send(t, x.c, x.aAddr, dtlsData)
	x.bds.expect(t, dtlsData)
	time.Sleep(200 * time.Millisecond) // A's publish runs on a worker
	s, ok, err := x.shared.GetSession(t.Context(), testPair)
	require.NoError(t, err)
	require.True(t, ok)
	assert.True(t, s.Reached, "A's refresh no longer writes Reached=false over B's (review Q-1)")
	x.judgeWritesNothing(t)
}

// Fix round 2, R-1 shape 2: B's session key expires before A judges; the
// reached flag lives 2*IdleTimeout + CheckEvery + CheckTimeout + 5 s (72 s with
// the default 30 s IdleTimeout).
func TestRelayReachedOutlivesTheSessionKey(t *testing.T) {
	x := startTwoReplicaLobby(t, 200*time.Millisecond, 30*time.Second)
	assert.Equal(t, 72*time.Second, x.smr.TTL("nn:reached:"+testPair))
	require.Eventually(t, func() bool { return x.a.activeSession(testPair) == nil }, 5*time.Second, 10*time.Millisecond, "A reaps its copy")
	x.smr.FastForward(31 * time.Second) // past B's session TTL
	_, ok, err := x.shared.GetSession(t.Context(), testPair)
	require.NoError(t, err)
	require.False(t, ok, "B's session key expired")
	x.judgeWritesNothing(t)
	assert.True(t, x.judged.Load(), "A's copy was judged and read the flag")
}

// Fix round 2, R-2: with a shared registry, as in prod, a session that
// reached the game nowhere is still written as a failure.
func TestRelayLobbyFailureWrittenWithASharedRegistry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		dropShared bool
	}{{"shared session not reached", false}, {"shared session gone", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLobbyRelayFixture(t)
			f.putLobbyKeys(time.Minute)
			bds := startBDS(t)
			smr, shared := sharedRedis(t)
			release := make(chan struct{})
			hooks := *f.hooks
			hooks.AfterNextCheck = func(context.Context) (bool, uint64) { <-release; return true, 0 }
			opt := defaultOpts(nil)
			opt.IdleTimeout = 200 * time.Millisecond
			opt.Lobby = &hooks
			r, relayAddr := startRelay(t, NewMemoryRegistry(), shared, opt)
			bindLobby(t, r, relayAddr, bds, lobbySessionOf(bds))
			require.Eventually(t, func() bool { return smr.Exists("nn:sess:" + testPair) }, 2*time.Second, 10*time.Millisecond, "published")
			require.Eventually(t, func() bool { return r.activeSession(testPair) == nil }, 3*time.Second, 10*time.Millisecond, "reaped")
			if tc.dropShared {
				smr.Del("nn:sess:" + testPair)
			}
			close(release)
			require.Eventually(t, func() bool { return f.mr.Exists(lobbyLFM) }, 2*time.Second, 10*time.Millisecond, "failure memory")
			assert.Equal(t, 1.0, f.failWrites())
		})
	}
}

// Fix round 3, Q-1: ICE moves the client from B's flow to A's after B
// reached. A's copy never passes the threshold itself but outlives B's flag
// (the 70 s jump); it learned the flag on its own publish and keeps it alive.
func TestRelayCopyAdoptsAnotherReplicasReached(t *testing.T) {
	x := startTwoReplicaLobby(t, time.Second, 30*time.Second)
	time.Sleep(time.Until(x.aRefresh.Add(600 * time.Millisecond))) // past A's IdleTimeout/2
	send(t, x.c, x.aAddr, dtlsData)
	x.bds.expect(t, dtlsData)
	time.Sleep(200 * time.Millisecond) // A's publish runs on a worker
	rs := x.a.activeSession(testPair)
	require.NotNil(t, rs, "A still holds its copy")
	assert.True(t, rs.reached.Load(), "A's publish adopts the shared flag")
	x.smr.FastForward(70 * time.Second) // B's flag and refreshes are long gone
	time.Sleep(400 * time.Millisecond)  // past A's IdleTimeout/2 since its publish
	send(t, x.c, x.aAddr, dtlsData)     // A carries the rest of the stay
	x.bds.expect(t, dtlsData)
	time.Sleep(200 * time.Millisecond)
	assert.True(t, x.smr.Exists("nn:reached:"+testPair), "A refreshes the flag itself")
	x.judgeWritesNothing(t)
}
