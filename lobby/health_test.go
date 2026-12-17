package lobby

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/itzg/mc-router/mcproto"
	"github.com/pires/go-proxyproto"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeVelocity is a lobby Velocity on 127.0.0.1: it requires a PROXY header
// (go-proxyproto, REQUIRE), reads the handshake and the status request, and
// answers a status whose description is desc (raw JSON).
type fakeVelocity struct {
	addr  netip.AddrPort
	desc  atomic.Value // string, raw JSON
	delay atomic.Int64 // nanoseconds before the answer

	mu      sync.Mutex
	headers []*proxyproto.Header
	peers   []net.Addr // the raw connection's remote address: the client's local address
	hs      []byte     // the last handshake frame's payload
}

func newFakeVelocity(t *testing.T, desc string) *fakeVelocity {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	f := &fakeVelocity{addr: netip.MustParseAddrPort(ln.Addr().String())}
	f.desc.Store(desc)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(raw)
		}
	}()
	return f
}

func (f *fakeVelocity) serve(raw net.Conn) {
	defer raw.Close()
	c := proxyproto.NewConn(raw, proxyproto.WithPolicy(proxyproto.REQUIRE))
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	hs, err := mcproto.ReadFrame(c, raw.RemoteAddr())
	if err != nil {
		return // no PROXY header, or garbage: close, as the lobby Velocity does
	}
	if _, err := mcproto.ReadFrame(c, raw.RemoteAddr()); err != nil {
		return
	}
	f.mu.Lock()
	f.headers = append(f.headers, c.ProxyHeader())
	f.peers = append(f.peers, raw.RemoteAddr())
	f.hs = hs.Payload
	f.mu.Unlock()
	time.Sleep(time.Duration(f.delay.Load()))
	_ = mcproto.WriteStatusJSONPacket(c, `{"version":{"name":"1.21.11","protocol":774},"players":{"max":1,"online":0},"description":`+f.desc.Load().(string)+`}`)
}

func newTestChecker(t *testing.T, target func() (Target, bool)) (*Checker, *Metrics) {
	m := NewMetrics(prometheus.NewRegistry(), "mc-router", "mc_router")
	return NewChecker("waiting", m, target), m
}

func fixed(tg Target) func() (Target, bool) { return func() (Target, bool) { return tg, true } }

func TestJavaPingSendsProxyHeaderAndReadsDescription(t *testing.T) {
	f := newFakeVelocity(t, `"uniz-lobby-ok boot-1"`)
	desc, rtt, err := JavaPing(t.Context(), f.addr, time.Second)
	require.NoError(t, err)
	assert.Equal(t, "uniz-lobby-ok boot-1", desc)
	assert.Positive(t, rtt)

	f.mu.Lock()
	defer f.mu.Unlock()
	require.Len(t, f.headers, 1)
	h := f.headers[0]
	require.NotNil(t, h, "the fake requires a PROXY header, so an answer proves one was sent")
	assert.Equal(t, byte(2), h.Version)
	assert.Equal(t, f.peers[0].String(), h.SourceAddr.String(), "source = the dial's local address")
	assert.Equal(t, f.addr.String(), h.DestinationAddr.String())

	// The handshake: protocol 774, intent 1 (status).
	r := bytes.NewReader(f.hs)
	id, err := mcproto.ReadVarInt(r)
	require.NoError(t, err)
	assert.Equal(t, 0, id)
	proto, err := mcproto.ReadVarInt(r)
	require.NoError(t, err)
	assert.Equal(t, 774, proto)
	_, err = mcproto.ReadString(r)
	require.NoError(t, err)
	_, err = mcproto.ReadUnsignedShort(r)
	require.NoError(t, err)
	intent, err := mcproto.ReadVarInt(r)
	require.NoError(t, err)
	assert.Equal(t, 1, intent)
}

func TestFakeVelocityClosesWithoutProxyHeader(t *testing.T) {
	f := newFakeVelocity(t, `"uniz-lobby-ok"`)
	c, err := net.Dial("tcp", f.addr.String())
	require.NoError(t, err)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = c.Write(bytes.Repeat([]byte{0x10}, 32)) // no PROXY header
	_, err = c.Read(make([]byte, 1))
	require.Error(t, err)
	var ne net.Error
	assert.False(t, errors.As(err, &ne) && ne.Timeout(), "the fake closes a connection without a PROXY header: %v", err)
}

func TestCheckerMarkerRequired(t *testing.T) {
	f := newFakeVelocity(t, `"uniz-lobby-ok waiting"`)
	c, m := newTestChecker(t, fixed(Target{JavaAddr: f.addr}))
	c.check(t.Context())
	assert.False(t, c.Healthy(), "one pass is not enough")
	c.check(t.Context())
	assert.True(t, c.Healthy())
	assert.Equal(t, 1.0, testutil.ToFloat64(m.Healthy.WithLabelValues("waiting")))
	assert.Equal(t, 2.0, testutil.ToFloat64(m.Checks.WithLabelValues("waiting", "ok")))
	epoch := c.Epoch()

	f.desc.Store(`"A Velocity Server"`)
	c.check(t.Context())
	assert.False(t, c.Healthy(), "one failure turns it unhealthy at once")
	assert.Equal(t, epoch+1, c.Epoch())
	assert.Equal(t, 1.0, testutil.ToFloat64(m.Checks.WithLabelValues("waiting", "no_marker")))
	assert.Equal(t, 0.0, testutil.ToFloat64(m.Healthy.WithLabelValues("waiting")))

	c.check(t.Context())
	assert.Equal(t, epoch+1, c.Epoch(), "only a healthy-to-unhealthy transition moves the epoch")
}

func TestCheckerMarkerInExtraComponent(t *testing.T) {
	f := newFakeVelocity(t, `{"text":"","extra":[{"text":"Lobby "},{"text":"uniz-lobby-ok","color":"black"},"boot-7"]}`)
	c, _ := newTestChecker(t, fixed(Target{JavaAddr: f.addr}))
	c.check(t.Context())
	c.check(t.Context())
	assert.True(t, c.Healthy())

	f.desc.Store(`{"text":"uniz-lobby-","extra":["ok"]}`) // split across components: not the marker
	c.check(t.Context())
	assert.False(t, c.Healthy())
}

func TestCheckerSlowPingIsUnhealthy(t *testing.T) {
	f := newFakeVelocity(t, `"uniz-lobby-ok"`)
	c, m := newTestChecker(t, fixed(Target{JavaAddr: f.addr}))
	c.check(t.Context())
	c.check(t.Context())
	require.True(t, c.Healthy())
	f.delay.Store(int64(MaxPingRTT + 100*time.Millisecond))
	c.check(t.Context())
	assert.False(t, c.Healthy())
	assert.Equal(t, 1.0, testutil.ToFloat64(m.Checks.WithLabelValues("waiting", "slow")))
}

func TestCheckerDialErrorIsUnhealthy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := netip.MustParseAddrPort(ln.Addr().String())
	require.NoError(t, ln.Close())
	c, m := newTestChecker(t, fixed(Target{JavaAddr: addr}))
	c.check(t.Context())
	assert.False(t, c.Healthy())
	assert.Equal(t, 1.0, testutil.ToFloat64(m.Checks.WithLabelValues("waiting", "dial_error")))
}

func TestCheckerCardRequiredWhenSet(t *testing.T) {
	f := newFakeVelocity(t, `"uniz-lobby-ok"`)
	var status atomic.Int64
	status.Store(http.StatusServiceUnavailable)
	card := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(status.Load()))
	}))
	t.Cleanup(card.Close)
	c, m := newTestChecker(t, fixed(Target{JavaAddr: f.addr, CardURL: card.URL + "/v1/join"}))
	c.check(t.Context())
	c.check(t.Context())
	assert.False(t, c.Healthy())
	assert.Equal(t, 2.0, testutil.ToFloat64(m.Checks.WithLabelValues("waiting", "card_error")))

	status.Store(http.StatusOK)
	c.check(t.Context())
	c.check(t.Context())
	assert.True(t, c.Healthy())
}

func TestCheckerNoServiceIsUnhealthy(t *testing.T) {
	c, m := newTestChecker(t, func() (Target, bool) { return Target{}, false })
	c.check(t.Context())
	c.check(t.Context())
	assert.False(t, c.Healthy())
	assert.Equal(t, 2.0, testutil.ToFloat64(m.Checks.WithLabelValues("waiting", "no_service")))
	assert.Equal(t, 0.0, testutil.ToFloat64(m.Healthy.WithLabelValues("waiting")))
}

func TestAfterNextCheckWaitsForAFreshResult(t *testing.T) {
	f := newFakeVelocity(t, `"uniz-lobby-ok"`)
	c, _ := newTestChecker(t, fixed(Target{JavaAddr: f.addr}))
	c.every = 200 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go c.Run(ctx)
	require.Eventually(t, c.Healthy, 3*time.Second, 10*time.Millisecond)
	epoch := c.Epoch()

	f.desc.Store(`"A Velocity Server"`)
	start := time.Now()
	healthy, got := c.AfterNextCheck(t.Context())
	assert.False(t, healthy, "never the cached healthy state")
	assert.Equal(t, epoch+1, got)
	assert.Less(t, time.Since(start), c.every+CheckTimeout+time.Second)

	cancelled, cancelNow := context.WithCancel(t.Context())
	cancelNow()
	start = time.Now()
	healthy, got = c.AfterNextCheck(cancelled)
	assert.False(t, healthy)
	assert.Equal(t, c.Epoch(), got)
	assert.Less(t, time.Since(start), 50*time.Millisecond, "a cancelled context returns at once")
}
