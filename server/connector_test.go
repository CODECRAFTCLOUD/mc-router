package server

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/itzg/mc-router/mcproto"
	"github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTrustedProxyNetworkPolicy(t *testing.T) {
	tests := []struct {
		name           string
		trustedNets    []string
		upstreamIP     string
		expectedPolicy proxyproto.Policy
	}{
		{
			name:           "trusted IP",
			trustedNets:    []string{"10.0.0.0/8"},
			upstreamIP:     "10.0.0.1",
			expectedPolicy: proxyproto.USE,
		},
		{
			name:           "untrusted IP",
			trustedNets:    []string{"10.0.0.0/8"},
			upstreamIP:     "192.168.1.1",
			expectedPolicy: proxyproto.IGNORE,
		},
		{
			name:           "multiple trusted nets",
			trustedNets:    []string{"10.0.0.0/8", "172.16.0.0/12"},
			upstreamIP:     "172.16.0.1",
			expectedPolicy: proxyproto.USE,
		},
		{
			name:           "no trusted nets",
			trustedNets:    []string{},
			upstreamIP:     "148.184.129.202",
			expectedPolicy: proxyproto.USE,
		},
		{
			name:           "remote trusted IP",
			trustedNets:    []string{"203.0.113.0/24"},
			upstreamIP:     "203.0.113.10",
			expectedPolicy: proxyproto.USE,
		},
		{
			name:           "remote untrusted IP",
			trustedNets:    []string{"203.0.113.0/24"},
			upstreamIP:     "198.51.100.1",
			expectedPolicy: proxyproto.IGNORE,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := &Connector{
				trustedProxyNets: parseTrustedProxyNets(test.trustedNets),
			}

			policy := c.createProxyProtoPolicy()
			upstreamAddr := &net.TCPAddr{IP: net.ParseIP(test.upstreamIP)}
			policyResult, _ := policy(proxyproto.ConnPolicyOptions{
				Upstream: upstreamAddr,
			})
			assert.Equal(t, test.expectedPolicy, policyResult, "Unexpected policy result for %s", test.name)
		})
	}
}

func parseTrustedProxyNets(nets []string) []*net.IPNet {
	parsedNets := make([]*net.IPNet, 0, len(nets))
	for _, n := range nets {
		_, ipNet, _ := net.ParseCIDR(n)
		parsedNets = append(parsedNets, ipNet)
	}
	return parsedNets
}

func TestConnectorWakeTracking(t *testing.T) {
	c := &Connector{wakingServers: NewActiveConnections()}

	assert.False(t, c.isWakeInProgress("scale-target"))
	c.wakingServers.Increment("scale-target")
	assert.True(t, c.isWakeInProgress("scale-target"))

	// track concurrent wake operations for same route
	c.wakingServers.Increment("scale-target")
	c.wakingServers.Decrement("scale-target")
	assert.True(t, c.isWakeInProgress("scale-target"))

	c.wakingServers.Decrement("scale-target")
	assert.False(t, c.isWakeInProgress("scale-target"))
}

func TestConnectorGetLoadingMOTD(t *testing.T) {
	routes := NewRoutes(t.Context())
	routes.CreateMapping("mc.example.com", "backend:25565", nil, nil, nil, "",
		"route loading")

	c := NewConnector(t.Context(), routes, NewDownScaler(false, 5*time.Second), discardMetricsBuilder{}.BuildConnectorMetrics(), false, false, nil, false)
	c.UseLoadingMOTD("global loading")
	assert.Equal(t, "route loading", c.getLoadingMOTD("mc.example.com", true))
	assert.Equal(t, "global loading", c.getLoadingMOTD("other.example.com", true))

	routes.SetDefaultRoute("default:25565", nil, nil, nil, "", "default loading")
	assert.Equal(t, "default loading", c.getLoadingMOTD("", true))
}

func writeTestPacket(w io.Writer, packetID int32, payload func(w io.Writer)) error {
	var b bytes.Buffer
	_ = mcproto.WriteVarInt(&b, packetID)
	if payload != nil {
		payload(&b)
	}

	var framed bytes.Buffer
	_ = mcproto.WriteVarInt(&framed, int32(b.Len()))
	framed.Write(b.Bytes())
	_, err := w.Write(framed.Bytes())
	return err
}

func TestConnectorMOTDFallback(t *testing.T) {
	routes := NewRoutes(t.Context())
	downScaler := NewDownScaler(false, 5*time.Second)
	routes.WithDownScaler(downScaler)

	backendAddress := "127.0.0.1:0"

	scaleUpCalled := false
	waker := func(ctx context.Context) (string, error) {
		scaleUpCalled = true
		return backendAddress, nil
	}
	scalingTarget := TestingScalingTarget(backendAddress)

	routes.CreateMapping("mc.example.com", backendAddress, scalingTarget, waker, nil, "fallback asleep", "fallback loading")

	metricsBuilder := discardMetricsBuilder{}
	c := NewConnector(t.Context(), routes, downScaler, metricsBuilder.BuildConnectorMetrics(), false, false, nil, false)
	c.UseAsleepMOTD("global asleep")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	go c.acceptConnections(ln, 0)

	clientConn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer clientConn.Close()

	err = writeTestPacket(clientConn, 0x00, func(w io.Writer) {
		_ = mcproto.WriteVarInt(w, 758)
		_ = mcproto.WriteString(w, "mc.example.com")
		w.Write([]byte{0x63, 0xdd})
		_ = mcproto.WriteVarInt(w, 1)
	})
	require.NoError(t, err)

	// 2. Send Status Request
	err = writeTestPacket(clientConn, 0x00, nil)
	require.NoError(t, err)

	// 3. Read Status Response
	_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(clientConn)

	frame, err := mcproto.ReadFrame(reader, clientConn.RemoteAddr())
	require.NoError(t, err)

	packetReader := bytes.NewReader(frame.Payload)
	packetID, err := mcproto.ReadVarInt(packetReader)
	require.NoError(t, err)
	assert.Equal(t, 0x00, packetID)

	jsonStr, err := mcproto.ReadString(packetReader)
	require.NoError(t, err)

	assert.Contains(t, jsonStr, "fallback asleep")
	assert.False(t, scaleUpCalled, "Waker should NOT be called for a status request")
}

func TestConnectorNonUTF8Handshake(t *testing.T) {
	routes := NewRoutes(t.Context())
	downScaler := NewDownScaler(false, 5*time.Second)

	metricsBuilder := prometheusMetricsBuilder{}
	c := NewConnector(t.Context(), routes, downScaler, metricsBuilder.BuildConnectorMetrics(), false, false, nil, false)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	go c.acceptConnections(ln, 0)

	clientConn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer clientConn.Close()

	invalidBytes := []byte{0x01, 0xd9, 0x20, 0x34, 0xc3, 0x58, 0xdc, 0x0b, 0x85, 0xfe, 0x6b, 0xfd, 0x3b, 0x73, 0x07, 0x11, 0xb4, 0x39, 0x4b, 0x43, 0x2d}
	err = writeTestPacket(clientConn, 0x00, func(w io.Writer) {
		_ = mcproto.WriteVarInt(w, 758)
		_ = mcproto.WriteVarInt(w, int32(len(invalidBytes)))
		w.Write(invalidBytes)
		w.Write([]byte{0x63, 0xdd})
		_ = mcproto.WriteVarInt(w, 1)
	})
	require.NoError(t, err)

	// Wait briefly for connection processing to finish without panicking
	_ = clientConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	buf := make([]byte, 10)
	_, _ = clientConn.Read(buf)
}

func TestConnectorDynamicProxyProtocol(t *testing.T) {
	tests := []struct {
		name       string
		sendHeader bool
	}{
		{name: "forwards supplied header", sendHeader: true},
		{name: "no header when connection has none", sendHeader: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			routes := NewRoutes(t.Context())
			downScaler := NewDownScaler(false, 5*time.Second)

			backendListener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer backendListener.Close()

			backendConnChan := make(chan net.Conn, 1)
			go func() {
				conn, acceptErr := backendListener.Accept()
				if acceptErr == nil {
					backendConnChan <- conn
				}
			}()

			routes.CreateMapping("mc.example.com", backendListener.Addr().String(), nil, nil, nil, "", "")

			c := NewConnector(t.Context(), routes, downScaler, discardMetricsBuilder{}.BuildConnectorMetrics(), false, false, nil, false)
			c.UseDynamicProxyProtocol(nil)

			ln, err := c.createListener("127.0.0.1:0")
			require.NoError(t, err)
			defer ln.Close()
			go c.acceptConnections(ln, 0)

			clientConn, err := net.Dial("tcp", ln.Addr().String())
			require.NoError(t, err)
			defer clientConn.Close()

			if test.sendHeader {
				_, err = fmt.Fprintf(clientConn, "PROXY TCP4 1.2.3.4 5.6.7.8 12345 25565\r\n")
				require.NoError(t, err)
			}

			err = writeTestPacket(clientConn, 0x00, func(w io.Writer) {
				_ = mcproto.WriteVarInt(w, 758)
				_ = mcproto.WriteString(w, "mc.example.com")
				w.Write([]byte{0x63, 0xdd})
				_ = mcproto.WriteVarInt(w, 1)
			})
			require.NoError(t, err)

			var backendConn net.Conn
			select {
			case backendConn = <-backendConnChan:
			case <-time.After(5 * time.Second):
				t.Fatal("backend did not receive a connection")
			}
			defer backendConn.Close()

			proxyConn := proxyproto.NewConn(backendConn)
			_ = proxyConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			header := proxyConn.ProxyHeader()

			if test.sendHeader {
				require.NotNil(t, header, "expected forwarded PROXY header")
				assert.Equal(t, byte(1), header.Version)
				assert.Equal(t, "1.2.3.4:12345", header.SourceAddr.String())
				assert.Equal(t, "5.6.7.8:25565", header.DestinationAddr.String())
			} else {
				assert.Nil(t, header, "expected no PROXY header to be forwarded")
			}
		})
	}
}

// A transfer handshake (intent 3) is followed by a Login Start like a login, so
// the per-server wake allowlist sees the player's name.
func TestTransferIntentReadsLoginStart(t *testing.T) {
	l := newBotLab(t, botLabOpts{asleep: true})
	l.routes.SetWakeConfig(botHost, "", []string{"Steve"})

	conn := l.dialAs(t, botSrc, intentXfer, "Steve")
	got := reply(conn)
	assert.Contains(t, got, "➜ กำลังเปิดเซิร์ฟ", "the wake kick, not the deny kick")
	select {
	case <-l.woke:
	case <-time.After(2 * time.Second):
		t.Fatal("the transfer did not wake the server")
	}
}

// A 26.4 client may append ?key=value to the handshake host: the route lookup
// uses the host without it, and the backend gets the client's bytes unchanged.
func TestHostQueryIsCutForLookupButReplayed(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer backendLn.Close()
	got := make(chan []byte, 1)

	routes := NewRoutes(t.Context())
	routes.CreateMapping("paper.example.test", backendLn.Addr().String(), nil, nil, nil, "", "")
	c := NewConnector(t.Context(), routes, nil, discardMetricsBuilder{}.BuildConnectorMetrics(), false, false, nil, false)
	ln, err := c.createListener("127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go c.acceptConnections(ln, 0)

	var sent bytes.Buffer
	_ = writeTestPacket(&sent, 0x00, func(w io.Writer) {
		_ = mcproto.WriteVarInt(w, 772)
		_ = mcproto.WriteString(w, "paper.example.test?foo=bar")
		_, _ = w.Write([]byte{0x63, 0xdd})
		_ = mcproto.WriteVarInt(w, 2)
	})
	_ = writeTestPacket(&sent, 0x00, func(w io.Writer) { _ = mcproto.WriteString(w, "steve") })
	go func() {
		conn, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, sent.Len())
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _ := io.ReadFull(conn, buf)
		got <- buf[:n]
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer client.Close()
	_, err = client.Write(sent.Bytes())
	require.NoError(t, err)

	select {
	case b := <-got:
		assert.Equal(t, sent.Bytes(), b, "the replayed handshake keeps the query")
	case <-time.After(5 * time.Second):
		t.Fatal("the backend got no connection: the host was not routed")
	}
}

// M-12: a wake started by a join is seen by a status ping whatever host query
// either carries.
func TestWakeInProgressCutsHostQuery(t *testing.T) {
	c := NewConnector(t.Context(), NewRoutes(t.Context()), nil, discardMetricsBuilder{}.BuildConnectorMetrics(), false, false, nil, false)
	release := make(chan struct{})
	c.fireWake("mc.example.com?a=1", nil, func(context.Context) (string, error) { <-release; return "", nil })
	assert.True(t, c.isWakeInProgress("mc.example.com"))
	assert.True(t, c.isWakeInProgress("mc.example.com?b=2"))
	close(release)
	assert.Eventually(t, func() bool { return !c.isWakeInProgress("mc.example.com") }, 2*time.Second, 10*time.Millisecond)
}
