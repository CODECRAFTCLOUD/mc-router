package server

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/itzg/mc-router/mcproto"
	"github.com/stretchr/testify/require"
)

func TestConnectorClosesOverCapHandshakeFrameAtOnce(t *testing.T) {
	routes := NewRoutes(t.Context())
	downScaler := NewDownScaler(false, 5*time.Second)
	metricsBuilder := discardMetricsBuilder{}
	c := NewConnector(t.Context(), routes, downScaler, metricsBuilder.BuildConnectorMetrics(), false, false, nil, false)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go c.acceptConnections(ln, 0)

	clientConn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer clientConn.Close()

	// Declare one byte over the handshake cap and send no payload.
	require.NoError(t, mcproto.WriteVarInt(clientConn, mcproto.MaxHandshakeFrameLength+1))

	// Well inside the 5 s handshake deadline: the router must close now, not wait for a payload.
	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = clientConn.Read(make([]byte, 1))
	require.Error(t, err)
	require.False(t, errors.Is(err, os.ErrDeadlineExceeded), "connection still open after 2 s: %v", err)
}
