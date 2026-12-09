package mcproto

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failingReader fails the test if anything reads from it.
type failingReader struct{ t *testing.T }

func (r failingReader) Read([]byte) (int, error) {
	r.t.Error("payload was read after an over-cap frame length")
	return 0, errors.New("payload read")
}

func handshakeFrame(t *testing.T, serverAddress string) []byte {
	var body bytes.Buffer
	require.NoError(t, WriteVarInt(&body, int32(PacketIdHandshake)))
	require.NoError(t, WriteVarInt(&body, 767))
	require.NoError(t, WriteString(&body, serverAddress))
	body.Write([]byte{0x63, 0xdd})
	require.NoError(t, WriteVarInt(&body, int32(StateLogin)))

	var framed bytes.Buffer
	require.NoError(t, WriteVarInt(&framed, int32(body.Len())))
	framed.Write(body.Bytes())
	return framed.Bytes()
}

func TestReadPacketRefusesOverCapHandshakeFrameBeforePayload(t *testing.T) {
	var header bytes.Buffer
	require.NoError(t, WriteVarInt(&header, MaxPacketFrameLength+1))
	reader := bufio.NewReaderSize(io.MultiReader(&header, failingReader{t}), 16)

	_, err := ReadPacket(reader, nil, StateHandshaking)

	assert.ErrorContains(t, err, "too large")
}

func TestReadPacketCapsEveryStateBeforePayload(t *testing.T) {
	for _, state := range []State{StateHandshaking, StateStatus, StateLogin} {
		var header bytes.Buffer
		require.NoError(t, WriteVarInt(&header, MaxPacketFrameLength+1))
		reader := bufio.NewReaderSize(io.MultiReader(&header, failingReader{t}), 16)

		_, err := ReadPacket(reader, nil, state)

		assert.ErrorContains(t, err, "too large", "state %d", state)
	}
}

func TestReadPacketAcceptsSignedLoginStart(t *testing.T) {
	// 1.19.2 Login Start with player key data at real size: an X.509 RSA-2048 public key (294 bytes) and
	// Mojang's RSA-4096 signature (512 bytes).
	var body bytes.Buffer
	require.NoError(t, WriteVarInt(&body, 0x00))
	require.NoError(t, WriteString(&body, "Notch"))
	body.WriteByte(1)           // has signature data
	body.Write(make([]byte, 8)) // expiry
	require.NoError(t, WriteVarInt(&body, 294))
	body.Write(bytes.Repeat([]byte{0xAB}, 294))
	require.NoError(t, WriteVarInt(&body, 512))
	body.Write(bytes.Repeat([]byte{0xCD}, 512))
	body.WriteByte(1) // has UUID
	body.Write(bytes.Repeat([]byte{0x11}, 16))
	var wire bytes.Buffer
	require.NoError(t, WriteVarInt(&wire, int32(body.Len())))
	wire.Write(body.Bytes())

	packet, err := ReadPacket(bufio.NewReader(&wire), nil, StateLogin)
	require.NoError(t, err)

	loginStart, err := DecodeLoginStart(ProtocolVersion1_19_2, packet.Data)
	require.NoError(t, err)
	assert.Equal(t, "Notch", loginStart.Name)
}

func TestReadPacketAcceptsHandshakesUnderTheCap(t *testing.T) {
	longHost := strings.Repeat("a", 240) + ".example.com"
	cases := map[string]struct{ sent, want string }{
		"plain":                    {"mc.example.com", "mc.example.com"},
		"long host with FML3 mark": {longHost + "\x00FML3\x00", longHost},
		"forwarding data ~12 KiB":  {"mc.example.com\x00" + strings.Repeat("p", 12*1024), "mc.example.com"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			packet, err := ReadPacket(bufio.NewReader(bytes.NewReader(handshakeFrame(t, tc.sent))), nil, StateHandshaking)
			require.NoError(t, err)

			handshake, err := DecodeHandshake(packet.Data)
			require.NoError(t, err)
			assert.Equal(t, tc.want, handshake.ServerAddress)
		})
	}
}

func TestReadPacketHandshakeCapBoundary(t *testing.T) {
	// Body = packet ID (1) + protocol varint (2) + string length varint (2) + host + port (2) + next state (1).
	frameOfLength := func(length int) []byte {
		frame := handshakeFrame(t, "mc.example.com\x00"+strings.Repeat("p", length-8-len("mc.example.com\x00")))
		var want bytes.Buffer
		require.NoError(t, WriteVarInt(&want, int32(length)))
		require.True(t, bytes.HasPrefix(frame, want.Bytes()), "frame length is not %d", length)
		return frame
	}

	packet, err := ReadPacket(bufio.NewReader(bytes.NewReader(frameOfLength(16384))), nil, StateHandshaking)
	require.NoError(t, err)
	assert.Equal(t, 16384+PacketLengthFieldBytes, packet.Length)

	_, err = ReadPacket(bufio.NewReader(bytes.NewReader(frameOfLength(16385))), nil, StateHandshaking)
	assert.ErrorContains(t, err, "frame length 16385 too large")
}
