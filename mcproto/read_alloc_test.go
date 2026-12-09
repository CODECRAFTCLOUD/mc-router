package mcproto

import (
	"bytes"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A peer can declare a large length and then send almost nothing. Memory must follow the bytes that arrived.
const maxAllocForTinyInput = 16 * 1024

func allocatedBy(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

var errStalled = errors.New("stalled")

func TestReadFrameAllocatesOnlyWhatArrives(t *testing.T) {
	var header bytes.Buffer
	require.NoError(t, WriteVarInt(&header, MaxFrameLength))
	// One payload byte arrives, then the peer stalls (as a read deadline would end it).
	r := io.MultiReader(&header, bytes.NewReader([]byte{0x00}), iotest.ErrReader(errStalled))

	var err error
	allocated := allocatedBy(func() { _, err = ReadFrame(r, nil) })

	assert.ErrorIs(t, err, errStalled)
	assert.Less(t, allocated, uint64(maxAllocForTinyInput))
}

func TestReadFrameTrickledFrameIsComplete(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), 10_000) // 160,000 bytes, many growth steps
	var wire bytes.Buffer
	require.NoError(t, WriteVarInt(&wire, int32(len(payload))))
	wire.Write(payload)

	frame, err := ReadFrame(iotest.OneByteReader(&wire), nil)

	require.NoError(t, err)
	assert.Equal(t, len(payload), frame.Length)
	assert.Equal(t, payload, frame.Payload)
}

func TestReadByteArrayAllocatesOnlyWhatArrives(t *testing.T) {
	var err error
	allocated := allocatedBy(func() { _, err = ReadByteArray(bytes.NewReader([]byte{1, 2, 3}), 1<<30) })

	assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
	assert.Less(t, allocated, uint64(maxAllocForTinyInput))
}

func TestReadByteArrayShortReadErrors(t *testing.T) {
	_, err := ReadByteArray(bytes.NewReader(nil), 4)
	assert.ErrorIs(t, err, io.EOF)

	data, err := ReadByteArray(bytes.NewReader([]byte{1, 2, 3, 4, 5}), 4)
	require.NoError(t, err)
	assert.Equal(t, []byte{1, 2, 3, 4}, data)
}

func TestReadUTF16BEStringAllocatesOnlyWhatArrives(t *testing.T) {
	var err error
	allocated := allocatedBy(func() { _, err = ReadUTF16BEString(bytes.NewReader([]byte{0x00, 0x41}), 0xFFFF) })

	assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
	assert.Less(t, allocated, uint64(maxAllocForTinyInput))
}

func TestReadUTF16BEStringReadsLengthsOver32767Symbols(t *testing.T) {
	const symbols = 0x8000
	str, err := ReadUTF16BEString(bytes.NewReader(bytes.Repeat([]byte{0x00, 0x41}, symbols)), symbols)

	require.NoError(t, err)
	assert.Equal(t, strings.Repeat("A", symbols), str)
}
