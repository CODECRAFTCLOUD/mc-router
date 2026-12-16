package server

import (
	"encoding/hex"
	"testing"

	"github.com/itzg/mc-router/botguard"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClassifyLoginReply(t *testing.T) {
	lab := func(s string) []byte { // a raw first read from the lab record
		b, err := hex.DecodeString(s)
		require.NoError(t, err)
		return b
	}
	cases := []struct {
		name    string
		b       []byte
		want    botguard.Mode
		decided bool
	}{
		{"Encryption Request", []byte{0x05, 0x01, 0x00, 0x01, 0xab, 0xcd}, botguard.ModeOnline, true},
		{"Login Success", []byte{0x03, 0x02, 0x00, 0x00}, botguard.ModeOffline, true},
		{"Set Compression", []byte{0x03, 0x03, 0x80, 0x02}, botguard.ModeOffline, true},
		{"Disconnect", []byte{0x03, 0x00, 0x01, 0x7b}, botguard.ModeUnknown, true},
		{"Login Plugin Request", []byte{0x03, 0x04, 0x00, 0x00}, botguard.ModeUnknown, true},
		{"Cookie Request", []byte{0x03, 0x05, 0x00, 0x00}, botguard.ModeUnknown, true},
		{"nothing yet", []byte{}, botguard.ModeUnknown, false},
		{"length only", []byte{0x05}, botguard.ModeUnknown, false},
		{"length cut inside its varint", []byte{0xac}, botguard.ModeUnknown, false},
		{"six 0xff bytes", []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, botguard.ModeUnknown, true},
		{"a bad id varint", []byte{0x09, 0xff, 0xff, 0xff, 0xff, 0xff}, botguard.ModeUnknown, true},
		{"length 0", []byte{0x00, 0x01}, botguard.ModeUnknown, true},
		{"length 0 in two bytes", []byte{0x80, 0x00, 0x01}, botguard.ModeUnknown, true},
		{"an id longer than its frame", []byte{0x01, 0x81, 0x00}, botguard.ModeUnknown, true},

		// The lab record (docs/superpowers/research/2026-12-16-java-login-first-packet.md), raw first reads.
		{"lab 1, 3, 5, 6b, alumiright: Paper/Forge/Velocity offline", lab("03038002"), botguard.ModeOffline, true},
		{"lab 5 with a dash name: Set Compression, then a compressed Login Success", lab("030380021e00022ab423559c1d32c295a7b88c502512160a756e697a2d70726f"), botguard.ModeOffline, true},
		{"lab 2, 6a: Paper 26.3 and Velocity online", lab("ac010100a20130819f300d06092a864886f70d010101050003818d0030818902"), botguard.ModeOnline, true},
		{"lab 4, 5c, 5d: Paper 1.18.2 and Forge online", lab("ab010100a20130819f300d06092a864886f70d010101050003818d0030818902"), botguard.ModeOnline, true},
		{"lab 2: online Paper 26.3 refuses a dash name", lab("8a010087017b227472616e736c617465223a22646973636f6e6e6563742e6765"), botguard.ModeUnknown, true},
		{"lab 4: online Paper 1.18.2 refuses a dash name", lab("3d003b7b226578747261223a5b7b2274657874223a224661696c656420746f20"), botguard.ModeUnknown, true},
		{"lab 5b: offline Forge to a Forge client sends Login Plugin Request", lab("53040010666d6c3a6c6f67696e777261707065720d666d6c3a68616e647368616b65310502096d696e65637261667409"), botguard.ModeUnknown, true},
		{"lab 2: Paper's connection throttle", append([]byte{0x3a, 0x00, 0x38}, `"Connection throttled! Please wait before reconnecting."`...), botguard.ModeUnknown, true},
		// a status pong reads as online: only login sessions are observed (TestStatusSessionIsNeverObserved)
		{"lab 7: a status pong", lab("0901000000000000002a"), botguard.ModeOnline, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, decided := classifyLoginReply(tc.b)
			assert.Equal(t, tc.decided, decided, "decided")
			assert.Equal(t, tc.want, m, "mode")
		})
	}
}

type verdicts []botguard.Mode

func (v *verdicts) observer() *loginReplyObserver {
	return &loginReplyObserver{report: func(m botguard.Mode) { *v = append(*v, m) }}
}

func TestObserverSplitAcrossReads(t *testing.T) {
	var got verdicts
	o := got.observer()
	first, rest := []byte{0x05}, []byte{0x01, 0x00, 0x01, 0xab, 0xcd}
	o.feed(first)
	o.flush()
	assert.Empty(t, got, "one byte decides nothing")
	o.feed(rest)
	assert.Empty(t, got, "the verdict waits for flush, after the write")
	o.flush()
	o.flush()
	assert.Equal(t, verdicts{botguard.ModeOnline}, got)
	assert.Equal(t, []byte{0x05}, first, "feed never changes its input")
	assert.Equal(t, []byte{0x01, 0x00, 0x01, 0xab, 0xcd}, rest, "feed never changes its input")
}

func TestObserverReportsOnce(t *testing.T) {
	var got verdicts
	o := got.observer()
	o.feed([]byte{0x03, 0x03, 0x80, 0x02})
	o.flush()
	o.feed([]byte{0x05, 0x01, 0x00, 0x01, 0xab, 0xcd})
	o.flush()
	o.feed([]byte{0x05, 0x01})
	o.flush()
	o.eof()
	assert.Equal(t, verdicts{botguard.ModeOffline}, got)
}

func TestObserverEOFWithoutVerdictReportsNone(t *testing.T) {
	var got verdicts
	o := got.observer()
	o.feed([]byte{0x05})
	o.flush()
	o.eof()
	o.eof()
	assert.Equal(t, verdicts{botguard.ModeUnknown}, got)
}
