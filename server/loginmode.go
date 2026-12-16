package server

import "github.com/itzg/mc-router/botguard"

// classifyLoginReply reads the first packet a backend sends after Login Start,
// which is never compressed: Encryption Request (0x01) means online mode,
// Login Success (0x02) or Set Compression (0x03) offline; any other packet, a
// zero length, an id that does not fit its frame or a broken VarInt tells
// neither (ModeUnknown, decided). decided is false while b is too short to say.
// It also reads a status pong as online, so only login sessions are observed.
func classifyLoginReply(b []byte) (m botguard.Mode, decided bool) {
	length, n, bad := readVarInt(b)
	switch {
	case bad || n > 0 && length == 0:
		return botguard.ModeUnknown, true
	case n == 0:
		return botguard.ModeUnknown, false
	}
	id, idLen, bad := readVarInt(b[n:])
	switch {
	case bad || idLen > length:
		return botguard.ModeUnknown, true
	case idLen == 0:
		return botguard.ModeUnknown, false
	}
	switch id {
	case 0x01:
		return botguard.ModeOnline, true
	case 0x02, 0x03:
		return botguard.ModeOffline, true
	}
	return botguard.ModeUnknown, true
}

// readVarInt decodes a VarInt at the start of b: n is its byte count, 0 when b
// ends inside it; bad when it runs past 5 bytes.
func readVarInt(b []byte) (v, n int, bad bool) {
	for i := range 5 {
		if i == len(b) {
			return 0, 0, false
		}
		v |= int(b[i]&0x7f) << (7 * i)
		if b[i]&0x80 == 0 {
			return v, i + 1, false
		}
	}
	return 0, 0, true
}

// loginReplyObserver watches the backend-to-client direction of a fresh login
// session until the first packet's length and id decide a mode, then reports
// it once. It keeps a copy of at most 10 bytes and never touches the relayed ones.
// One goroutine only: the direction's own copy loop.
type loginReplyObserver struct {
	buf     [10]byte // two 5-byte VarInts always decide
	n       int
	done    bool
	due     bool // decided by feed, not reported yet
	verdict botguard.Mode
	report  func(botguard.Mode)
}

// feed is called with the bytes just read, before they are written; it never
// changes p and takes no lock. A verdict waits for flush.
func (o *loginReplyObserver) feed(p []byte) {
	if o.done {
		return
	}
	o.n += copy(o.buf[o.n:], p)
	if m, ok := classifyLoginReply(o.buf[:o.n]); ok {
		o.done, o.due, o.verdict = true, true, m
	}
}

// flush reports the verdict feed decided; the relay calls it once the bytes
// are written, so the report (which takes Guard.mu) never delays them.
func (o *loginReplyObserver) flush() {
	if o.due {
		o.due = false
		o.report(o.verdict)
	}
}

// eof reports ModeUnknown ("none") when the direction ended before a verdict.
func (o *loginReplyObserver) eof() {
	if !o.done {
		o.done = true
		o.report(botguard.ModeUnknown)
	}
}
