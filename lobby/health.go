package lobby

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/itzg/mc-router/mcproto"
	"github.com/pires/go-proxyproto"
)

// Marker is the string only Pumpkin's MOTD carries (contract C3): the lobby
// Velocity passes Pumpkin's description through, and answers with its own
// MOTD, which never holds it, when Pumpkin is down.
const Marker = "uniz-lobby-ok"

// The builder's numbers, retuned from the lab's load item (spec item 14).
const (
	CheckEvery   = 5 * time.Second
	CheckTimeout = 2 * time.Second
	MaxPingRTT   = 1500 * time.Millisecond
	HealthyAfter = 2 // consecutive passed checks
)

// pingProtocol is the protocol number the status handshake carries (1.21.11).
const pingProtocol = 774

// Target is where a lobby's checks go. CardURL "" means no Geyser card check
// (the bot lobby, and every mc-router check).
type Target struct {
	JavaAddr netip.AddrPort
	CardURL  string
}

// Checker runs one lobby's health checks. A lobby starts unhealthy; one
// failed check turns it unhealthy at once, HealthyAfter passes in a row turn
// it healthy.
type Checker struct {
	name   string
	m      *Metrics
	target func() (Target, bool)
	every  time.Duration
	client *http.Client

	mu      sync.Mutex
	healthy bool
	okRun   int
	epoch   uint64
	started uint64        // checks started so far
	done    uint64        // the latest started check that has completed
	changed chan struct{} // closed and replaced after every check
}

// NewChecker builds the checker of lobby name ("waiting" | "bot"). target
// answering false means the lobby has no Service: unhealthy, result no_service.
func NewChecker(name string, m *Metrics, target func() (Target, bool)) *Checker {
	m.Healthy.WithLabelValues(name).Set(0)
	return &Checker{name: name, m: m, target: target, every: CheckEvery,
		client: &http.Client{Timeout: CheckTimeout}, changed: make(chan struct{})}
}

// Run checks the lobby now and then every CheckEvery, until ctx is done.
func (c *Checker) Run(ctx context.Context) {
	t := time.NewTicker(c.every)
	defer t.Stop()
	for {
		c.check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Healthy reports the state after the last completed check.
func (c *Checker) Healthy() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.healthy
}

// Epoch counts the lobby's healthy-to-unhealthy transitions.
func (c *Checker) Epoch() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.epoch
}

// AfterNextCheck waits for the next check that starts after the call (at most
// CheckEvery+CheckTimeout while Run runs) and returns the state after it, so
// a session's end is judged against a fresh result, never a cached one
// (ruling M5). A done ctx returns (false, the current epoch) at once.
func (c *Checker) AfterNextCheck(ctx context.Context) (healthy bool, epoch uint64) {
	c.mu.Lock()
	after := c.started
	for c.done <= after {
		ch := c.changed
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			c.mu.Lock()
			defer c.mu.Unlock()
			return false, c.epoch
		case <-ch:
		}
		c.mu.Lock()
	}
	defer c.mu.Unlock()
	return c.healthy, c.epoch
}

// check runs one health check and records its result.
func (c *Checker) check(ctx context.Context) {
	c.mu.Lock()
	c.started++
	seq := c.started
	c.mu.Unlock()

	result := c.probe(ctx)
	c.m.Checks.WithLabelValues(c.name, result).Inc()

	c.mu.Lock()
	defer c.mu.Unlock()
	if result == "ok" {
		c.okRun++
		if c.okRun >= HealthyAfter {
			c.healthy = true
		}
	} else {
		c.okRun = 0
		if c.healthy {
			c.healthy = false
			c.epoch++
		}
	}
	gauge := 0.0
	if c.healthy {
		gauge = 1
	}
	c.m.Healthy.WithLabelValues(c.name).Set(gauge)
	c.done = max(c.done, seq)
	close(c.changed)
	c.changed = make(chan struct{})
}

// probe returns the check's result label (contract C4).
func (c *Checker) probe(ctx context.Context) string {
	t, ok := c.target()
	if !ok {
		return "no_service"
	}
	ctx, cancel := context.WithTimeout(ctx, CheckTimeout)
	defer cancel()
	desc, rtt, err := JavaPing(ctx, t.JavaAddr, CheckTimeout)
	switch {
	case err != nil:
		return "dial_error"
	case rtt > MaxPingRTT:
		return "slow"
	case !strings.Contains(desc, Marker):
		return "no_marker"
	}
	if t.CardURL != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.CardURL, nil)
		if err != nil {
			return "card_error"
		}
		resp, err := c.client.Do(req)
		if err != nil {
			return "card_error"
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return "card_error"
		}
	}
	return "ok"
}

// JavaPing runs one Java status ping: a PROXY v2 header first (source = the
// dial's local address; the lobby Velocity refuses a connection without one),
// a handshake with intent 1 and protocol 774, a status request. description
// is every text string of the answer's description component, joined by
// newlines (so a substring search cannot match across two components); rtt
// runs from the dial to the answer.
func JavaPing(ctx context.Context, addr netip.AddrPort, timeout time.Duration) (description string, rtt time.Duration, err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return "", 0, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	var out bytes.Buffer
	if _, err := proxyproto.HeaderProxyFromAddrs(2, conn.LocalAddr(), conn.RemoteAddr()).WriteTo(&out); err != nil {
		return "", 0, err
	}
	var hs bytes.Buffer
	_ = mcproto.WriteVarInt(&hs, 0) // handshake
	_ = mcproto.WriteVarInt(&hs, pingProtocol)
	_ = mcproto.WriteString(&hs, addr.Addr().String())
	hs.Write([]byte{byte(addr.Port() >> 8), byte(addr.Port())})
	_ = mcproto.WriteVarInt(&hs, 1) // intent: status
	frame(&out, hs.Bytes())
	frame(&out, []byte{0}) // status request
	if _, err := conn.Write(out.Bytes()); err != nil {
		return "", 0, err
	}

	f, err := mcproto.ReadFrame(conn, conn.RemoteAddr())
	if err != nil {
		return "", 0, err
	}
	rtt = time.Since(start)
	r := bytes.NewReader(f.Payload)
	if id, err := mcproto.ReadVarInt(r); err != nil || id != 0 {
		return "", 0, fmt.Errorf("lobby status: unexpected packet id %d: %v", id, err)
	}
	body, err := mcproto.ReadString(r)
	if err != nil {
		return "", 0, err
	}
	var status struct {
		Description any `json:"description"`
	}
	if err := json.Unmarshal([]byte(body), &status); err != nil {
		return "", 0, err
	}
	return strings.Join(texts(status.Description, nil), "\n"), rtt, nil
}

// frame writes payload as a length-prefixed packet.
func frame(w *bytes.Buffer, payload []byte) {
	_ = mcproto.WriteVarInt(w, int32(len(payload)))
	w.Write(payload)
}

// texts appends every string of a chat component: a plain string, the text
// and translate strings, and the extra and with lists (the lab's walk).
func texts(node any, out []string) []string {
	switch n := node.(type) {
	case string:
		out = append(out, n)
	case []any:
		for _, v := range n {
			out = texts(v, out)
		}
	case map[string]any:
		for _, k := range []string{"text", "translate", "extra", "with"} {
			if v, ok := n[k]; ok {
				out = texts(v, out)
			}
		}
	}
	return out
}
