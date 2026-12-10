package server

import (
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// connRateLimiter bounds how fast NEW client connections are taken on, both
// globally and per source IP.
//
// It is deliberately applied AFTER Accept() instead of around it. Gating the
// accept loop lets a flood fill the kernel's accept queue, and every legitimate
// join then waits behind the flood's connections: with the upstream default of
// one accept per second, a ~145k pkt/s flood on 2026-08-22 left uniz.host
// players unable to join for a further 13 minutes after the flood had stopped,
// and only a pod restart (a fresh listener with an empty queue) cleared it.
// Accepting immediately and dropping over-limit connections keeps the queue
// short, so a flood costs one accept+close per connection instead of blocking
// everyone behind it.
type connRateLimiter struct {
	mu sync.Mutex // also guards the rates, which SetRates changes at runtime

	global *rate.Limiter

	perIPRate  rate.Limit
	perIPBurst int

	perIP     map[netip.Addr]*ipLimiter
	lastSweep time.Time
}

type ipLimiter struct {
	limiter  *rate.Limiter
	lastSeen time.Time
	lastLog  time.Time
}

const (
	// maxTrackedIPs bounds the per-IP table so a botnet flood cannot grow it
	// without limit inside the router's memory budget. Past the cap only the
	// global limiter applies.
	maxTrackedIPs = 50_000
	ipSweepEvery  = time.Minute
	ipIdleTTL     = 5 * time.Minute
	// logEvery samples the "throttled" log line per source IP so a flood
	// cannot turn the log itself into the bottleneck.
	logEvery = 10 * time.Second
)

// newConnRateLimiter builds a limiter from per-second rates. A rate <= 0
// disables that tier.
func newConnRateLimiter(globalPerSec, perIPPerSec int) *connRateLimiter {
	l := &connRateLimiter{perIP: make(map[netip.Addr]*ipLimiter)}
	l.SetRates(globalPerSec, perIPPerSec)
	return l
}

// SetRates changes the rates per second (bursts 2x global, 4x per IP; <= 0 turns
// the tier off) and reports whether a rate changed. The buckets already held keep their tokens and take the new
// rates, so an IP already seen does not start again with a full burst.
func (l *connRateLimiter) SetRates(globalPerSec, perIPPerSec int) (changed bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	oldGlobal, oldPerIP := rate.Limit(0), l.perIPRate
	if l.global != nil {
		oldGlobal = l.global.Limit()
	}

	switch {
	case globalPerSec <= 0:
		l.global = nil
	case l.global == nil:
		l.global = rate.NewLimiter(rate.Limit(globalPerSec), globalPerSec*2)
	default:
		l.global.SetLimit(rate.Limit(globalPerSec))
		l.global.SetBurst(globalPerSec * 2)
	}

	l.perIPRate, l.perIPBurst = 0, 0
	if perIPPerSec > 0 {
		l.perIPRate, l.perIPBurst = rate.Limit(perIPPerSec), perIPPerSec*4
	}
	for _, entry := range l.perIP {
		entry.limiter.SetLimit(l.perIPRate)
		entry.limiter.SetBurst(l.perIPBurst)
	}
	newGlobal := rate.Limit(0)
	if l.global != nil {
		newGlobal = l.global.Limit()
	}
	return newGlobal != oldGlobal || l.perIPRate != oldPerIP
}

// globalTokens reports the global tier's available tokens, ok false when it is off.
func (l *connRateLimiter) globalTokens() (tokens float64, ok bool) {
	l.mu.Lock()
	global := l.global
	l.mu.Unlock()
	if global == nil {
		return 0, false
	}
	return global.Tokens(), true
}

// allow reports whether a connection from addr may proceed. scope names the
// tier that rejected it, and logIt is true at most once per logEvery per source
// so the caller can log a rejection without amplifying a flood.
func (l *connRateLimiter) allow(addr netip.Addr, now time.Time) (ok bool, scope string, logIt bool) {
	// Private sources are our own control plane (the status prober opens a
	// connection per hosted server in a burst) and are not the threat model
	// here: the per-IP tier is aimed at the public internet. They still count
	// against the global tier.
	//
	// NOTE: this assumes real client IPs reach us — with --use-proxy-protocol
	// they do. Without it every external client would share the relay's IP and
	// the per-IP tier would throttle them collectively.
	l.mu.Lock()
	global, perIPOn := l.global, l.perIPRate > 0
	l.mu.Unlock()
	if perIPOn && !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
		if allowed, shouldLog := l.allowIP(addr, now); !allowed {
			return false, "per_ip", shouldLog
		}
	}

	if global != nil && !global.AllowN(now, 1) {
		return false, "global", true
	}

	return true, "", false
}

func (l *connRateLimiter) allowIP(addr netip.Addr, now time.Time) (allowed, shouldLog bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.sweepLocked(now)

	entry, ok := l.perIP[addr]
	if !ok {
		if len(l.perIP) >= maxTrackedIPs {
			// Table is full: fall back to the global tier rather than evicting
			// a legitimate client's budget to track an attacker's.
			return true, false
		}
		entry = &ipLimiter{limiter: rate.NewLimiter(l.perIPRate, l.perIPBurst)}
		l.perIP[addr] = entry
	}
	entry.lastSeen = now

	if entry.limiter.AllowN(now, 1) {
		return true, false
	}

	if now.Sub(entry.lastLog) >= logEvery {
		entry.lastLog = now
		return false, true
	}

	return false, false
}

func (l *connRateLimiter) sweepLocked(now time.Time) {
	if now.Sub(l.lastSweep) < ipSweepEvery {
		return
	}
	l.lastSweep = now

	for addr, entry := range l.perIP {
		if now.Sub(entry.lastSeen) > ipIdleTTL {
			delete(l.perIP, addr)
		}
	}
}

// tracked reports how many source IPs currently hold a budget. Exposed for
// tests and metrics.
func (l *connRateLimiter) tracked() int {
	l.mu.Lock()
	defer l.mu.Unlock()

	return len(l.perIP)
}
