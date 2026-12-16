package botguard

import (
	"math"
	"time"
)

// Numbers from the spec's §New numbers table (router bot-join protection, 2026-12-09).
const (
	defaultK              = 6.0 // stage-1 k for both baselines
	defaultFloor          = 5   // stage-1 floor: distinct unknown sources a second
	alphaFast             = 0.05
	slowHalfLife          = 6 * time.Hour
	sigmaFloor            = 0.5
	quietSigmas           = 2.0
	attackEndQuietSeconds = 60 // the old settings shape's quiet time
	warmupSeconds         = 300
	clearWindowSeconds    = 600
)

var alphaSlow = 1 - math.Exp2(-1/slowHalfLife.Seconds())

// ewma is one baseline: an exponentially weighted mean and variance.
type ewma struct{ mean, v float64 }

func (e *ewma) update(x, a float64) {
	d := x - e.mean
	e.mean += a * d
	e.v = (1 - a) * (e.v + a*d*d)
}

// baselines is one rule's pair of baselines and its warm-up.
type baselines struct {
	fast, slow ewma

	warm            int // warm-up seconds left; 0 = the baselines are live
	warmN           int
	warmSum, warmSq float64
}

// startWarmup restarts learning; with no second kept the baselines end at (0,0).
func (b *baselines) startWarmup() {
	*b = baselines{warm: warmupSeconds}
}

// warmStep feeds one warm-up second; only seconds at or under the floor are kept.
func (b *baselines) warmStep(x, floor float64) {
	if x <= floor {
		b.warmN++
		b.warmSum += x
		b.warmSq += x * x
	}
	if b.warm--; b.warm == 0 && b.warmN > 0 {
		mean := b.warmSum / float64(b.warmN)
		v := math.Max(b.warmSq/float64(b.warmN)-mean*mean, 0)
		b.fast, b.slow = ewma{mean, v}, ewma{mean, v}
	}
}

func (b *baselines) sigmas() (sf, ss float64) {
	ss = math.Max(math.Sqrt(b.slow.v), sigmaFloor)
	return math.Max(math.Sqrt(b.fast.v), ss), ss
}

// flagged: x is over the floor and k·σ over either baseline.
func (b *baselines) flagged(x, k, floor float64) bool {
	sf, ss := b.sigmas()
	return x > floor && (x > b.fast.mean+k*sf || x > b.slow.mean+k*ss)
}

// quiet: x is at or under the floor, or within 2σ of both baselines.
func (b *baselines) quiet(x, floor float64) bool {
	sf, ss := b.sigmas()
	return x <= floor || (x <= b.fast.mean+quietSigmas*sf && x <= b.slow.mean+quietSigmas*ss)
}

func (b *baselines) learn(x float64) {
	b.fast.update(x, alphaFast)
	b.slow.update(x, alphaSlow)
}

// rebuild restarts both baselines from a window of seconds (an admin clear).
func (b *baselines) rebuild(xs []float64) {
	var sum float64
	for _, x := range xs {
		sum += x
	}
	mean := sum / float64(len(xs))
	var sq float64
	for _, x := range xs {
		sq += (x - mean) * (x - mean)
	}
	*b = baselines{fast: ewma{mean, sq / float64(len(xs))}}
	b.slow = b.fast
}

// detector is one server's join-flood state on one router replica. It is fed
// once a second with x, the distinct unknown sources seen that second, and
// x60, those seen in the last 60 s. The per-second rule's baselines are the
// embedded ones; the per-minute rule's are minute, with their own warm-up.
type detector struct {
	baselines
	minute baselines

	attack   bool
	since    time.Time
	quietRun int

	ring   [clearWindowSeconds]float64 // the last x values, for an admin clear
	ring60 [clearWindowSeconds]float64 // the last x60 values, likewise
	ringN  int
	ringAt int
}

func newDetector() *detector {
	d := &detector{}
	d.startWarmup()
	return d
}

// startWarmup restarts learning for both rules.
func (d *detector) startWarmup() {
	d.baselines.startWarmup()
	d.minute.startWarmup()
}

// minuteLive: the per-minute rule is on (MinuteFloor > 0) and past its warm-up.
func (d *detector) minuteLive(p Profile) bool { return p.MinuteFloor > 0 && d.minute.warm == 0 }

// step feeds one second and reports whether it was flagged and its bot score
// (the per-second rule's larger z-score). Warm-up seconds are never flagged
// and score 0. With MinuteFloor 0 the per-minute rule is off and its warm-up
// stays at the start, so it warms up on its own once it is turned on.
func (d *detector) step(x, x60 float64, p Profile, now time.Time) (flagged bool, score float64) {
	d.ring[d.ringAt], d.ring60[d.ringAt] = x, x60
	d.ringAt = (d.ringAt + 1) % clearWindowSeconds
	d.ringN = min(d.ringN+1, clearWindowSeconds)

	fl, mfl := float64(p.Floor), float64(p.MinuteFloor)
	minuteOn := d.minuteLive(p)
	switch {
	case p.MinuteFloor == 0:
		d.minute.startWarmup()
	case d.minute.warm > 0:
		d.minute.warmStep(x60, mfl)
	}
	if d.warm > 0 {
		d.warmStep(x, fl)
		return false, 0
	}

	sf, ss := d.sigmas()
	score = math.Max((x-d.fast.mean)/sf, (x-d.slow.mean)/ss)
	flagged = d.flagged(x, p.K, fl) || minuteOn && d.minute.flagged(x60, p.K, mfl)
	quiet := d.quiet(x, fl) && (!minuteOn || d.minute.quiet(x60, mfl))

	switch {
	case !d.attack && flagged:
		d.attack, d.since, d.quietRun = true, now, 0
	case !d.attack:
		d.learn(x)
		if minuteOn {
			d.minute.learn(x60)
		}
	case quiet:
		if d.quietRun++; d.quietRun >= p.QuietSeconds {
			d.attack = false
		}
	default:
		d.quietRun = 0
	}
	return flagged, score
}

// trigger checks both rules against the counts so far this second, with the
// baselines as they are (it learns nothing), and starts an attack now when
// either flags. It reports whether it started one.
func (d *detector) trigger(x, x60 float64, p Profile, now time.Time) bool {
	if d.attack || d.warm > 0 {
		return false
	}
	if !d.flagged(x, p.K, float64(p.Floor)) && !(d.minuteLive(p) && d.minute.flagged(x60, p.K, float64(p.MinuteFloor))) {
		return false
	}
	d.attack, d.since, d.quietRun = true, now, 0
	return true
}

// clear applies an admin clear: the attack ends and both rules' baselines
// restart from the last 10 minutes, or warm-up starts when this replica has
// not seen 10 minutes of this server.
func (d *detector) clear() {
	d.attack, d.quietRun = false, 0
	if d.ringN < clearWindowSeconds {
		d.startWarmup()
		return
	}
	d.rebuild(d.ring[:])
	d.minute.rebuild(d.ring60[:])
}
