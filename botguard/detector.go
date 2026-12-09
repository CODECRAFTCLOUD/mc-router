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
	attackEndQuietSeconds = 60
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

// detector is one server's join-flood state on one router replica. It is fed
// once a second with x, the distinct unknown sources seen that second.
type detector struct {
	fast, slow ewma

	warm            int // warm-up seconds left; 0 = the baselines are live
	warmN           int
	warmSum, warmSq float64

	attack   bool
	since    time.Time
	quietRun int

	ring   [clearWindowSeconds]float64 // the last x values, for an admin clear
	ringN  int
	ringAt int
}

func newDetector() *detector {
	d := &detector{}
	d.startWarmup()
	return d
}

// startWarmup restarts learning; with no second kept the baselines end at (0,0).
func (d *detector) startWarmup() {
	d.warm, d.warmN, d.warmSum, d.warmSq = warmupSeconds, 0, 0, 0
	d.fast, d.slow = ewma{}, ewma{}
}

func (d *detector) sigmas() (sf, ss float64) {
	ss = math.Max(math.Sqrt(d.slow.v), sigmaFloor)
	return math.Max(math.Sqrt(d.fast.v), ss), ss
}

// step feeds one second and reports whether it was flagged and its bot score
// (the larger z-score). Warm-up seconds are never flagged and score 0.
func (d *detector) step(x, k float64, floor int, now time.Time) (flagged bool, score float64) {
	d.ring[d.ringAt] = x
	d.ringAt = (d.ringAt + 1) % clearWindowSeconds
	d.ringN = min(d.ringN+1, clearWindowSeconds)

	fl := float64(floor)
	if d.warm > 0 {
		if x <= fl {
			d.warmN++
			d.warmSum += x
			d.warmSq += x * x
		}
		if d.warm--; d.warm == 0 && d.warmN > 0 {
			mean := d.warmSum / float64(d.warmN)
			v := math.Max(d.warmSq/float64(d.warmN)-mean*mean, 0)
			d.fast, d.slow = ewma{mean, v}, ewma{mean, v}
		}
		return false, 0
	}

	sf, ss := d.sigmas()
	score = math.Max((x-d.fast.mean)/sf, (x-d.slow.mean)/ss)
	flagged = x > fl && (x > d.fast.mean+k*sf || x > d.slow.mean+k*ss)
	quiet := x <= fl || (x <= d.fast.mean+quietSigmas*sf && x <= d.slow.mean+quietSigmas*ss)

	switch {
	case !d.attack && flagged:
		d.attack, d.since, d.quietRun = true, now, 0
	case !d.attack:
		d.fast.update(x, alphaFast)
		d.slow.update(x, alphaSlow)
	case quiet:
		if d.quietRun++; d.quietRun >= attackEndQuietSeconds {
			d.attack = false
		}
	default:
		d.quietRun = 0
	}
	return flagged, score
}

// clear applies an admin clear: the attack ends and both baselines restart
// from the last 10 minutes, or warm-up starts when this replica has not seen
// 10 minutes of this server.
func (d *detector) clear() {
	d.attack, d.quietRun = false, 0
	if d.ringN < clearWindowSeconds {
		d.startWarmup()
		return
	}
	var sum float64
	for _, x := range d.ring {
		sum += x
	}
	mean := sum / clearWindowSeconds
	var sq float64
	for _, x := range d.ring {
		sq += (x - mean) * (x - mean)
	}
	d.warm = 0
	d.fast = ewma{mean, sq / clearWindowSeconds}
	d.slow = d.fast
}
