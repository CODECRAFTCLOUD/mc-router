package botguard

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var t0 = time.Unix(1_800_000_000, 0)

// legacyProfile is the stage-1 k and floor as the old settings shape maps them.
var legacyProfile = stage1.JavaOffline

// stepper drives one detector second by second with the legacy profile.
type stepper struct {
	d   *detector
	now time.Time
}

func newStepper() *stepper { return &stepper{d: newDetector(), now: t0} }

func (s *stepper) step(x float64) bool {
	s.now = s.now.Add(time.Second)
	flagged, _ := s.d.step(x, 0, legacyProfile, s.now)
	return flagged
}

func (s *stepper) run(n int, x float64) {
	for range n {
		s.step(x)
	}
}

func warmStepper(x float64) *stepper {
	s := newStepper()
	s.run(warmupSeconds, x)
	return s
}

func TestDetectorQuietServerFlagsAtFloorPlusOne(t *testing.T) {
	s := warmStepper(0)
	assert.False(t, s.step(5))
	assert.False(t, s.d.attack)
	assert.True(t, s.step(6))
	assert.True(t, s.d.attack)
	assert.Equal(t, s.now, s.d.since)
}

func TestDetectorScoreIsTheLargerZ(t *testing.T) {
	s := warmStepper(0)
	s.now = s.now.Add(time.Second)
	_, score := s.d.step(6, 0, legacyProfile, s.now)
	assert.InDelta(t, 12, score, 1e-9) // (6-0)/0.5
}

func TestDetectorEndsAfter60QuietSeconds(t *testing.T) {
	s := warmStepper(0)
	require.True(t, s.step(20))
	s.run(attackEndQuietSeconds-1, 0)
	assert.True(t, s.d.attack, "59 quiet seconds")
	s.step(0)
	assert.False(t, s.d.attack, "60th quiet second ends it")
}

func TestDetectorStaysUnderAttackForAnHour(t *testing.T) {
	s := warmStepper(0)
	start := s.now.Add(time.Second)
	for i := range 3600 {
		s.step(20)
		require.True(t, s.d.attack, "second %d", i)
	}
	assert.Equal(t, start, s.d.since)
	assert.Equal(t, ewma{}, s.d.fast, "baselines frozen under attack")
	assert.Equal(t, ewma{}, s.d.slow)
	s.run(attackEndQuietSeconds, 0)
	assert.False(t, s.d.attack)
}

func TestDetectorPauseOf30sIsOneAttack(t *testing.T) {
	s := warmStepper(0)
	start := s.now.Add(time.Second)
	for _, phase := range []struct {
		n int
		x float64
	}{{60, 20}, {30, 0}, {60, 20}} {
		for range phase.n {
			s.step(phase.x)
			require.True(t, s.d.attack)
		}
	}
	assert.Equal(t, start, s.d.since, "one episode")
}

func TestDetectorRampTo100In5MinFlags(t *testing.T) {
	s := warmStepper(0)
	for i := range 300 {
		x := math.Floor(100 * float64(i) / 300)
		if s.step(x) {
			assert.Less(t, x, 20.0)
			return
		}
	}
	t.Fatal("a ramp to 100 in 5 minutes was never flagged")
}

func TestDetectorWarmupLearnsOnlyBelowFloorAndSeedsBothBaselines(t *testing.T) {
	s := newStepper()
	for i := range warmupSeconds {
		x := 3.0
		if i%30 == 0 {
			x = 50 // a flood running across the restart: never flagged, never learned
		}
		assert.False(t, s.step(x), "warm-up never flags")
	}
	assert.Equal(t, 0, s.d.warm)
	assert.InDelta(t, 3, s.d.fast.mean, 1e-9)
	assert.InDelta(t, 3, s.d.slow.mean, 1e-9)
	assert.InDelta(t, 0, s.d.fast.v, 1e-9)
	assert.InDelta(t, 0, s.d.slow.v, 1e-9)
	for range 600 {
		require.False(t, s.step(3))
	}
}

func TestDetectorWarmupWithNoKeptSecondsSeedsZero(t *testing.T) {
	s := newStepper()
	s.run(warmupSeconds, 50)
	assert.False(t, s.d.attack)
	assert.Equal(t, ewma{}, s.d.fast)
	assert.Equal(t, ewma{}, s.d.slow)
}

func TestDetectorFastSigmaNeverBelowSlow(t *testing.T) {
	d := newDetector()
	d.warm = 0
	d.slow = ewma{mean: 0, v: 4} // σs = 2
	sf, ss := d.sigmas()
	assert.Equal(t, 2.0, sf, "fast σ raised to the slow σ")
	assert.Equal(t, 2.0, ss)
	// threshold 0 + 6·2 = 12 on both baselines; with σf = 0.5 the fast one would flag at 4
	floor0 := legacyProfile
	floor0.Floor = 0
	flagged, _ := d.step(12, 0, floor0, t0)
	assert.False(t, flagged)
	flagged, _ = d.step(13, 0, floor0, t0)
	assert.True(t, flagged)

	d = newDetector()
	d.fast = ewma{v: 9}
	d.slow = ewma{v: 4}
	sf, ss = d.sigmas()
	assert.Equal(t, 3.0, sf)
	assert.Equal(t, 2.0, ss)

	sf, ss = newDetector().sigmas()
	assert.Equal(t, sigmaFloor, sf)
	assert.Equal(t, sigmaFloor, ss)
}

// seeded returns a warmed detector with the given baselines.
func seeded(fast, slow ewma, attack bool) *detector {
	d := newDetector()
	d.warm, d.fast, d.slow, d.attack = 0, fast, slow, attack
	return d
}

func TestDetectorFreezesBaselinesUnderAttack(t *testing.T) {
	d := seeded(ewma{8, 1}, ewma{8, 1}, true)
	for range 100 {
		d.step(30, 0, legacyProfile, t0)
	}
	assert.True(t, d.attack)
	assert.Equal(t, ewma{8, 1}, d.fast)
	assert.Equal(t, ewma{8, 1}, d.slow)
}

func TestDetectorQuietRule(t *testing.T) {
	cases := []struct {
		name       string
		fast, slow ewma
		x          float64
		ends       bool
	}{
		// a popular server at its normal rate, above the floor: quiet on both baselines, so the attack ends
		{"above the floor within 2σ of both", ewma{8, 1}, ewma{8, 1}, 9, true},
		// within 2σ of the fast baseline only: not quiet, the attack holds
		{"within 2σ of one baseline only", ewma{8, 1}, ewma{3, 1}, 9, false},
	}
	for _, c := range cases {
		d := seeded(c.fast, c.slow, true)
		for range attackEndQuietSeconds {
			d.step(c.x, 0, legacyProfile, t0)
		}
		assert.Equal(t, !c.ends, d.attack, c.name)
	}
}

func TestDetectorFastBaselineAloneFlags(t *testing.T) {
	// slow (10, σ2): threshold 22; fast (0, σf raised to 2): threshold 12
	d := seeded(ewma{0, 0}, ewma{10, 4}, false)
	flagged, _ := d.step(15, 0, legacyProfile, t0)
	assert.True(t, flagged, "a sudden flood the slow baseline misses")
	assert.True(t, d.attack)
}

func TestDetectorClearWithoutWindowZeroesBaselines(t *testing.T) {
	d := seeded(ewma{4, 9}, ewma{4, 9}, true)
	d.clear()
	for range warmupSeconds {
		d.step(50, 0, legacyProfile, t0)
	}
	assert.Equal(t, ewma{}, d.fast, "no second kept: (0,0)")
	assert.Equal(t, ewma{}, d.slow)
}

func TestAttackEndsAfterQuietSeconds(t *testing.T) {
	for _, c := range []struct {
		name string
		p    Profile
	}{{"javaOffline", tableSettings.JavaOffline}, {"legacy", legacyProfile}} {
		d := newDetector()
		now := t0
		step := func(x float64) {
			now = now.Add(time.Second)
			d.step(x, 0, c.p, now)
		}
		for range warmupSeconds {
			step(0)
		}
		step(20)
		require.True(t, d.attack, c.name)
		for range c.p.QuietSeconds - 1 {
			step(0)
		}
		assert.True(t, d.attack, "%s: %d quiet seconds", c.name, c.p.QuietSeconds-1)
		step(0)
		assert.False(t, d.attack, "%s: ended after %d", c.name, c.p.QuietSeconds)
	}
}
