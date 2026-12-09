package botguard

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var t0 = time.Unix(1_800_000_000, 0)

// stepper drives one detector second by second with the stage-1 k and floor.
type stepper struct {
	d   *detector
	now time.Time
}

func newStepper() *stepper { return &stepper{d: newDetector(), now: t0} }

func (s *stepper) step(x float64) bool {
	s.now = s.now.Add(time.Second)
	flagged, _ := s.d.step(x, defaultK, defaultFloor, s.now)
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
	_, score := s.d.step(6, defaultK, defaultFloor, s.now)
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
	flagged, _ := d.step(12, defaultK, 0, t0)
	assert.False(t, flagged)
	flagged, _ = d.step(13, defaultK, 0, t0)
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
