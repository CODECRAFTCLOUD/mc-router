package botguard

import (
	"math"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newShape is the settings key as the API writes it (the Global Constraints JSON).
const newShape = `{"profiles":{
  "javaOffline":{"mitigation":true, "floor":3,"minuteFloor":10,"k":6,"quietSeconds":600},
  "javaOnline": {"mitigation":false,"floor":5,"minuteFloor":30,"k":6,"quietSeconds":600},
  "bedrock":    {"mitigation":false,"floor":3,"minuteFloor":20,"k":6,"quietSeconds":600}},
 "javaMitigation":true,"bedrockMitigation":false,"k":6,"floor":3,
 "connRateLimit":500,"connRateLimitPerIp":20}`

func TestDecodeNewShapeReadsEveryProfile(t *testing.T) {
	base := LegacySettings(false, false, 6, 5, 500, 20)
	s, rejected, err := decodeSettings([]byte(newShape), base, base)
	require.NoError(t, err)
	assert.Empty(t, rejected)
	assert.Equal(t, Profile{Mitigation: true, Floor: 3, MinuteFloor: 10, K: 6, QuietSeconds: 600}, s.JavaOffline)
	assert.Equal(t, Profile{Mitigation: false, Floor: 5, MinuteFloor: 30, K: 6, QuietSeconds: 600}, s.JavaOnline)
	assert.Equal(t, Profile{Mitigation: false, Floor: 3, MinuteFloor: 20, K: 6, QuietSeconds: 600}, s.Bedrock)
	assert.Equal(t, 500, s.ConnRateLimit)
	assert.Equal(t, 20, s.ConnRateLimitPerIP)
}

func TestDecodeOldShapeMapsToProfiles(t *testing.T) {
	base := LegacySettings(false, false, 6, 5, 0, 0)
	s, _, err := decodeSettings([]byte(`{"javaMitigation":true,"bedrockMitigation":false,"k":6,"floor":5}`), base, base)
	require.NoError(t, err)
	java := Profile{Mitigation: true, Floor: 5, MinuteFloor: 0, K: 6, QuietSeconds: 60}
	assert.Equal(t, java, s.JavaOffline)
	assert.Equal(t, java, s.JavaOnline)
	assert.Equal(t, Profile{Mitigation: false, Floor: 5, MinuteFloor: 0, K: 6, QuietSeconds: 60}, s.Bedrock)
}

// Review Focus 3: an API rolled back after the new shape was written; the router
// goes back to the legacy mapping, not stuck on the last profiles.
func TestDecodeOldShapeAfterNewGoesBackToLegacy(t *testing.T) {
	base := LegacySettings(false, false, 6, 5, 0, 0)
	s, _, err := decodeSettings([]byte(newShape), base, base)
	require.NoError(t, err)
	s, _, err = decodeSettings([]byte(`{"javaMitigation":true,"k":6,"floor":5}`), s, base)
	require.NoError(t, err)
	for _, n := range []ProfileName{JavaOffline, JavaOnline, Bedrock} {
		p := s.Profile(n)
		assert.Equal(t, 0, p.MinuteFloor, n)
		assert.Equal(t, 60, p.QuietSeconds, n)
		assert.Equal(t, 5, p.Floor, n)
	}
}

func TestDecodeNewShapeIgnoresLegacyKeys(t *testing.T) {
	base := LegacySettings(false, false, 6, 5, 0, 0)
	s, _, err := decodeSettings([]byte(`{"profiles":{"javaOffline":{"mitigation":true}},"javaMitigation":false,"floor":9}`), base, base)
	require.NoError(t, err)
	assert.True(t, s.JavaOffline.Mitigation)
	assert.Equal(t, 5, s.JavaOffline.Floor, "the legacy floor is ignored too")
}

func TestDecodeProfileOutOfBoundsTakesTableValue(t *testing.T) {
	base := LegacySettings(false, false, 6, 5, 0, 0)
	s, rejected, err := decodeSettings([]byte(`{"profiles":{"javaOffline":{"minuteFloor":5000,"quietSeconds":30,"k":1,"floor":0}}}`), base, base)
	require.NoError(t, err)
	assert.Equal(t, 10, s.JavaOffline.MinuteFloor)
	assert.Equal(t, 600, s.JavaOffline.QuietSeconds)
	assert.Equal(t, 6.0, s.JavaOffline.K)
	assert.Equal(t, 3, s.JavaOffline.Floor)
	assert.ElementsMatch(t, []string{"javaOffline.minuteFloor", "javaOffline.quietSeconds", "javaOffline.k", "javaOffline.floor"}, rejected)
}

func TestDecodeProfileFieldMissingKeepsLast(t *testing.T) {
	last := LegacySettings(false, false, 6, 5, 0, 0)
	last.JavaOnline.K = 9
	s, rejected, err := decodeSettings([]byte(`{"profiles":{"javaOnline":{"mitigation":true,"floor":5,"minuteFloor":30,"quietSeconds":600}}}`), last, last)
	require.NoError(t, err)
	assert.Empty(t, rejected)
	assert.Equal(t, 9.0, s.JavaOnline.K)
	assert.Equal(t, last.JavaOffline, s.JavaOffline, "a profile the key lacks keeps last")
}

func TestLegacySettingsMapping(t *testing.T) {
	want := Settings{
		JavaOffline:   Profile{Mitigation: true, Floor: 5, MinuteFloor: 0, K: 6, QuietSeconds: 60},
		JavaOnline:    Profile{Mitigation: true, Floor: 5, MinuteFloor: 0, K: 6, QuietSeconds: 60},
		Bedrock:       Profile{Mitigation: false, Floor: 5, MinuteFloor: 0, K: 6, QuietSeconds: 60},
		ConnRateLimit: 500, ConnRateLimitPerIP: 20,
	}
	assert.Equal(t, want, LegacySettings(true, false, 6, 5, 500, 20))
}

// The decode cases below moved here from guard_test.go; they read the old shape.

func TestGuardSettingsDefaultsWhenNeverRead(t *testing.T) {
	f, mr := newGuard(t)
	assert.Equal(t, stage1, f.g.Settings())
	f.g.poll(t.Context())
	assert.Equal(t, stage1, f.g.Settings())
	assert.Equal(t, 1.0, testutil.ToFloat64(f.m.settingsMissing))
	mr.SetError("LOADING")
	f.g.poll(t.Context())
	assert.Equal(t, stage1, f.g.Settings())
	assert.Equal(t, 0.0, testutil.ToFloat64(f.m.mitigationEnabled))
}

func TestGuardSettingsMissingKeepsLastValue(t *testing.T) {
	f, mr := newGuard(t)
	want := LegacySettings(true, false, 4, 7, 0, 0)
	require.NoError(t, mr.Set("settings", `{"javaMitigation":true,"bedrockMitigation":false,"k":4,"floor":7}`))
	f.g.poll(t.Context())
	assert.Equal(t, want, f.g.Settings())
	assert.Equal(t, 1.0, testutil.ToFloat64(f.m.mitigationEnabled))

	mr.Del("settings")
	f.g.poll(t.Context())
	assert.Equal(t, want, f.g.Settings(), "missing key: last value kept")
	assert.Equal(t, 1.0, testutil.ToFloat64(f.m.settingsMissing))

	mr.SetError("LOADING")
	f.g.poll(t.Context())
	assert.Equal(t, want, f.g.Settings(), "store error: last value kept")
	assert.Equal(t, 1.0, testutil.ToFloat64(f.m.storeErrors.WithLabelValues("settings")))
	mr.SetError("")

	require.NoError(t, mr.Set("settings", `not json`))
	f.g.poll(t.Context())
	assert.Equal(t, want, f.g.Settings(), "an unreadable value: last value kept")
	assert.Equal(t, 2.0, testutil.ToFloat64(f.m.settingsMissing), "and counted")
}

func TestGuardSettingsFractionalFloorTruncates(t *testing.T) {
	f, mr := newGuard(t)
	require.NoError(t, mr.Set("settings", `{"javaMitigation":true,"bedrockMitigation":false,"k":6.5,"floor":5.5}`))
	f.g.poll(t.Context())
	assert.Equal(t, LegacySettings(true, false, 6.5, 5, 0, 0), f.g.Settings())
	assert.Equal(t, 0.0, testutil.ToFloat64(f.m.settingsMissing))
}

// k and floor out of the API's bounds (k 2-20, floor 1-100) fall back to the
// startup flag values, not to the last value read.
func TestGuardSettingsOutOfBoundsFallBackToDefaults(t *testing.T) {
	f, mr := newGuard(t)
	require.NoError(t, mr.Set("settings", `{"k":4,"floor":7}`))
	f.g.poll(t.Context())
	require.Equal(t, LegacySettings(false, false, 4, 7, 0, 0), f.g.Settings())
	for _, v := range []string{`{"k":1.9,"floor":0.5}`, `{"k":20.5,"floor":101}`, `{"k":-6,"floor":-5}`} {
		require.NoError(t, mr.Set("settings", v))
		f.g.poll(t.Context())
		assert.Equal(t, stage1, f.g.Settings(), v)
	}
	require.NoError(t, mr.Set("settings", `{"k":2,"floor":100}`))
	f.g.poll(t.Context())
	assert.Equal(t, LegacySettings(false, false, 2, 100, 0, 0), f.g.Settings(), "the bounds themselves are in range")
	assert.False(t, within(math.NaN(), 2, 20), "NaN is out of range")
}
