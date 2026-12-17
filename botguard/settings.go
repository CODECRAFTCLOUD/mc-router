package botguard

import "encoding/json"

// ProfileName names one of the three detection profiles; the values are the
// API's contract (keys under "profiles" in the settings key).
type ProfileName string

const (
	JavaOffline ProfileName = "javaOffline"
	JavaOnline  ProfileName = "javaOnline"
	Bedrock     ProfileName = "bedrock"
)

// Profile is one profile's detection settings. MinuteFloor 0 turns the
// per-minute rule off (the old settings shape).
type Profile struct {
	Mitigation   bool
	Floor        int
	MinuteFloor  int
	K            float64
	QuietSeconds int
}

// Settings are the runtime settings, JSON in the store key "settings".
type Settings struct {
	JavaOffline, JavaOnline, Bedrock Profile
	// The connection rate limits per second, global and per source IP; only
	// mc-router applies them.
	ConnRateLimit      int
	ConnRateLimitPerIP int
	// Lobby is the lobby switches and limits; the zero value is every lobby off.
	Lobby LobbySettings
}

// tableSettings holds the spec's profile defaults (bot guard profiles §1): an
// out-of-bounds profile field takes its value from here.
var tableSettings = Settings{
	JavaOffline: Profile{Mitigation: true, Floor: 3, MinuteFloor: 10, K: 6, QuietSeconds: 600},
	JavaOnline:  Profile{Mitigation: false, Floor: 5, MinuteFloor: 30, K: 6, QuietSeconds: 600},
	Bedrock:     Profile{Mitigation: false, Floor: 3, MinuteFloor: 20, K: 6, QuietSeconds: 600},
}

// Profile returns the named profile; an unknown name gets javaOffline, the strictest.
func (s Settings) Profile(n ProfileName) Profile {
	switch n {
	case JavaOnline:
		return s.JavaOnline
	case Bedrock:
		return s.Bedrock
	default:
		return s.JavaOffline
	}
}

func (s *Settings) profile(n ProfileName) *Profile {
	switch n {
	case JavaOnline:
		return &s.JavaOnline
	case Bedrock:
		return &s.Bedrock
	default:
		return &s.JavaOffline
	}
}

// LegacySettings maps the old settings shape (and the CLI flags) onto the
// profiles: both Java profiles take javaMitigation, bedrock takes
// bedrockMitigation, all share k and floor, the per-minute rule is off and an
// attack ends after 60 quiet seconds, as before profiles existed.
func LegacySettings(javaMitigation, bedrockMitigation bool, k float64, floor, connRateLimit, connRateLimitPerIP int) Settings {
	p := func(on bool) Profile {
		return Profile{Mitigation: on, Floor: floor, MinuteFloor: 0, K: k, QuietSeconds: attackEndQuietSeconds}
	}
	return Settings{JavaOffline: p(javaMitigation), JavaOnline: p(javaMitigation), Bedrock: p(bedrockMitigation),
		ConnRateLimit: connRateLimit, ConnRateLimitPerIP: connRateLimitPerIP}
}

type rawProfile struct {
	Mitigation   *bool    `json:"mitigation"`
	Floor        *float64 `json:"floor"`
	MinuteFloor  *float64 `json:"minuteFloor"`
	K            *float64 `json:"k"`
	QuietSeconds *float64 `json:"quietSeconds"`
}

// decodeSettings reads the settings key over last. With a "profiles" object
// (the new shape) the legacy top-level keys are ignored; a profile or field
// the key lacks keeps last, and a field outside its bounds (floor 1-100,
// minuteFloor 1-1000, k 2-20, quietSeconds 60-3600) takes the spec table's
// value and is named in rejected as <profile>.<field>. Without it (the old
// shape) the legacy keys map onto the profiles as LegacySettings does, a
// missing key keeping last for every profile it maps to, and a k or floor
// out of bounds taking defaults' value. The numbers are JSON numbers; the
// integer ones are truncated. A rate limit the key lacks takes its value from
// defaults, the startup flags, so a process started after the field went away
// agrees with the running one; one outside the owner's bounds (global
// 50-100000, per IP 2-1000 per second) takes it too and is named in rejected.
// The "lobby" object never keeps last: decodeLobby reads it whole.
func decodeSettings(b []byte, last, defaults Settings) (s Settings, rejected []string, err error) {
	var raw struct {
		Profiles *struct {
			JavaOffline *rawProfile `json:"javaOffline"`
			JavaOnline  *rawProfile `json:"javaOnline"`
			Bedrock     *rawProfile `json:"bedrock"`
		} `json:"profiles"`
		JavaMitigation     *bool    `json:"javaMitigation"`
		BedrockMitigation  *bool    `json:"bedrockMitigation"`
		K                  *float64 `json:"k"`
		Floor              *float64 `json:"floor"`
		ConnRateLimit      *float64 `json:"connRateLimit"`
		ConnRateLimitPerIP *float64 `json:"connRateLimitPerIp"`

		Lobby json.RawMessage `json:"lobby"` // read whole by decodeLobby
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return last, nil, err
	}
	s = last
	if ps := raw.Profiles; ps != nil {
		for i, r := range []*rawProfile{ps.JavaOffline, ps.JavaOnline, ps.Bedrock} {
			if n := []ProfileName{JavaOffline, JavaOnline, Bedrock}[i]; r != nil {
				rejected = append(rejected, decodeProfile(n, r, s.profile(n))...)
			}
		}
	} else {
		for _, n := range []ProfileName{JavaOffline, JavaOnline, Bedrock} {
			p, def := s.profile(n), defaults.Profile(n)
			p.MinuteFloor, p.QuietSeconds = 0, attackEndQuietSeconds
			on := raw.JavaMitigation
			if n == Bedrock {
				on = raw.BedrockMitigation
			}
			if on != nil {
				p.Mitigation = *on
			}
			if raw.K != nil {
				p.K = def.K
				if within(*raw.K, 2, 20) {
					p.K = *raw.K
				}
			}
			if raw.Floor != nil {
				p.Floor = def.Floor
				if within(*raw.Floor, 1, 100) {
					p.Floor = int(*raw.Floor)
				}
			}
		}
	}
	rateField := func(v *float64, lo, hi float64, field string, dst *int, flag int) {
		*dst = flag
		if v == nil {
			return
		}
		if within(*v, lo, hi) {
			*dst = int(*v)
		} else {
			rejected = append(rejected, field)
		}
	}
	rateField(raw.ConnRateLimit, 50, 100000, "connRateLimit", &s.ConnRateLimit, defaults.ConnRateLimit)
	rateField(raw.ConnRateLimitPerIP, 2, 1000, "connRateLimitPerIp", &s.ConnRateLimitPerIP, defaults.ConnRateLimitPerIP)
	lobby, lobbyRejected := decodeLobby(raw.Lobby)
	s.Lobby = lobby
	return s, append(rejected, lobbyRejected...), nil
}

// decodeProfile applies one new-shape profile object over p and returns the
// fields it rejected.
func decodeProfile(n ProfileName, r *rawProfile, p *Profile) (rejected []string) {
	table := tableSettings.Profile(n)
	// num returns the value to use for a present field: v in bounds, else def.
	num := func(v *float64, lo, hi, def float64, field string) (float64, bool) {
		if v == nil {
			return 0, false
		}
		if within(*v, lo, hi) {
			return *v, true
		}
		rejected = append(rejected, string(n)+"."+field)
		return def, true
	}
	if r.Mitigation != nil {
		p.Mitigation = *r.Mitigation
	}
	if v, ok := num(r.Floor, 1, 100, float64(table.Floor), "floor"); ok {
		p.Floor = int(v)
	}
	if v, ok := num(r.MinuteFloor, 1, 1000, float64(table.MinuteFloor), "minuteFloor"); ok {
		p.MinuteFloor = int(v)
	}
	if v, ok := num(r.K, 2, 20, table.K, "k"); ok {
		p.K = v
	}
	if v, ok := num(r.QuietSeconds, 60, 3600, float64(table.QuietSeconds), "quietSeconds"); ok {
		p.QuietSeconds = int(v)
	}
	return rejected
}

// within reports whether lo <= v <= hi; NaN never is.
func within(v, lo, hi float64) bool { return v >= lo && v <= hi }
