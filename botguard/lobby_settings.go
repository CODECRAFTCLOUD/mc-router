package botguard

import (
	"encoding/json"
	"slices"
	"strings"
)

// LobbyKind names one of the three lobby routes.
type LobbyKind string

const (
	LobbyJavaWaiting    LobbyKind = "waiting-java"
	LobbyBedrockWaiting LobbyKind = "waiting-bedrock"
	LobbyBot            LobbyKind = "bot"
)

// LobbySettings are the lobby switches and limits, the "lobby" object of the
// settings key. The zero value is every lobby off.
type LobbySettings struct {
	JavaWaiting, BedrockWaiting, Bot                        bool
	JavaMaxProtocol, BotRatePerMinute, GeyserNewestProtocol int
	// Canary is the sorted, comma-joined server ids; "" = every server. A
	// string keeps Settings comparable.
	Canary string
}

// maxCanaryIDs is the API's bound on canaryServerIds (deviation #1984).
const maxCanaryIDs = 200

// minLobbyProtocol is Java 1.20.5, the oldest client the waiting lobby takes.
const minLobbyProtocol = 766

// On reports whether lobby k may take a join for serverID, and when not, why:
// "switch" (the lobby is off) or "canary" (the server is not in the canary list).
func (l LobbySettings) On(k LobbyKind, serverID string) (on bool, reason string) {
	switch {
	case k == LobbyJavaWaiting && l.JavaWaiting, k == LobbyBedrockWaiting && l.BedrockWaiting, k == LobbyBot && l.Bot:
	default:
		return false, "switch"
	}
	if l.Canary != "" && !slices.Contains(strings.Split(l.Canary, ","), serverID) {
		return false, "canary"
	}
	return true, ""
}

// JavaVersionOK reports whether a Java handshake protocol is one the waiting
// lobby takes: 1.20.5 (766) up to JavaMaxProtocol. JavaMaxProtocol 0 takes none.
func (l LobbySettings) JavaVersionOK(protocol int) bool {
	return protocol >= minLobbyProtocol && protocol <= l.JavaMaxProtocol
}

type rawLobby struct {
	JavaWaiting          *bool    `json:"javaWaiting"`
	BedrockWaiting       *bool    `json:"bedrockWaiting"`
	Bot                  *bool    `json:"bot"`
	JavaMaxProtocol      *float64 `json:"javaMaxProtocol"`
	BotRatePerMinute     *float64 `json:"botRatePerMinute"`
	GeyserNewestProtocol *float64 `json:"geyserNewestProtocol"`
	CanaryServerIDs      []any    `json:"canaryServerIds"`
}

// decodeLobby reads the "lobby" object (contract C2). Unlike the profiles, an
// absent object is every lobby off, so the switches follow the API (a rollback
// turns them off). A switch whose number is absent, null or out of bounds is
// off; the router has no default for either number. The bot lobby needs
// javaMaxProtocol too: with the bot switch on and it absent, the field counts
// as rejected. An unreadable object, more
// than 200 canary ids, or a non-empty canary list with no usable id is every
// lobby off.
func decodeLobby(b json.RawMessage) (l LobbySettings, rejected []string) {
	if len(b) == 0 || string(b) == "null" {
		return LobbySettings{}, nil
	}
	var r rawLobby
	if err := json.Unmarshal(b, &r); err != nil {
		return LobbySettings{}, []string{"lobby"}
	}
	num := func(v *float64, lo, hi float64, field string) int {
		if v == nil {
			return 0
		}
		if within(*v, lo, hi) {
			return int(*v)
		}
		if field != "" {
			rejected = append(rejected, "lobby."+field)
		}
		return 0
	}
	l.JavaMaxProtocol = num(r.JavaMaxProtocol, minLobbyProtocol, 100000, "javaMaxProtocol")
	l.BotRatePerMinute = num(r.BotRatePerMinute, 1, 600, "botRatePerMinute")
	l.GeyserNewestProtocol = num(r.GeyserNewestProtocol, 1, 100000, "") // out of bounds = unknown
	l.JavaWaiting = r.JavaWaiting != nil && *r.JavaWaiting && l.JavaMaxProtocol != 0
	l.BedrockWaiting = r.BedrockWaiting != nil && *r.BedrockWaiting
	l.Bot = r.Bot != nil && *r.Bot && l.BotRatePerMinute != 0 && l.JavaMaxProtocol != 0
	if r.Bot != nil && *r.Bot && l.JavaMaxProtocol == 0 && !slices.Contains(rejected, "lobby.javaMaxProtocol") {
		rejected = append(rejected, "lobby.javaMaxProtocol") // the bot lobby checks the Java version too
	}

	var ids []string
	for _, v := range r.CanaryServerIDs {
		// A comma would split one id into two in Canary, so such an id is dropped too.
		if id, ok := v.(string); ok && id != "" && !strings.Contains(id, ",") {
			ids = append(ids, id)
		}
	}
	// More than 200 ids, or a non-empty list that keeps none (ruling R-2), fails
	// closed: an unusable canary list must never mean every server.
	if len(ids) > maxCanaryIDs || len(r.CanaryServerIDs) > 0 && len(ids) == 0 {
		return LobbySettings{}, append(rejected, "lobby.canaryServerIds")
	}
	slices.Sort(ids)
	l.Canary = strings.Join(ids, ",")
	return l, rejected
}
