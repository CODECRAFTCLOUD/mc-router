package botguard

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// todayShape is the settings key as the API's writeRouterSettings writes it
// before part 1 ships: profiles plus the legacy keys, no "lobby".
const todayShape = newShape

// withLobby returns todayShape with a "lobby" object added.
func withLobby(lobby string) []byte {
	return []byte(strings.TrimSuffix(todayShape, "}") + `,"lobby":` + lobby + `}`)
}

func TestDecodeSettingsWithoutLobbyLeavesLobbiesOff(t *testing.T) {
	base := LegacySettings(false, false, 6, 5, 500, 20)
	s, rejected, err := decodeSettings([]byte(todayShape), base, base)
	require.NoError(t, err)
	assert.Empty(t, rejected)
	assert.Equal(t, LobbySettings{}, s.Lobby)

	on, _, err := decodeSettings(withLobby(`{"javaWaiting":true,"bedrockWaiting":true,"bot":true,
		"javaMaxProtocol":774,"botRatePerMinute":6}`), base, base)
	require.NoError(t, err)
	require.True(t, on.Lobby.JavaWaiting)
	// An API rollback: the next key has no lobby object, so every lobby goes off.
	s, _, err = decodeSettings([]byte(todayShape), on, base)
	require.NoError(t, err)
	assert.Equal(t, LobbySettings{}, s.Lobby)
}

func TestDecodeSettingsLobbyFields(t *testing.T) {
	base := LegacySettings(false, false, 6, 5, 500, 20)
	s, rejected, err := decodeSettings(withLobby(`{
		"javaWaiting": true, "bedrockWaiting": true, "bot": true,
		"javaMaxProtocol": 774,
		"botRatePerMinute": 6,
		"canaryServerIds": ["b","a"],
		"geyserNewestProtocol": null}`), base, base)
	require.NoError(t, err)
	assert.Empty(t, rejected)
	assert.Equal(t, LobbySettings{JavaWaiting: true, BedrockWaiting: true, Bot: true,
		JavaMaxProtocol: 774, BotRatePerMinute: 6, GeyserNewestProtocol: 0, Canary: "a,b"}, s.Lobby)
}

func TestDecodeSettingsLobbyNulls(t *testing.T) {
	base := LegacySettings(false, false, 6, 5, 500, 20)
	s, rejected, err := decodeSettings(withLobby(`{"javaWaiting":true,"bedrockWaiting":true,"bot":true,
		"javaMaxProtocol":null,"botRatePerMinute":null,"canaryServerIds":null,"geyserNewestProtocol":null}`), base, base)
	require.NoError(t, err)
	assert.Empty(t, rejected)
	assert.False(t, s.Lobby.JavaWaiting)
	assert.False(t, s.Lobby.Bot)
	assert.True(t, s.Lobby.BedrockWaiting)
	assert.Equal(t, "", s.Lobby.Canary)
}

func TestDecodeSettingsLobbyBounds(t *testing.T) {
	base := LegacySettings(false, false, 6, 5, 500, 20)
	decode := func(lobby string) (LobbySettings, []string) {
		s, rejected, err := decodeSettings(withLobby(lobby), base, base)
		require.NoError(t, err)
		return s.Lobby, rejected
	}

	l, rejected := decode(`{"javaWaiting":true,"javaMaxProtocol":765}`)
	assert.False(t, l.JavaWaiting)
	assert.Contains(t, rejected, "lobby.javaMaxProtocol")

	for _, rate := range []string{"0", "601"} {
		l, rejected = decode(`{"bot":true,"botRatePerMinute":` + rate + `}`)
		assert.False(t, l.Bot, rate)
		assert.Contains(t, rejected, "lobby.botRatePerMinute", rate)
	}

	l, _ = decode(`{"bedrockWaiting":true,"geyserNewestProtocol":-1}`)
	assert.Equal(t, 0, l.GeyserNewestProtocol)

	ids := make([]string, 201)
	for i := range ids {
		ids[i] = fmt.Sprintf("%q", fmt.Sprint("id", i))
	}
	l, rejected = decode(`{"javaWaiting":true,"bedrockWaiting":true,"bot":true,"javaMaxProtocol":774,
		"botRatePerMinute":6,"canaryServerIds":[` + strings.Join(ids, ",") + `]}`)
	assert.False(t, l.JavaWaiting)
	assert.False(t, l.BedrockWaiting)
	assert.False(t, l.Bot)
	assert.Contains(t, rejected, "lobby.canaryServerIds")
}

func TestLobbyOnCanary(t *testing.T) {
	l := LobbySettings{Bot: true, Canary: "a,b"}
	on, reason := l.On(LobbyBot, "a")
	assert.Equal(t, [2]any{true, ""}, [2]any{on, reason})
	on, reason = l.On(LobbyBot, "c")
	assert.Equal(t, [2]any{false, "canary"}, [2]any{on, reason})
	l.Bot = false
	on, reason = l.On(LobbyBot, "a")
	assert.Equal(t, [2]any{false, "switch"}, [2]any{on, reason})
}

func TestJavaVersionOK(t *testing.T) {
	l := LobbySettings{JavaMaxProtocol: 774}
	assert.False(t, l.JavaVersionOK(765))
	assert.True(t, l.JavaVersionOK(766))
	assert.True(t, l.JavaVersionOK(774))
	assert.False(t, l.JavaVersionOK(775))
	assert.False(t, LobbySettings{}.JavaVersionOK(770))
}

func TestSettingsStillComparable(t *testing.T) {
	_ = Settings{} == Settings{}
}

// lobbyOn is a settings key with every lobby on.
const lobbyOn = `{"lobby":{"javaWaiting":true,"bedrockWaiting":true,"bot":true,"javaMaxProtocol":774,"botRatePerMinute":6}}`

func TestGuardMissingSettingsKeyTurnsEveryLobbyOff(t *testing.T) {
	f, mr := newGuard(t)
	require.NoError(t, mr.Set("settings", lobbyOn))
	f.g.poll(t.Context())
	require.True(t, f.g.Lobby().JavaWaiting)
	mr.Del("settings")
	f.g.poll(t.Context())
	assert.Equal(t, LobbySettings{}, f.g.Lobby())
}

func TestGuardUnparseableSettingsTurnsEveryLobbyOff(t *testing.T) {
	f, mr := newGuard(t)
	require.NoError(t, mr.Set("settings", lobbyOn))
	f.g.poll(t.Context())
	require.True(t, f.g.Lobby().Bot)
	before := f.g.Settings()
	require.NoError(t, mr.Set("settings", `not json`))
	f.g.poll(t.Context())
	assert.Equal(t, LobbySettings{}, f.g.Lobby())
	before.Lobby = LobbySettings{}
	assert.Equal(t, before, f.g.Settings(), "the other fields keep the last settings")
}
