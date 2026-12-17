package lobby

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDecideJava(t *testing.T) {
	cases := []struct {
		name  string
		j     JavaJoin
		route Route
		wake  bool
	}{
		{"no annotation", JavaJoin{Annotation: "", LobbyName: true, WakerArmed: true, WakeAllowed: true}, Today, false},
		// A CurseForge modpack has no lobby annotation: a challenged join still gets today's rejoin challenge.
		{"no annotation, challenged (CurseForge modpack)", JavaJoin{Annotation: "", Challenge: true, WakerArmed: true, WakeAllowed: true}, Challenge, false},
		{"unknown annotation, challenged", JavaJoin{Annotation: "off", Challenge: true}, Challenge, false},
		{"unknown annotation is no annotation", JavaJoin{Annotation: "off", LobbyName: true, WakerArmed: true, WakeAllowed: true}, Today, false},
		{"challenge", JavaJoin{Annotation: "on", Challenge: true, LobbyName: true, Awake: true}, Bot, false},
		{"challenge under maintenance", JavaJoin{Annotation: "maintenance", Challenge: true}, Bot, false},
		{"lobby name, asleep, wakeable", JavaJoin{Annotation: "on", LobbyName: true, WakerArmed: true, WakeAllowed: true}, Waiting, true},
		{"lobby name, awake", JavaJoin{Annotation: "on", LobbyName: true, Awake: true, WakerArmed: true, WakeAllowed: true}, Waiting, false},
		{"lobby name, wake denied", JavaJoin{Annotation: "on", LobbyName: true, WakerArmed: true}, Waiting, false},
		{"lobby name, waker off", JavaJoin{Annotation: "on", LobbyName: true, WakeAllowed: true}, Waiting, false},
		{"lobby name under maintenance: no wake, as on the own host", JavaJoin{Annotation: "maintenance", LobbyName: true, WakerArmed: true, WakeAllowed: true}, Waiting, false},
		{"awake", JavaJoin{Annotation: "on", Awake: true}, Customer, false},
		{"awake beats maintenance", JavaJoin{Annotation: "maintenance", Awake: true}, Customer, false},
		{"maintenance, asleep", JavaJoin{Annotation: "maintenance", WakerArmed: true, WakeAllowed: true}, Waiting, false},
		{"asleep, armed, allowed", JavaJoin{Annotation: "on", WakerArmed: true, WakeAllowed: true}, Waiting, true},
		{"asleep, armed, denied", JavaJoin{Annotation: "on", WakerArmed: true}, DenyKick, false},
		{"asleep, not armed", JavaJoin{Annotation: "on", WakeAllowed: true}, Today, false},
	}
	for _, c := range cases {
		r, wake := DecideJava(c.j)
		assert.Equal(t, c.route, r, c.name)
		assert.Equal(t, c.wake, wake, c.name)
	}
}

func TestDecideBedrock(t *testing.T) {
	cases := []struct {
		name  string
		j     BedrockJoin
		route Route
	}{
		{"no annotation", BedrockJoin{Annotation: "", LobbyName: true, HoldOutcome: "timeout"}, Today},
		{"lobby name, not ready", BedrockJoin{Annotation: "on", LobbyName: true}, Waiting},
		{"lobby name, ready", BedrockJoin{Annotation: "on", LobbyName: true, Ready: true}, Waiting},
		{"ready", BedrockJoin{Annotation: "on", Ready: true}, Customer},
		{"ready beats maintenance", BedrockJoin{Annotation: "maintenance", Ready: true}, Customer},
		{"maintenance", BedrockJoin{Annotation: "maintenance"}, Waiting},
		{"hold timed out", BedrockJoin{Annotation: "on", HoldOutcome: "timeout"}, Waiting},
		{"wake refused", BedrockJoin{Annotation: "on", HoldOutcome: "refused"}, Today},
		{"hold cancelled", BedrockJoin{Annotation: "on", HoldOutcome: "cancelled"}, Today},
		{"ready in the hold", BedrockJoin{Annotation: "on", HoldOutcome: "ready"}, Today},
		{"no hold run", BedrockJoin{Annotation: "on"}, Today},
	}
	for _, c := range cases {
		assert.Equal(t, c.route, DecideBedrock(c.j), c.name)
	}
}
