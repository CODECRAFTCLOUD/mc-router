package lobby

// Route is where a join goes.
type Route int

const (
	Today    Route = iota // today's behaviour, unchanged
	Customer              // the customer server (today's route)
	Waiting               // the waiting lobby
	Bot                   // the bot lobby
	DenyKick              // today's wake-allowlist deny kick
)

// The values of the Service annotation uniz.host/waitingLobby.
const (
	annotationOn          = "on"
	annotationMaintenance = "maintenance"
)

// JavaJoin is what the Java table reads about one login the guard let
// through or challenged. Annotation is uniz.host/waitingLobby ("on" |
// "maintenance" | ""; any other value counts as ""). Awake is the router's
// own probe dial; WakerArmed the autoScaleUp annotation; WakeAllowed the wake
// allowlist's answer for this player.
type JavaJoin struct {
	Annotation                                           string
	LobbyName, Challenge, Awake, WakerArmed, WakeAllowed bool
}

// DecideJava is the spec's Java table (§Where a join goes), first match wins.
// It picks the destination only: the router then checks the lobby conditions
// (switch, version, health, source, memory, loop, store), and a failed one
// means Today (a lobby name then routes as the server's own host, I-8). wake
// is whether the router fires today's wake.
func DecideJava(j JavaJoin) (r Route, wake bool) {
	switch {
	case j.Annotation != annotationOn && j.Annotation != annotationMaintenance:
		return Today, false
	case j.Challenge:
		return Bot, false
	case j.LobbyName: // a wake only as on the server's own host (N-2)
		return Waiting, j.WakerArmed && !j.Awake && j.WakeAllowed
	case j.Awake: // awake beats maintenance (N-m5)
		return Customer, false
	case j.Annotation == annotationMaintenance:
		return Waiting, false
	case j.WakerArmed && j.WakeAllowed:
		return Waiting, true
	case j.WakerArmed:
		return DenyKick, false
	default:
		return Today, false
	}
}

// BedrockJoin is what the Bedrock table reads about one join POST. Ready is
// the server answering now; HoldOutcome is how the wake hold ended: "" (no
// hold run), "ready", "timeout", "refused" or "cancelled".
type BedrockJoin struct {
	Annotation  string
	LobbyName   bool
	Ready       bool
	HoldOutcome string
}

// DecideBedrock is the spec's Bedrock table, first match wins: Waiting,
// Customer or Today. A hold that ended "ready" is Today: the caller answers it
// as today.
func DecideBedrock(j BedrockJoin) Route {
	switch {
	case j.Annotation != annotationOn && j.Annotation != annotationMaintenance:
		return Today
	case j.LobbyName:
		return Waiting
	case j.Ready:
		return Customer
	case j.Annotation == annotationMaintenance:
		return Waiting
	case j.HoldOutcome == "timeout":
		return Waiting
	default:
		return Today
	}
}
