package lobby

// Route is where a join goes.
type Route int

const (
	Today     Route = iota // today's behaviour, unchanged, for a join the guard admitted
	Customer               // the customer server (today's route)
	Waiting                // the waiting lobby
	Bot                    // the bot lobby; a failed lobby condition falls back to Challenge, never Today
	DenyKick               // today's wake-allowlist deny kick
	Challenge              // today's rejoin challenge: a join the guard challenged that no lobby takes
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
// means today's behaviour: Challenge for a Bot route, Today for a Waiting one
// (a lobby name then routes as the server's own host, I-8). A challenged join
// never comes out as Today. wake is whether the router fires today's wake.
func DecideJava(j JavaJoin) (r Route, wake bool) {
	switch {
	case j.Annotation != annotationOn && j.Annotation != annotationMaintenance:
		if j.Challenge { // today's behaviour for a challenged join is the challenge
			return Challenge, false
		}
		return Today, false
	case j.Challenge:
		return Bot, false
	case j.LobbyName: // a wake only as on the server's own host (N-2): never under maintenance
		return Waiting, j.WakerArmed && !j.Awake && j.WakeAllowed && j.Annotation != annotationMaintenance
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
