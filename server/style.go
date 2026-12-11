package server

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"
)

// uniz fork: the router's own kick messages, styled like the uniz MOTDs (spec
// docs/superpowers/specs/2026-12-11-uniz-motd-style-design.md in the uniz repo).
// Each kick has a rich form with hex gradients for protocol >= 735 and a legacy
// form below it in which every gradient is one fixed named colour.

// span is one run of a kick text.
type span struct {
	text  string
	color string    // named colour, used in both forms when grad is empty
	grad  [2]string // hex from/to, rich form only; the legacy form uses color
	bold  bool
}

// kick is a uniz kick rendered once in both forms.
type kick struct{ rich, legacy string }

func newKick(spans ...span) kick {
	return kick{rich: renderKick(spans, true), legacy: renderKick(spans, false)}
}

// component is a JSON text component.
type component struct {
	Text  string      `json:"text"`
	Color string      `json:"color,omitempty"`
	Bold  bool        `json:"bold,omitempty"`
	Extra []component `json:"extra,omitempty"`
}

var newline = span{text: "\n"}

// withBanner prefixes lines with the uniz banner and an empty line.
func withBanner(lines ...span) kick {
	return newKick(append([]span{
		{text: "━━━━━ ", color: "dark_gray"},
		{text: "✦ uniz.host ✦", color: "gold", grad: [2]string{"#c96442", "#f0b45a"}, bold: true},
		{text: " ━━━━━", color: "dark_gray"},
		{text: "\n\n"},
	}, lines...)...)
}

var (
	kickWake = withBanner(
		span{text: "➜ กำลังเปิดเซิร์ฟ", color: "green", grad: [2]string{"#55ff55", "#55ffff"}, bold: true},
		newline, span{text: "join อีกครั้งในอีกสักครู่", color: "gray"},
		newline, span{text: "Starting up — join again in a moment", color: "dark_gray"},
	)
	kickDeny = withBanner(
		span{text: "✖ คุณไม่มีสิทธิ์ปลุกเซิร์ฟนี้", color: "red", bold: true},
		newline, span{text: "You can't wake this server", color: "dark_gray"},
	)
	kickBot = withBanner(
		span{text: "⚔ เซิร์ฟนี้กำลังถูกโจมตีด้วยบอท", color: "gold", grad: [2]string{"#ffaa00", "#ff5555"}, bold: true},
		newline, span{text: "รอ 5 วินาทีแล้วกด Join ใหม่ได้เลย", color: "gray"},
		newline, span{text: "Under a bot attack — wait 5 seconds, then join again", color: "dark_gray"},
	)
)

// kickJSON is k as a login-disconnect chat component for protocol.
func kickJSON(k kick, protocol int) string {
	if protocol >= minHexColorProtocol {
		return k.rich
	}
	return k.legacy
}

// renderKick renders spans as a chat component, rich with hex gradients or
// legacy with each gradient in its fixed named colour.
func renderKick(spans []span, rich bool) string {
	root := component{}
	for _, s := range spans {
		if s.grad[0] != "" && rich {
			root.Extra = append(root.Extra, gradient(s.text, s.grad[0], s.grad[1], s.bold)...)
		} else {
			root.Extra = append(root.Extra, component{Text: s.text, Color: s.color, Bold: s.bold})
		}
	}
	b, _ := json.Marshal(root)
	return string(b)
}

// gradient colours text from one hex colour to another, one component per
// grapheme cluster so a Thai combining mark stays on its base letter.
func gradient(text, from, to string, bold bool) []component {
	var clusters []string
	for _, r := range text {
		if n := len(clusters); n > 0 && unicode.Is(unicode.Mn, r) {
			clusters[n-1] += string(r)
		} else {
			clusters = append(clusters, string(r))
		}
	}
	a, b := rgb(from), rgb(to)
	out := make([]component, len(clusters))
	for i, cl := range clusters {
		t := 0.0
		if len(clusters) > 1 {
			t = float64(i) / float64(len(clusters)-1)
		}
		var c [3]int
		for j := range c {
			c[j] = int(math.Round(float64(a[j]) + float64(b[j]-a[j])*t))
		}
		out[i] = component{Text: cl, Color: fmt.Sprintf("#%02x%02x%02x", c[0], c[1], c[2]), Bold: bold}
	}
	return out
}

func rgb(hex string) [3]int {
	v, _ := strconv.ParseUint(hex[1:], 16, 32)
	return [3]int{int(v >> 16 & 0xff), int(v >> 8 & 0xff), int(v & 0xff)}
}

// plainChat concatenates the texts of a chat component and its extras.
func plainChat(js string) (string, error) {
	var root any
	if err := json.Unmarshal([]byte(js), &root); err != nil {
		return "", err
	}
	var b strings.Builder
	var walk func(c any)
	walk = func(c any) {
		m, _ := c.(map[string]any)
		text, _ := m["text"].(string)
		b.WriteString(text)
		extra, _ := m["extra"].([]any)
		for _, e := range extra {
			walk(e)
		}
	}
	walk(root)
	return b.String(), nil
}

// stripCodes removes legacy § formatting codes (§ and the rune after it).
func stripCodes(s string) string {
	var b strings.Builder
	skip := false
	for _, r := range s {
		switch {
		case skip:
			skip = false
		case r == '§':
			skip = true
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
