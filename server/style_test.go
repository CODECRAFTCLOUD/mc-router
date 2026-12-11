package server

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type leaf struct {
	Text  string
	Color string
	Bold  bool
}

// chatLeaves flattens a chat component into its text leaves, in order,
// with color and bold inherited from the parents.
func chatLeaves(t *testing.T, js string) []leaf {
	t.Helper()
	var root map[string]any
	require.NoError(t, json.Unmarshal([]byte(js), &root))
	var out []leaf
	var walk func(c map[string]any, parent leaf)
	walk = func(c map[string]any, parent leaf) {
		l := parent
		l.Text, _ = c["text"].(string)
		if v, ok := c["color"].(string); ok {
			l.Color = v
		}
		if v, ok := c["bold"].(bool); ok {
			l.Bold = v
		}
		if l.Text != "" {
			out = append(out, l)
		}
		extra, _ := c["extra"].([]any)
		for _, e := range extra {
			walk(e.(map[string]any), l)
		}
	}
	walk(root, leaf{})
	return out
}

// chatPlainText is the text a client shows, without formatting.
func chatPlainText(t *testing.T, js string) string {
	t.Helper()
	text, err := plainChat(js)
	require.NoError(t, err)
	return text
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

// findRun returns the contiguous leaves whose texts concatenate to text.
func findRun(t *testing.T, leaves []leaf, text string) []leaf {
	t.Helper()
	for i := range leaves {
		var b strings.Builder
		for j := i; j < len(leaves); j++ {
			b.WriteString(leaves[j].Text)
			if b.String() == text {
				return leaves[i : j+1]
			}
			if !strings.HasPrefix(text, b.String()) {
				break
			}
		}
	}
	t.Fatalf("no run of leaves spells %q", text)
	return nil
}

func assertRun(t *testing.T, run []leaf, from, to string) {
	t.Helper()
	assert.Equal(t, from, run[0].Color, "first colour")
	assert.Equal(t, to, run[len(run)-1].Color, "last colour")
	for _, l := range run {
		assert.True(t, l.Bold, "bold: %q", l.Text)
	}
}

func assertSingle(t *testing.T, run []leaf, color string, bold bool) {
	t.Helper()
	for _, l := range run {
		assert.Equal(t, color, l.Color, "colour of %q", l.Text)
		assert.Equal(t, bold, l.Bold, "bold of %q", l.Text)
	}
}

const (
	bannerText = "━━━━━ ✦ uniz.host ✦ ━━━━━\n\n"
	brandText  = "✦ uniz.host ✦"
)

func assertBanner(t *testing.T, leaves []leaf, rich bool) {
	t.Helper()
	assertSingle(t, findRun(t, leaves, "━━━━━ "), "dark_gray", false)
	assertSingle(t, findRun(t, leaves, " ━━━━━"), "dark_gray", false)
	brand := findRun(t, leaves, brandText)
	if rich {
		assertRun(t, brand, "#c96442", "#f0b45a")
	} else {
		assertSingle(t, brand, "gold", true)
	}
}

func TestKickWakeRich(t *testing.T) {
	js := kickJSON(kickWake, 767)
	assert.Equal(t, bannerText+"➜ กำลังเปิดเซิร์ฟ\njoin อีกครั้งในอีกสักครู่\nStarting up — join again in a moment", chatPlainText(t, js))
	leaves := chatLeaves(t, js)
	assertBanner(t, leaves, true)
	assertRun(t, findRun(t, leaves, "➜ กำลังเปิดเซิร์ฟ"), "#55ff55", "#55ffff")
	assertSingle(t, findRun(t, leaves, "join อีกครั้งในอีกสักครู่"), "gray", false)
	assertSingle(t, findRun(t, leaves, "Starting up — join again in a moment"), "dark_gray", false)
}

func TestKickWakeLegacy(t *testing.T) {
	js := kickJSON(kickWake, 340)
	assert.NotContains(t, js, "#")
	assert.Equal(t, bannerText+"➜ กำลังเปิดเซิร์ฟ\njoin อีกครั้งในอีกสักครู่\nStarting up — join again in a moment", chatPlainText(t, js))
	leaves := chatLeaves(t, js)
	assertBanner(t, leaves, false)
	assertSingle(t, findRun(t, leaves, "➜ กำลังเปิดเซิร์ฟ"), "green", true)
	assertSingle(t, findRun(t, leaves, "join อีกครั้งในอีกสักครู่"), "gray", false)
	assertSingle(t, findRun(t, leaves, "Starting up — join again in a moment"), "dark_gray", false)
}

func TestKickDeny(t *testing.T) {
	for _, tc := range []struct {
		name     string
		protocol int
	}{{"rich", 767}, {"legacy", 340}} {
		t.Run(tc.name, func(t *testing.T) {
			js := kickJSON(kickDeny, tc.protocol)
			if tc.protocol < 735 {
				assert.NotContains(t, js, "#")
			}
			assert.Equal(t, bannerText+"✖ คุณไม่มีสิทธิ์ปลุกเซิร์ฟนี้\nYou can't wake this server", chatPlainText(t, js))
			leaves := chatLeaves(t, js)
			assertBanner(t, leaves, tc.protocol >= 735)
			assertSingle(t, findRun(t, leaves, "✖ คุณไม่มีสิทธิ์ปลุกเซิร์ฟนี้"), "red", true)
			assertSingle(t, findRun(t, leaves, "You can't wake this server"), "dark_gray", false)
		})
	}
}

func TestKickBot(t *testing.T) {
	const want = bannerText + "⚔ เซิร์ฟนี้กำลังถูกโจมตีด้วยบอท\nรอ 5 วินาทีแล้วกด Join ใหม่ได้เลย\nUnder a bot attack — wait 5 seconds, then join again"
	t.Run("rich", func(t *testing.T) {
		js := kickJSON(kickBot, 767)
		assert.Equal(t, want, chatPlainText(t, js))
		leaves := chatLeaves(t, js)
		assertBanner(t, leaves, true)
		assertRun(t, findRun(t, leaves, "⚔ เซิร์ฟนี้กำลังถูกโจมตีด้วยบอท"), "#ffaa00", "#ff5555")
		assertSingle(t, findRun(t, leaves, "รอ 5 วินาทีแล้วกด Join ใหม่ได้เลย"), "gray", false)
		assertSingle(t, findRun(t, leaves, "Under a bot attack — wait 5 seconds, then join again"), "dark_gray", false)
	})
	t.Run("legacy", func(t *testing.T) {
		js := kickJSON(kickBot, 340)
		assert.NotContains(t, js, "#")
		assert.Equal(t, want, chatPlainText(t, js))
		leaves := chatLeaves(t, js)
		assertBanner(t, leaves, false)
		assertSingle(t, findRun(t, leaves, "⚔ เซิร์ฟนี้กำลังถูกโจมตีด้วยบอท"), "gold", true)
		assertSingle(t, findRun(t, leaves, "รอ 5 วินาทีแล้วกด Join ใหม่ได้เลย"), "gray", false)
		assertSingle(t, findRun(t, leaves, "Under a bot attack — wait 5 seconds, then join again"), "dark_gray", false)
	})
}

func TestCustomWakeMessageUntouched(t *testing.T) {
	assert.Equal(t, `{"text":"§dhi"}`, wakeMessageJSON("§dhi", 767))
	assert.Equal(t, `{"text":"§dhi"}`, wakeMessageJSON("§dhi", 340))
	assert.Equal(t, kickJSON(kickWake, 767), wakeMessageJSON("", 767), "no custom message: the styled wake kick")
	assert.Equal(t, kickJSON(kickWake, 340), wakeMessageJSON("", 340))
}

func TestGradientKeepsThaiMarks(t *testing.T) {
	parts := gradient("กำลัง", "#55ff55", "#55ffff", true)
	var joined strings.Builder
	for _, c := range parts {
		r, _ := utf8.DecodeRuneInString(c.Text)
		assert.False(t, unicode.Is(unicode.Mn, r), "component %q starts with a combining mark", c.Text)
		joined.WriteString(c.Text)
	}
	assert.Equal(t, "กำลัง", joined.String())
	assert.Len(t, parts, 4, "ก ำ ลั ง: the mark ั stays on ล")

	for _, k := range []kick{kickWake, kickBot} {
		for _, l := range chatLeaves(t, kickJSON(k, 767)) {
			r, _ := utf8.DecodeRuneInString(l.Text)
			assert.False(t, unicode.Is(unicode.Mn, r), "leaf %q starts with a combining mark", l.Text)
		}
	}
}
