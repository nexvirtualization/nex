// SPDX-License-Identifier: AGPL-3.0-only
package console

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestLogoArtIsWellFormed(t *testing.T) {
	for name, c := range map[string]struct {
		art        []artRow
		cols, rows int
	}{
		"lockup": {lockupArt, 68, 8},
	} {
		if len(c.art) != c.rows {
			t.Fatalf("%s has %d rows, want %d", name, len(c.art), c.rows)
		}
		for i, r := range c.art {
			glyphs := []rune(r.glyphs)
			if len(glyphs) != c.cols || len(r.fg) != c.cols || len(r.bg) != c.cols {
				t.Fatalf("%s row %d is %d/%d/%d cells wide, want %d", name, i, len(glyphs), len(r.fg), len(r.bg), c.cols)
			}
			for x, g := range glyphs {
				if !strings.ContainsRune(" ▀▄█", g) || !strings.ContainsRune(".EMWP", rune(r.fg[x])) || !strings.ContainsRune(".EMWP", rune(r.bg[x])) {
					t.Fatalf("%s row %d cell %d: %q %c %c is outside the console font and the brand palette", name, i, x, g, r.fg[x], r.bg[x])
				}
				if g == ' ' && (r.fg[x] != '.' || r.bg[x] != '.') || g == '█' && r.bg[x] != '.' {
					t.Fatalf("%s row %d cell %d: %q does not match its colours", name, i, x, g)
				}
			}
		}
	}
}

// artColours lists the colours a tagged art line asks for.
func artColours(t *testing.T, lines []string) map[string]bool {
	t.Helper()
	seen := map[string]bool{}
	for _, l := range lines {
		for _, part := range strings.Split(l, "[")[1:] {
			tagText, _, _ := strings.Cut(part, "]")
			for _, c := range strings.Split(tagText, ":")[:min(2, strings.Count(tagText, ":")+1)] {
				if c != "" && c != "-" {
					seen[c] = true
				}
			}
		}
	}
	return seen
}

func TestArtUsesOnlyBrandColours(t *testing.T) {
	for _, c := range []struct {
		p    palette
		want []string
	}{
		{paletteRGB, []string{"#3478ff", "#7ba7d9", "#e5e8f3", "#202b3b"}},
		{palette8, []string{"navy", "teal", "silver", "black"}},
		{paletteLinux, []string{"navy", "teal", "silver", "purple"}},
	} {
		allowed := map[string]bool{}
		for _, w := range c.want {
			allowed[w] = true
		}
		for _, lines := range [][]string{c.p.lockup(c.p.card)} {
			seen := artColours(t, lines)
			for colour := range seen {
				if !allowed[colour] {
					t.Fatalf("art asks for %q, which is not one of %v", colour, c.want)
				}
			}
			if len(seen) < 3 {
				t.Fatalf("art uses %v: the hexagon, ring and n should each have a colour", seen)
			}
		}
	}
}

func (p palette) names() []string {
	return []string{p.canvas, p.card, p.text, p.muted, p.accent, p.blue, p.action, p.ok, p.warn, p.bad}
}

func TestPaletteChoiceAndNames(t *testing.T) {
	if paletteFor(8, false) != palette8 || paletteFor(8, true) != paletteLinux || paletteFor(256, false) != paletteRGB || paletteFor(1<<24, true) != paletteRGB {
		t.Fatal("palette choice")
	}
	for _, p := range []palette{palette8, paletteLinux, paletteRGB} {
		for _, name := range p.names() {
			if tcell.GetColor(name) == tcell.ColorDefault {
				t.Fatalf("colour %q does not resolve", name)
			}
		}
	}
	eight := map[tcell.Color]bool{}
	for _, c := range []tcell.Color{tcell.ColorDefault, tcell.ColorBlack, tcell.ColorMaroon, tcell.ColorGreen, tcell.ColorOlive, tcell.ColorNavy, tcell.ColorPurple, tcell.ColorTeal, tcell.ColorSilver} {
		eight[c] = true
	}
	for _, name := range append(palette8.names(), paletteLinux.names()...) {
		if !eight[tcell.GetColor(name)] {
			t.Fatalf("%q is not one of the 8 console colours", name)
		}
	}
	// A 256-colour terminal draws the nearest fixed colour; the first 16 are the terminal theme's.
	fixed := make([]tcell.Color, 256)
	for i := range fixed {
		fixed[i] = tcell.PaletteColor(i)
	}
	for _, name := range paletteRGB.names() {
		if c := tcell.FindColor(tcell.GetColor(name), fixed); c < tcell.PaletteColor(16) {
			t.Fatalf("%s is drawn as theme colour %d on a 256-colour terminal", name, c-tcell.ColorValid)
		}
	}
	if a, b := tcell.FindColor(tcell.GetColor(paletteRGB.canvas), fixed), tcell.FindColor(tcell.GetColor(paletteRGB.card), fixed); a == b {
		t.Fatalf("cards and the screen are both colour %d on a 256-colour terminal", a-tcell.ColorValid)
	}
}

// The Linux console shows each name paletteLinux uses in the colour its role has in paletteRGB,
// bold or not; only bold silver is brighter, as platinum.
func TestLinuxPaletteFillsTheSlotsPaletteLinuxNames(t *testing.T) {
	slots := map[int]string{}
	for _, s := range strings.Split(linuxPalette(), "\x1b]P")[1:] {
		if len(s) != 7 {
			t.Fatalf("slot entry %q", s)
		}
		var i int
		fmt.Sscanf(s[:1], "%X", &i)
		slots[i] = "#" + s[1:]
	}
	if len(slots) != 16 {
		t.Fatalf("%d slots loaded, want 16", len(slots))
	}
	slot := func(name string) int { return int(tcell.GetColor(name) - tcell.ColorBlack) }
	pl, rgb := paletteLinux, paletteRGB
	for _, c := range []struct{ name, want string }{
		{pl.canvas, rgb.canvas}, {pl.card, rgb.card}, {pl.muted, rgb.muted}, {pl.accent, rgb.accent},
		{pl.action, rgb.action}, {pl.ok, rgb.ok}, {pl.warn, rgb.warn}, {pl.bad, rgb.bad},
	} {
		bold := c.want
		if c.name == pl.text {
			bold = rgb.text
		}
		if i := slot(c.name); slots[i] != c.want || slots[i+8] != bold {
			t.Fatalf("%s is %s and %s in bold, want %s and %s", c.name, slots[i], slots[i+8], c.want, bold)
		}
	}
}

// allColours returns every foreground and background on the simulated screen.
func (h *harness) allColours() map[tcell.Color]bool {
	seen := map[tcell.Color]bool{}
	h.read(func(cells []tcell.SimCell, _ int) {
		for _, c := range cells {
			fg, bg, _ := c.Style.Decompose()
			seen[fg], seen[bg] = true, true
		}
	})
	return seen
}

func TestEightColourConsoleDrawsOnlyEightColours(t *testing.T) {
	eight := map[tcell.Color]bool{}
	for _, c := range []tcell.Color{tcell.ColorDefault, tcell.ColorBlack, tcell.ColorMaroon, tcell.ColorGreen, tcell.ColorOlive, tcell.ColorNavy, tcell.ColorPurple, tcell.ColorTeal, tcell.ColorSilver} {
		eight[c] = true
	}
	check := func(h *harness, what string) {
		t.Helper()
		for c := range h.allColours() {
			if !eight[c] {
				t.Fatalf("%s uses colour %v outside the 8 console colours:\n%s", what, c, h.text())
			}
		}
	}
	f := vmFake()
	h := start(t, f, func(o *Options) { o.TTY1 = true; o.Colors = 8; o.LinuxPalette = true })
	h.waitFor("Press Enter to unlock")
	check(h, "the lock screen")
	h.enter()
	h.waitFor("Enter the root password")
	check(h, "the unlock dialog")
	h.typeText("pw")
	h.enter()
	h.waitFor("Health")
	h.waitFor("2 running")
	check(h, "the dashboard")
	for _, sc := range []struct {
		n    int
		want string
	}{
		{2, "webserver"},
		{3, "Join a cluster"},
		{4, "Check for updates"},
		{5, "Change management address"},
		{6, "Change the root password"},
	} {
		h.screenNumber(sc.n)
		h.waitFor(sc.want)
		check(h, "screen "+string(rune('0'+sc.n)))
	}
}

func TestGaugeColoursFollowTheThresholds(t *testing.T) {
	p := paletteRGB
	for _, c := range []struct {
		used   uint64
		colour string
		pct    string
	}{{37, p.accent, " 37%"}, {80, p.warn, " 80%"}, {95, p.bad, " 95%"}} {
		g := p.gauge(c.used, 100, 10)
		if !strings.Contains(g, "["+c.colour+"]█") || !strings.Contains(g, c.pct) {
			t.Fatalf("gauge at %d%%: %q", c.used, g)
		}
	}
}

func TestHealthShowsWordsAsWellAsColour(t *testing.T) {
	st := dashState{host: newFake().host, now: time.Now()}
	st.host.Checks = []Check{{Name: "storage", Status: "ok"}, {Name: "clock", Status: "warning", Detail: "drifting"}, {Name: "network", Status: "failed", Detail: "no link"}}
	got := strings.Join(cardLines(paletteRGB, st, 40)[5], "\n")
	for _, want := range []string{"+ ok", "! warning", "x failed", "no link"} {
		if !strings.Contains(got, want) {
			t.Fatalf("health card lacks %q:\n%s", want, got)
		}
	}
}

func TestDashboardLaysCardsOutFromTheRoom(t *testing.T) {
	f := vmFake()
	// Two columns when the content is wide enough: Host and Resources share a row.
	h := start(t, f, nil)
	h.waitFor("Resources")
	if !strings.Contains(h.text(), "Host ─") || !lineHasAll(h.text(), "Host", "Resources") {
		t.Fatalf("wide screen: Host and Resources should sit side by side:\n%s", h.text())
	}
	// One column on a narrow one.
	h.sim.SetSize(70, 40)
	h.eventually(func() bool {
		return !lineHasAll(h.text(), "Host", "Resources") && strings.Contains(h.text(), "Resources")
	}, "one column of cards")
}

func lineHasAll(text string, parts ...string) bool {
	for _, line := range strings.Split(text, "\n") {
		ok := true
		for _, p := range parts {
			ok = ok && strings.Contains(line, p)
		}
		if ok {
			return true
		}
	}
	return false
}

func TestHeaderIsOneRowOfText(t *testing.T) {
	h := start(t, newFake(), nil)
	h.waitFor("nex │ Core  ·  lab1  ·  0.4.1")
	lines := strings.Split(h.text(), "\n")
	if !strings.Contains(lines[0], "nex │ Core") || strings.ContainsAny(lines[1], "▀▄█") || !strings.ContainsAny(lines[1], "┌╔") {
		t.Fatalf("the header should be one text row over the menu:\n%s", h.text())
	}
}

func TestMenuStartsOnItsFirstRow(t *testing.T) {
	h := start(t, newFake(), nil)
	h.waitFor("1  Status")
	lines := strings.Split(h.text(), "\n")
	for i, l := range lines {
		if strings.Contains(l, "1  Status") {
			if !strings.ContainsAny(lines[i-1], "┌╔") {
				t.Fatalf("a blank row sits above the first menu item:\n%s", h.text())
			}
			return
		}
	}
}

// plain strips colour tags from a card line.
func plain(s string) string { return regexp.MustCompile(`\[[^\]]*\]`).ReplaceAllString(s, "") }

func TestResourceGaugesAreOneRowAndAligned(t *testing.T) {
	st := dashState{host: newFake().host, now: time.Now()}
	for _, p := range []palette{paletteRGB, palette8} {
		lines := cardLines(p, st, 60)[3]
		if len(lines) != 4 {
			t.Fatalf("resources card has %d lines, want CPU, model and the memory and storage gauges: %q", len(lines), lines)
		}
		if !strings.Contains(plain(lines[0]), "CPU") || !strings.Contains(plain(lines[0]), "8 cores") || strings.Contains(plain(lines[0]), "Example") {
			t.Fatalf("CPU line %q should give the cores and leave the model to the next line", plain(lines[0]))
		}
		if !strings.Contains(plain(lines[1]), "Example CPU") {
			t.Fatalf("model line %q", plain(lines[1]))
		}
		var firstBar int
		for i, l := range lines[2:] {
			text := plain(l)
			bar := strings.IndexRune(text, '█')
			if !strings.Contains(l, "[:"+p.canvas+"]") {
				t.Fatalf("gauge %d has no track: %q", i, l)
			}
			if i == 0 {
				firstBar = bar
			}
			if bar != firstBar || bar != 9 || strings.Contains(text, "░") || len([]rune(text)) > 59 {
				t.Fatalf("gauge %d does not line up (bar at %d, want %d) or overflows: %q", i, bar, firstBar, text)
			}
		}
	}
	// A narrow card cuts the model to its width.
	narrow := plain(cardLines(paletteRGB, st, 9)[3][1])
	if !strings.HasSuffix(narrow, "...") || len([]rune(narrow)) > 8 {
		t.Fatalf("model %q is not cut to the card", narrow)
	}
}

func TestManagementCardLabelsTheAddress(t *testing.T) {
	st := dashState{host: newFake().host, now: time.Now()}
	if first := plain(cardLines(paletteRGB, st, 40)[1][0]); !strings.HasPrefix(first, "Address") || !strings.Contains(first, "192.0.2.10/24 (DHCP)") {
		t.Fatalf("first management line %q", first)
	}
	st.host.Management = Management{}
	if first := plain(cardLines(paletteRGB, st, 40)[1][0]); !strings.HasPrefix(first, "Address") || !strings.Contains(first, "not known") {
		t.Fatalf("first management line %q", first)
	}
}

func TestLockScreenIsOneCentredCard(t *testing.T) {
	h := start(t, newFake(), func(o *Options) { o.TTY1 = true })
	h.waitFor("Press Enter to unlock")
	h.waitFor("Manage this host at")
	lines := strings.Split(h.text(), "\n")
	top, bottom, left, right := -1, -1, 0, 0
	for i, l := range lines {
		r := []rune(l)
		for x, c := range r {
			if strings.ContainsRune("┌╔", c) && top < 0 {
				top, left = i, x
			}
			if strings.ContainsRune("┐╗", c) && i == top {
				right = x
			}
			if strings.ContainsRune("└╚", c) && top >= 0 && bottom < 0 {
				bottom = i
			}
		}
	}
	if top < 0 || bottom < 0 || right <= left {
		t.Fatalf("no card on the lock screen:\n%s", h.text())
	}
	centre := float64(left+right) / 2
	for i, l := range lines {
		r := []rune(l)
		inside := i >= top && i <= bottom
		for x, c := range r {
			if c != ' ' && i > 0 && i < len(lines)-2 && (!inside || x < left || x > right) {
				t.Fatalf("%q at row %d column %d is outside the card:\n%s", c, i, x, h.text())
			}
		}
		for _, want := range []string{"lab1", "Nex Core 0.4.1", "Manage this host at https://192.0.2.10:9443", "+ Connected", "Press Enter to unlock", "│  Core"} {
			if x := strings.Index(l, want); x >= 0 {
				mid := float64(len([]rune(l[:x]))) + float64(len([]rune(want)))/2
				if want != "│  Core" && (mid < centre-1.5 || mid > centre+1.5) {
					t.Fatalf("%q is centred on %.1f, the card on %.1f:\n%s", want, mid, centre, h.text())
				}
			}
		}
	}
}

func TestKeyHintsAreKeycaps(t *testing.T) {
	h := start(t, newFake(), nil)
	h.waitFor("Select")
	p := h.app.pal
	if bg := h.bgAt("Enter"); bg != p.color(p.card) {
		t.Fatalf("a key is drawn on %v, want the keycap colour %v", bg, p.color(p.card))
	}
	for _, want := range []string{"Move", "Select", "Back", "Screens", "Quit"} {
		h.waitFor(want)
	}
}

func TestGaugesKeepTheirAmountsOnAnyCardWidth(t *testing.T) {
	st := dashState{host: newFake().host, now: time.Now()}
	for _, inner := range []int{30, 36, 41, 45, 60} {
		lines := cardLines(paletteRGB, st, inner)[3]
		bars := map[int]bool{}
		for _, l := range lines[2:] {
			text := plain(l)
			if len([]rune(text)) > inner-1 {
				t.Fatalf("at width %d the gauge line %q wraps", inner, text)
			}
			column, _, _ := strings.Cut(text, "%")
			bars[len([]rune(column))] = true // every bar is as wide, so the percentages line up
		}
		if len(bars) != 1 {
			t.Fatalf("at width %d the bars differ: %q", inner, lines)
		}
		if inner >= 41 && !strings.Contains(plain(lines[2]), "GiB") {
			t.Fatalf("at width %d the amounts are missing: %q", inner, plain(lines[2]))
		}
	}
}
