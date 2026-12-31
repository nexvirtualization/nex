// SPDX-License-Identifier: AGPL-3.0-only
package console

import (
	"fmt"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// palette separates terminal colours from status colours, which always have a word or marker.
// On Linux, linuxPalette maps slot 5 to navy and slot 7 to silver. Bold silver
// uses the bright platinum slot. Backgrounds cannot use bright slots, so the
// blue and silver logo stays unbolded. Other eight-colour terminals keep their
// stock colours and use black backgrounds.
type palette struct {
	canvas, card  string // the screen, header, footer and gauge track; cards, menus and dialogs
	text, muted   string // platinum body text, silver supporting text
	accent        string // mist blue: lines, titles, links and the gauge
	blue, action  string // electric blue artwork, action blue buttons and selection
	ok, warn, bad string
}

var (
	palette8 = palette{
		canvas: "black", card: "black",
		text: "silver", muted: "silver", accent: "teal",
		blue: "navy", action: "navy",
		ok: "green", warn: "olive", bad: "maroon",
	}
	paletteLinux = palette{
		canvas: "black", card: "purple",
		text: "silver", muted: "silver", accent: "teal",
		blue: "navy", action: "navy",
		ok: "green", warn: "olive", bad: "maroon",
	}
	// A 256-colour terminal shows the nearest of its fixed colours. None of these may land on
	// the first 16, which every terminal theme redefines (a black canvas showed up grey); that
	// is also why the logo's n is platinum rather than white.
	paletteRGB = palette{
		canvas: "#141c2b", card: "#202b3b",
		text: "#e5e8f3", muted: "#aab5c8", accent: "#7ba7d9",
		blue: "#3478ff", action: "#2456d9",
		ok: "#7fd8a4", warn: "#f2c067", bad: "#f1a8a2",
	}
)

// paletteFor picks the palette for a terminal of colors colours; linux says linuxPalette was
// loaded into it.
func paletteFor(colors int, linux bool) palette {
	switch {
	case colors >= 256:
		return paletteRGB
	case linux:
		return paletteLinux
	}
	return palette8
}

// linuxPalette is the escape sequence that loads paletteRGB into the Linux console's 16 colour
// slots in paletteLinux's order. Slots 8-15 are what bold text shows: the same colours, except
// that bold silver is platinum. "\x1b]R" puts the default back.
func linuxPalette() string {
	p := paletteRGB
	normal := []string{p.canvas, p.bad, p.ok, p.warn, p.action, p.card, p.accent, p.muted}
	slots := append(append(normal, normal[:7]...), p.text)
	var b strings.Builder
	for i, hex := range slots {
		fmt.Fprintf(&b, "\x1b]P%X%s", i, hex[1:])
	}
	return b.String()
}

func (p palette) color(name string) tcell.Color { return tcell.GetColor(name) }

// apply sets the tview theme: navy cards, mist blue lines and titles, platinum text.
func (p palette) apply() {
	tview.Styles.PrimitiveBackgroundColor = p.color(p.card)
	tview.Styles.ContrastBackgroundColor = p.color(p.action)
	tview.Styles.MoreContrastBackgroundColor = p.color(p.action)
	tview.Styles.BorderColor = p.color(p.accent)
	tview.Styles.TitleColor = p.color(p.accent)
	tview.Styles.GraphicsColor = p.color(p.accent)
	tview.Styles.PrimaryTextColor = p.color(p.text)
	tview.Styles.SecondaryTextColor = p.color(p.accent)
	tview.Styles.TertiaryTextColor = p.color(p.muted)
	tview.Styles.InverseTextColor = p.color(p.text)
	tview.Styles.ContrastSecondaryTextColor = p.color(p.text)
}

// selected is the style of the highlighted row of a menu, list or table.
func (p palette) selected() tcell.Style {
	return tcell.StyleDefault.Background(p.color(p.action)).Foreground(p.color(p.text)).Bold(true)
}

func tag(fg, bg string) string { return "[" + fg + ":" + bg + "]" }

func paint(color, s string) string { return "[" + color + "::b]" + tview.Escape(s) + "[-::-]" }

func (p palette) accentText(s string) string { return paint(p.accent, s) }
func (p palette) okText(s string) string     { return paint(p.ok, s) }
func (p palette) warnText(s string) string   { return paint(p.warn, s) }
func (p palette) badText(s string) string    { return paint(p.bad, s) }
func (p palette) boldText(s string) string   { return paint(p.text, s) }
func (p palette) mutedText(s string) string  { return "[" + p.muted + "]" + tview.Escape(s) + "[-]" }

// button is text on an action blue band: the prompt to press Enter.
func (p palette) button(s string) string {
	return "[" + p.text + ":" + p.action + ":b]" + tview.Escape(s) + "[-:-:-]"
}

// row is one "label  value" line of a screen.
func (p palette) row(label, value string) string {
	return p.mutedText(fmt.Sprintf("%-13s", label)) + value + "\n"
}

// keycap is a key and what it does, in the key-hint bar: the key on a card-coloured cap.
func (p palette) keycap(key, does string) string {
	return "[" + p.text + ":" + p.card + ":b] " + tview.Escape(key) + " [-:-:-] " + p.mutedText(does) + "  "
}

// statusMarker is a CP437-safe sign and a word for a health word, so colour is never the only cue.
func (p palette) statusMarker(word string) string {
	switch strings.ToLower(word) {
	case "ok", "pass", "passed", "healthy":
		return p.okText("+ ok")
	case "warn", "warning", "degraded":
		return p.warnText("! warning")
	}
	return p.badText("x " + word)
}

// status colours a state word by meaning.
func (p palette) status(word string) string {
	switch strings.ToLower(word) {
	case "ok", "pass", "passed", "healthy", "running", "connected", "active", "succeeded", "confirmed", "online":
		return p.okText(word)
	case "warn", "warning", "degraded", "disconnected", "staged", "applied", "armed", "paused", "not_enrolled":
		return p.warnText(word)
	case "fail", "failed", "error", "critical", "crashed", "rolled-back", "needs_attention", "unreachable":
		return p.badText(word)
	}
	return tview.Escape(word)
}

// artColor is the colour of a class letter of the generated logo art on background bg.
func (p palette) artColor(class byte, bg string) string {
	switch class {
	case 'E':
		return p.blue
	case 'M':
		return p.accent
	case 'W', 'P':
		return p.text
	}
	return bg
}

// artLines draws half-block art as tagged lines on background bg.
func (p palette) artLines(rows []artRow, bg string) []string {
	lines := make([]string, len(rows))
	for i, r := range rows {
		glyphs := []rune(r.glyphs)
		var b strings.Builder
		last := ""
		for x, g := range glyphs {
			t := tag(p.artColor(r.fg[x], bg), p.artColor(r.bg[x], bg))
			if t != last {
				b.WriteString(t)
				last = t
			}
			b.WriteRune(g)
		}
		lines[i] = b.String() + "[-:-:-]"
	}
	return lines
}

// lockup is the symbol, the nex wordmark and Core, drawn on background bg.
func (p palette) lockup(bg string) []string { return p.artLines(lockupArt, bg) }

// gauge draws a usage bar width cells wide with its percentage: mist blue, yellow from 75% and
// red from 90%, on a track of the screen colour.
func (p palette) gauge(used, total uint64, width int) string {
	frac := 0.0
	if total > 0 {
		frac = min(float64(used)/float64(total), 1)
	}
	n := int(frac*float64(width) + 0.5)
	color := p.accent
	switch {
	case frac >= 0.9:
		color = p.bad
	case frac >= 0.75:
		color = p.warn
	}
	free := "[:" + p.canvas + "]" + strings.Repeat(" ", width-n) + "[-:-]"
	return "[" + color + "]" + strings.Repeat("█", n) + "[-]" + free + fmt.Sprintf(" [%s::b]%3d%%[-::-]", color, int(frac*100+0.5))
}

func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func humanDuration(seconds int64) string {
	d := time.Duration(seconds) * time.Second
	switch {
	case d >= 24*time.Hour:
		return fmt.Sprintf("%dd %dh", d/(24*time.Hour), d%(24*time.Hour)/time.Hour)
	case d >= time.Hour:
		return fmt.Sprintf("%dh %dm", d/time.Hour, d%time.Hour/time.Minute)
	}
	return fmt.Sprintf("%dm", d/time.Minute)
}

func clock(seconds int) string { return fmt.Sprintf("%d:%02d", seconds/60, seconds%60) }
