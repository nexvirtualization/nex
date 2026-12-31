// SPDX-License-Identifier: AGPL-3.0-only
package console

import (
	"fmt"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// dashState is what the dashboard shows: what Core last reported.
type dashState struct {
	host     Host
	vms      []VM
	vmsKnown bool
	now      time.Time
}

// dashCard is one titled box of the dashboard.
type dashCard struct {
	view  *tview.TextView
	lines []string
}

// dashboard is the status screen: cards in one or two columns, laid out from the room it has.
type dashboard struct {
	*tview.Box
	p     palette
	state dashState
	cards []*dashCard
}

var dashTitles = []string{"Host", "Management", "Controller", "Resources", "Virtual machines", "Health"}

func newDashboard(p palette) *dashboard {
	d := &dashboard{Box: tview.NewBox().SetBackgroundColor(p.color(p.canvas)), p: p}
	for _, title := range dashTitles {
		v := tview.NewTextView().SetDynamicColors(true).SetWrap(true)
		v.SetBorder(true).SetTitle(" " + title + " ")
		d.cards = append(d.cards, &dashCard{view: v})
	}
	return d
}

func (a *App) statusScreen() *screenDef {
	a.dash = newDashboard(a.pal)
	return &screenDef{title: "Status", view: a.dash, focus: a.dash, refresh: a.refreshVMs}
}

func (a *App) renderStatus() {
	a.dash.state = dashState{host: a.host, vms: a.vms.vms, vmsKnown: a.vms.loaded, now: a.now()}
}

// twoColumns is the narrowest content width that gets two columns of cards.
const twoColumns = 56

func (d *dashboard) Draw(screen tcell.Screen) {
	d.Box.DrawForSubclass(screen, d)
	x, y, w, h := d.GetInnerRect()
	if d.state.host.Hostname == "" && d.state.host.Version == "" {
		tview.Print(screen, "Waiting for Nex Core...", x+1, y, w-1, tview.AlignLeft, d.p.color(d.p.muted))
		return
	}
	groups := [][]int{{0, 1, 2, 3, 4, 5}}
	if w >= twoColumns {
		groups = [][]int{{0, 1, 2}, {3, 4, 5}}
	}
	colWidth := w / len(groups)
	// Read the cards at the width they get, then size the columns from what they need.
	heights := make([]int, len(d.cards))
	for gi, g := range groups {
		cw := colWidth
		if gi == len(groups)-1 {
			cw = w - gi*colWidth
		}
		lines := cardLines(d.p, d.state, cw-2)
		for _, idx := range g {
			c := d.cards[idx]
			c.lines = lines[idx]
			c.view.SetText(strings.Join(c.lines, "\n"))
			heights[idx] = 2
			for _, l := range c.lines {
				heights[idx] += max(1, (tview.TaggedStringWidth(l)+cw-3)/(cw-2))
			}
		}
	}
	tallest := 0
	for _, g := range groups {
		tallest = max(tallest, columnHeight(g, heights))
	}
	tallest = min(tallest, h)
	for gi, g := range groups {
		cx, cw := x+gi*colWidth, colWidth
		if gi == len(groups)-1 {
			cw = w - gi*colWidth
		}
		used := 0
		for k, idx := range g {
			ch := heights[idx]
			if k == len(g)-1 {
				ch += tallest - columnHeight(g, heights) // the column's last card fills it up
			}
			ch = min(ch, h-used)
			if ch < 3 {
				break
			}
			d.cards[idx].view.SetRect(cx, y+used, cw, ch)
			d.cards[idx].view.Draw(screen)
			used += ch
		}
	}
}

func columnHeight(group, heights []int) int {
	total := 0
	for _, idx := range group {
		total += heights[idx]
	}
	return total
}

// cardLines is the content of every card at inner width: the dashboard as a function of state.
func cardLines(p palette, s dashState, inner int) [][]string {
	h := s.host
	lines := make([][]string, len(dashTitles))

	lines[0] = []string{
		p.boldText(h.Hostname),
		"Nex Core " + tview.Escape(h.Version),
		p.mutedText("Up " + humanDuration(h.UptimeSeconds)),
	}

	lines[1] = []string{p.mutedText(fmt.Sprintf("%-9s", "Address")) + tview.Escape(addressText(h.Management))}
	if h.Management.Gateway != "" {
		lines[1] = append(lines[1], p.mutedText(fmt.Sprintf("%-9s", "Gateway"))+tview.Escape(h.Management.Gateway))
	}
	if len(h.Management.DNS) > 0 {
		lines[1] = append(lines[1], p.mutedText(fmt.Sprintf("%-9s", "DNS"))+tview.Escape(strings.Join(h.Management.DNS, ", ")))
	}
	if h.WebURL != "" {
		lines[1] = append(lines[1], p.mutedText(fmt.Sprintf("%-9s", "Web page"))+p.accentText(h.WebURL))
	}

	lines[2] = []string{controllerLine(p, h.Controller, s.now)}

	width := inner - 1 // a spare column keeps a full line from wrapping
	if h.CPUCount > 0 {
		lines[3] = append(lines[3], p.mutedText(fmt.Sprintf("%-9s", "CPU"))+fmt.Sprintf("%d cores", h.CPUCount))
		if h.CPUModel != "" {
			lines[3] = append(lines[3], p.mutedText(truncate(h.CPUModel, width)))
		}
	}
	type gauge struct {
		label       string
		used, total uint64
	}
	var gauges []gauge
	for _, g := range []gauge{
		{"Memory", h.MemoryTotal - min(h.MemoryAvailable, h.MemoryTotal), h.MemoryTotal},
		{"Disk", h.Disk.Total - min(h.Disk.Free, h.Disk.Total), h.Disk.Total},
	} {
		if g.total > 0 {
			gauges = append(gauges, g)
		}
	}
	// Every bar is the same width and starts in the same column. A bar is 20 cells; it gives up
	// cells, down to 10, so that the amounts fit, right-aligned after the percentage.
	const label, wantBar, minBar, percent = 9, 20, 10, 5
	longest := 0
	for _, g := range gauges {
		longest = max(longest, len(amounts(g.used, g.total)))
	}
	bar := min(wantBar, max(width-label-percent, 4))
	showAmounts := width-label-percent-1-longest >= minBar
	if showAmounts {
		bar = min(wantBar, width-label-percent-1-longest)
	}
	for _, g := range gauges {
		line := p.mutedText(fmt.Sprintf("%-*s", label, g.label)) + p.gauge(g.used, g.total, bar)
		if showAmounts {
			a := amounts(g.used, g.total)
			line += strings.Repeat(" ", width-label-bar-percent-len(a)) + p.mutedText(a)
		}
		lines[3] = append(lines[3], line)
	}

	lines[4] = vmSummary(p, s)

	for _, c := range h.Checks {
		line := p.statusMarker(c.Status) + "  " + p.boldText(c.Name)
		if c.Detail != "" {
			line += "  " + p.mutedText(c.Detail)
		}
		lines[5] = append(lines[5], line)
	}
	if len(h.Checks) == 0 {
		lines[5] = []string{p.mutedText("No checks reported.")}
	}
	return lines
}

// truncate cuts s to width cells, ending in ... when it is cut.
func truncate(s string, width int) string {
	if r := []rune(s); len(r) > width && width > 3 {
		return string(r[:width-3]) + "..."
	}
	return s
}

// amounts is "6.0/16.0 GiB": the unit is said once when both sides share it.
func amounts(used, total uint64) string {
	u, t := humanBytes(used), humanBytes(total)
	if i := strings.LastIndexByte(u, ' '); i > 0 && strings.HasSuffix(t, u[i:]) {
		u = u[:i]
	}
	return u + "/" + t
}

func vmSummary(p palette, s dashState) []string {
	if !s.vmsKnown {
		return []string{p.mutedText("Reading...")}
	}
	running, stopped, other := 0, 0, 0
	for _, vm := range s.vms {
		switch vm.State {
		case "running":
			running++
		case "shut off":
			stopped++
		default:
			other++
		}
	}
	if len(s.vms) == 0 {
		return []string{p.mutedText("No virtual machines.")}
	}
	line := p.okText(fmt.Sprint(running)) + " running   " + p.boldText(fmt.Sprint(stopped)) + " stopped"
	if other > 0 {
		line += "   " + p.warnText(fmt.Sprint(other)) + " other"
	}
	return []string{line}
}

// addressText is the management address and how it was set.
func addressText(m Management) string {
	if m.Address == "" {
		return "not known"
	}
	switch m.Mode {
	case "dhcp":
		return m.Address + " (DHCP)"
	case "static":
		return m.Address + " (static)"
	}
	return m.Address
}

// managementLine is addressText and the gateway, on one line.
func managementLine(m Management) string {
	if m.Gateway != "" && m.Address != "" {
		return addressText(m) + "  gateway " + m.Gateway
	}
	return addressText(m)
}

func controllerLine(p palette, c Controller, now time.Time) string {
	ago := ""
	if c.LastReportAt != nil {
		ago = p.mutedText("  last report " + humanDuration(int64(now.Sub(*c.LastReportAt).Seconds())) + " ago")
	}
	switch c.State {
	case "connected":
		return p.okText("+ Connected") + ago
	case "disconnected":
		return p.warnText("! Not connected") + ago
	case "not_enrolled":
		return p.mutedText("Not managed by a Controller")
	}
	return tview.Escape(c.State)
}
