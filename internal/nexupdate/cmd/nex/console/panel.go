// SPDX-License-Identifier: AGPL-3.0-only
package console

import (
	"strings"

	"github.com/rivo/tview"
)

type action struct {
	label string
	run   func()
}

// panel is a screen made of what Core reported, as text, and the actions the operator can take.
type panel struct {
	flex    *tview.Flex
	info    *tview.TextView
	list    *tview.List
	actions []action
}

func (a *App) newPanel(title string) *panel {
	p := &panel{info: tview.NewTextView().SetDynamicColors(true).SetScrollable(true), list: tview.NewList().ShowSecondaryText(false)}
	p.info.SetBorderPadding(0, 0, 1, 1)
	p.list.SetBorder(true).SetTitle(" Actions ")
	p.list.SetMainTextColor(a.pal.color(a.pal.text))
	p.list.SetSelectedStyle(a.pal.selected())
	p.flex = tview.NewFlex().SetDirection(tview.FlexRow).AddItem(p.info, 1, 0, false).AddItem(p.list, 0, 0, true).AddItem(tview.NewBox(), 0, 1, false)
	p.flex.SetBorder(true).SetTitle(" " + title + " ")
	return p
}

// setInfo shows text over exactly the rows it needs, so the actions sit right under it.
func (p *panel) setInfo(text string) {
	p.info.SetText(text)
	_, _, width, _ := p.info.GetInnerRect()
	rows := 0
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		rows++
		if width > 0 {
			rows += max(tview.TaggedStringWidth(line)-1, 0) / width
		}
	}
	p.flex.ResizeItem(p.info, rows+1, 0)
}

// setActions replaces the action list, keeping the highlighted position.
func (p *panel) setActions(actions []action) {
	at := p.list.GetCurrentItem()
	p.actions = actions
	p.list.Clear()
	for _, act := range actions {
		p.list.AddItem(act.label, "", 0, act.run)
	}
	if at >= len(actions) {
		at = len(actions) - 1
	}
	if at >= 0 {
		p.list.SetCurrentItem(at)
	}
	height := 0
	if len(actions) > 0 {
		height = len(actions) + 2
	}
	p.flex.ResizeItem(p.list, height, 0)
}

// failed shows a background read failure inside the screen instead of interrupting the operator.
func (p *panel) failed(err error) {
	p.setInfo("Could not read this from Nex Core: " + tview.Escape(err.Error()))
}
