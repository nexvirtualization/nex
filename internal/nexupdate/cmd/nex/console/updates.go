// SPDX-License-Identifier: AGPL-3.0-only
package console

import (
	"context"
	"fmt"
	"strings"

	"github.com/rivo/tview"
)

type updatesView struct {
	*panel
	status UpdateStatus
}

func (a *App) updatesScreen() *screenDef {
	a.updates.panel = a.newPanel("Updates")
	return &screenDef{title: "Updates", view: a.updates.flex, focus: a.updates.flex, refresh: a.refreshUpdates}
}

func (a *App) refreshUpdates() {
	fetch(a, a.api.Updates, func(s UpdateStatus, err error) {
		if a.readFailed(err) {
			a.updates.failed(err)
			return
		}
		a.setUpdates(s)
	})
}

func (a *App) setUpdates(s UpdateStatus) {
	a.updates.status = s
	a.updates.setInfo(renderUpdates(a.pal, s))
	a.updates.setActions(a.updateActions(s))
}

func slot(s UpdateStatus, roles ...string) *Slot {
	for _, role := range roles {
		for i := range s.Slots {
			if s.Slots[i].Role == role {
				return &s.Slots[i]
			}
		}
	}
	return nil
}

func channelName(c string) string {
	switch c {
	case "stable":
		return "Stable"
	case "dev":
		return "Development"
	}
	return c
}

// renderUpdates is the updates screen as a function of what Core reported.
func renderUpdates(p palette, s UpdateStatus) string {
	var b strings.Builder
	if cur := slot(s, "booted"); cur != nil {
		b.WriteString(p.row("Running", tview.Escape(cur.Label)))
	}
	b.WriteString(p.row("Channel", p.accentText(channelName(s.Channel))))
	b.WriteString(p.row("Status", updatePhase(p, s)))
	if s.CheckedAt != nil {
		b.WriteString(p.row("Last checked", s.CheckedAt.Local().Format("2006-01-02 15:04")))
	}
	if s.Failure != nil {
		b.WriteString("\n")
		b.WriteString(p.badText(s.Failure.Message))
		b.WriteString("\n")
	}
	return b.String()
}

func updatePhase(p palette, s UpdateStatus) string {
	staged := slot(s, "staged", "armed")
	switch {
	case s.Phase == "armed":
		return p.warnText("Restarting into the update") + " " + labelOf(staged)
	case staged != nil && s.Phase == "staged":
		return p.okText("Ready") + " - " + labelOf(staged) + " is downloaded. Reboot to start it."
	case s.Phase == "checking" || s.Phase == "downloading" || s.Phase == "writing":
		return p.warnText(s.Phase) + "..."
	case s.Available != nil:
		return p.accentText("Update available") + " - " + tview.Escape(s.Available.Label)
	}
	return p.okText("Up to date")
}

func labelOf(s *Slot) string {
	if s == nil {
		return ""
	}
	return tview.Escape(s.Label)
}

func (a *App) updateActions(s UpdateStatus) []action {
	acts := []action{{"Check for updates", a.checkUpdates}}
	staged := slot(s, "staged")
	if s.Available != nil && staged == nil && s.Phase != "downloading" && s.Phase != "writing" && s.Phase != "armed" {
		acts = append(acts, action{"Download and stage " + s.Available.Label, a.stageUpdate})
	}
	if staged != nil {
		acts = append(acts, action{"Reboot into the update", func() { a.rebootUpdate(*staged) }})
	}
	if prev := slot(s, "previous"); prev != nil {
		acts = append(acts, action{"Roll back to the previous release", func() { a.rollBack(*prev) }})
	}
	return append(acts, action{"Change channel", a.changeChannel})
}

func (a *App) checkUpdates() {
	work(a, "Check for updates", a.api.UpdateCheck, func(s UpdateStatus) { a.setUpdates(s) })
}

func (a *App) stageUpdate() {
	id := newRequestID()
	work(a, "Download and stage", func(ctx context.Context) (Operation, error) {
		return a.api.UpdateStep(ctx, "apply", UpdateAction{RequestID: id, Activate: "stage_only"})
	}, func(op Operation) {
		a.follow("Download and stage", op, a.api.UpdateOperation, updateOp, a.refreshUpdates)
	})
}

// consentLabel is the checkbox that accepts downtime for running virtual machines.
func consentLabel(running int) string {
	return fmt.Sprintf("Shut down %d running VMs first", running)
}

// withRunningVMs asks Core how many VMs are running, for the consent a reboot needs.
func (a *App) withRunningVMs(title string, then func(running int)) {
	work(a, title, a.api.VMs, func(vms []VM) {
		n := 0
		for _, vm := range vms {
			if vm.State != "shut off" { // Core counts every other state, paused or stopping, as running
				n++
			}
		}
		then(n)
	})
}

// consentFields adds the VM checkbox to a restart dialog when VMs are running; consentCheck
// refuses to go on until it is ticked, and vmPolicy is what Core is told.
func consentFields(running int) []fieldSpec {
	if running == 0 {
		return nil
	}
	return []fieldSpec{{label: consentLabel(running), check: true}}
}

func consentCheck(running int) func(values) string {
	return func(v values) string {
		if running > 0 && v[consentLabel(running)] == "" {
			return fmt.Sprintf("%d virtual machines are running. Tick the box to shut them down gracefully first, or cancel.", running)
		}
		return ""
	}
}

func vmPolicy(running int) string {
	if running > 0 {
		return "shutdown"
	}
	return "refuse"
}

func consentText(running int) string {
	if running == 0 {
		return "No virtual machines are running."
	}
	return fmt.Sprintf("%d virtual machines are running. They are shut down gracefully first, which stops them until the host is back.", running)
}

func (a *App) rebootUpdate(staged Slot) {
	a.withRunningVMs("Reboot into the update", func(running int) {
		a.open(dialogSpec{
			title:  "Reboot into the update",
			text:   fmt.Sprintf("The host reboots now into %s.\n\n%s", staged.Label, consentText(running)),
			danger: true,
			fields: consentFields(running),
			check:  consentCheck(running),
			buttons: []buttonSpec{{label: "Reboot", run: func(values) {
				id := newRequestID()
				work(a, "Reboot into the update", func(ctx context.Context) (Operation, error) {
					return a.api.UpdateStep(ctx, "activate", UpdateAction{RequestID: id, RunningVMs: vmPolicy(running), ExpectedSequence: staged.Sequence})
				}, func(Operation) {
					a.message("Rebooting", "Nex Core accepted the request. The host restarts in a few seconds.")
				})
			}}, cancelButton("Cancel")},
		})
	})
}

func (a *App) rollBack(prev Slot) {
	a.withRunningVMs("Roll back", func(running int) {
		a.open(dialogSpec{
			title:  "Roll back",
			text:   fmt.Sprintf("The host reboots now into the previous release, %s.\n\n%s", prev.Label, consentText(running)),
			danger: true,
			fields: consentFields(running),
			check:  consentCheck(running),
			buttons: []buttonSpec{{label: "Roll back", run: func(values) {
				id := newRequestID()
				work(a, "Roll back", func(ctx context.Context) (Operation, error) {
					return a.api.UpdateStep(ctx, "rollback", UpdateAction{RequestID: id, RunningVMs: vmPolicy(running)})
				}, func(Operation) {
					a.message("Rolling back", "Nex Core accepted the request. The host restarts in a few seconds.")
				})
			}}, cancelButton("Cancel")},
		})
	})
}

func (a *App) changeChannel() {
	names := []string{"Stable", "Development"}
	a.open(dialogSpec{
		title:  "Change channel",
		text:   "Stable gets tested releases. Development gets every build and may be unstable.",
		fields: []fieldSpec{{label: "Channel", options: names, value: channelName(a.updates.status.Channel)}},
		buttons: []buttonSpec{{label: "Change", run: func(v values) {
			channel := map[string]string{"Stable": "stable", "Development": "dev"}[v["Channel"]]
			set := func() {
				work(a, "Change channel", func(ctx context.Context) (struct{}, error) {
					return struct{}{}, a.api.UpdateChannel(ctx, channel, a.updates.status.BaseURL)
				}, func(struct{}) { a.refreshUpdates() })
			}
			if channel == "dev" {
				a.confirm("Development channel", "Development builds are pre-releases and can be unstable. Switch this host to the Development channel?", "Switch", false, set)
				return
			}
			set()
		}}, cancelButton("Cancel")},
	})
}
