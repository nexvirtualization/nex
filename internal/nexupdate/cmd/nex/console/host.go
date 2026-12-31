// SPDX-License-Identifier: AGPL-3.0-only
package console

import (
	"context"
	"errors"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// logUnits are the units Core allows logs of.
var logUnits = []string{"nex-core-local", "libvirtd", "ssh", "nex-update-reconcile", "nex-boot-check", "nex-firstboot", "kernel"}

const logLines = 200

type hostView struct {
	*panel
	ssh   SSHState
	sshOK bool
}

func (a *App) hostScreen() *screenDef {
	a.hostScr.panel = a.newPanel("Host")
	a.renderHostScreen()
	return &screenDef{title: "Host", view: a.hostScr.flex, focus: a.hostScr.flex, refresh: a.refreshHostScreen}
}

func (a *App) refreshHostScreen() {
	fetch(a, a.api.SSH, func(s SSHState, err error) {
		if a.readFailed(err) {
			a.hostScr.failed(err)
			return
		}
		a.hostScr.ssh, a.hostScr.sshOK = s, true
		a.renderHostScreen()
	})
}

func (a *App) renderHostScreen() {
	h := a.hostScr
	ssh := "unknown"
	toggle := "Turn SSH on"
	if h.sshOK {
		ssh = a.pal.warnText("off")
		toggle = "Turn SSH on"
		if h.ssh.Enabled {
			ssh = a.pal.okText("on")
			toggle = "Turn SSH off"
		}
	}
	h.setInfo(a.pal.row("Host", a.pal.accentText(a.host.Hostname)) + a.pal.row("SSH", ssh) +
		"\nRebooting or shutting down asks what to do with running virtual machines.")
	h.setActions([]action{
		{"Reboot", func() { a.powerHost("reboot", "Reboot") }},
		{"Shut down", func() { a.powerHost("poweroff", "Shut down") }},
		{"Change the root password", a.changePassword},
		{toggle, func() { a.toggleSSH(!h.ssh.Enabled) }},
		{"View logs", a.pickLog},
	})
}

func (a *App) powerHost(action, title string) {
	a.withRunningVMs(title, func(running int) {
		a.open(dialogSpec{
			title:  title + " this host",
			text:   consentText(running),
			danger: true,
			fields: consentFields(running),
			check:  consentCheck(running),
			buttons: []buttonSpec{{label: title, run: func(values) {
				a.submitHostPower(title, HostPower{RequestID: newRequestID(), Action: action, RunningVMs: vmPolicy(running)})
			}}, cancelButton("Cancel")},
		})
	})
}

func (a *App) submitHostPower(title string, request HostPower) {
	work(a, title, func(ctx context.Context) (*HostPower, error) {
		err := a.api.HostPower(ctx, request)
		var conflict *APIError
		if errors.As(err, &conflict) && conflict.Status == 409 && conflict.PendingHostPower != nil {
			return conflict.PendingHostPower, nil
		}
		return nil, err
	}, func(pending *HostPower) {
		if pending == nil {
			a.message(title, "Nex Core accepted the request. The host is going down now.")
			return
		}
		action, resume := "reboot", "Resume reboot"
		if pending.Action == "poweroff" {
			action, resume = "shut down", "Resume shutdown"
		}
		text := "Core was interrupted before it could " + action + " this host. The original request requires all VMs to be stopped."
		if pending.RunningVMs == "shutdown" {
			text = "Core was interrupted before it could " + action + " this host. The original request allows gracefully shutting down running VMs."
		}
		a.confirm(resume, text, resume, true, func() { a.submitHostPower(resume, *pending) })
	})
}

func (a *App) changePassword() {
	a.open(dialogSpec{
		title: "Change the root password",
		fields: []fieldSpec{
			{label: "Current password", mask: true},
			{label: "New password", mask: true},
			{label: "Repeat new password", mask: true},
		},
		check: func(v values) string {
			switch {
			case v["New password"] == "":
				return "Enter a new password."
			case v["New password"] != v["Repeat new password"]:
				return "The new password and its repeat do not match."
			}
			return ""
		},
		buttons: []buttonSpec{{label: "Change", run: func(v values) {
			work(a, "Change the root password", func(ctx context.Context) (struct{}, error) {
				return struct{}{}, a.api.ChangePassword(ctx, v["Current password"], v["New password"])
			}, func(struct{}) { a.message("Change the root password", "The root password is changed.") })
		}}, cancelButton("Cancel")},
	})
}

type sshResult struct {
	state   SSHState
	confirm bool
}

func (a *App) toggleSSH(enable bool) {
	if !enable && a.opt.ViaSSH {
		a.confirm("Turn SSH off", "You are connected over SSH. Turning SSH off ends this session.", "Turn SSH off", true, func() { a.setSSH(false, true) })
		return
	}
	a.setSSH(enable, false)
}

func (a *App) setSSH(enable, confirmed bool) {
	work(a, "SSH", func(ctx context.Context) (sshResult, error) {
		s, err := a.api.SetSSH(ctx, enable, a.opt.ViaSSH, confirmed)
		var e *APIError
		if errors.As(err, &e) && e.ConfirmDisconnect {
			return sshResult{confirm: true}, nil
		}
		return sshResult{state: s}, err
	}, func(r sshResult) {
		if r.confirm {
			a.confirm("Turn SSH off", "Turning SSH off ends the SSH session you are connected over.", "Turn SSH off", true, func() { a.setSSH(enable, true) })
			return
		}
		a.hostScr.ssh, a.hostScr.sshOK = r.state, true
		a.renderHostScreen()
	})
}

func (a *App) pickLog() {
	a.open(dialogSpec{
		title:  "View logs",
		text:   "Choose which part of the system to read.",
		fields: []fieldSpec{{label: "Log", options: logUnits}},
		buttons: []buttonSpec{{label: "Show", run: func(v values) {
			unit := v["Log"]
			work(a, "View logs", func(ctx context.Context) ([]string, error) {
				return a.api.Logs(ctx, unit, logLines)
			}, func(lines []string) { a.showLog(unit, lines) })
		}}, cancelButton("Cancel")},
	})
}

// showLog is a full-screen, scrollable text view that opens at the newest line.
func (a *App) showLog(unit string, lines []string) {
	text := strings.Join(lines, "\n")
	if text == "" {
		text = "No log lines."
	}
	v := tview.NewTextView().SetText(text).SetScrollable(true).SetWrap(false)
	v.SetBorder(true).SetTitle(" " + unit + " - Esc to go back, arrows to scroll ")
	v.ScrollToEnd()
	var d *dialog
	v.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if ev.Key() == tcell.KeyEscape {
			a.closeDialog(d)
			return nil
		}
		return ev
	})
	d = &dialog{}
	a.push(d, v, v)
}
