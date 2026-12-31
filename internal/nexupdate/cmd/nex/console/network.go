// SPDX-License-Identifier: AGPL-3.0-only
package console

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/rivo/tview"
)

type networkView struct {
	*panel
	status NetStatus
	at     time.Time // when status was read: the countdown counts from it
	notice *dialog   // the "confirm it" dialog after an apply
}

func (a *App) networkScreen() *screenDef {
	a.network.panel = a.newPanel("Network")
	a.setNetwork(NetStatus{})
	return &screenDef{title: "Network", view: a.network.flex, focus: a.network.flex, refresh: a.refreshNetwork, tick: a.renderNetwork}
}

func (a *App) refreshNetwork() {
	fetch(a, a.api.NetworkStatus, func(s NetStatus, err error) {
		if a.readFailed(err) {
			a.network.failed(err)
			return
		}
		a.setNetwork(s)
	})
}

func (a *App) setNetwork(s NetStatus) {
	a.network.status, a.network.at = s, a.now()
	a.renderNetwork()
	a.network.setActions(a.networkActions(s))
}

// secondsLeft is the rollback countdown of an applied change.
func secondsLeft(s NetStatus, at, now time.Time) int {
	return max(s.SecondsRemaining-int(now.Sub(at).Seconds()), 0)
}

// renderNetwork repaints the text and the countdown, which change every second.
func (a *App) renderNetwork() {
	n := &a.network
	remaining := secondsLeft(n.status, n.at, a.now())
	n.setInfo(renderNetworkInfo(a.pal, a.host, n.status, remaining))
	if n.notice != nil && !n.notice.closed {
		if n.status.Stage != "applied" {
			a.closeDialog(n.notice)
		} else {
			n.notice.text.SetText(appliedText(remaining))
		}
	}
}

// renderNetworkInfo is the network screen as a function of what Core reported.
func renderNetworkInfo(p palette, h Host, s NetStatus, remaining int) string {
	var b strings.Builder
	b.WriteString(p.row("Hostname", p.accentText(h.Hostname)))
	b.WriteString(p.row("Address", tview.Escape(managementLine(h.Management))))
	dns := h.Management.DNS
	if s.Current != nil && len(s.Current.DNS) > 0 {
		dns = s.Current.DNS
	}
	b.WriteString(p.row("DNS", tview.Escape(firstOf(strings.Join(dns, ", "), "none"))))
	switch s.Stage {
	case "staged":
		fmt.Fprintf(&b, "\n%s\n%s\n", p.warnText("A change is staged and not applied yet."), describeSpec(s.Spec))
	case "applied":
		fmt.Fprintf(&b, "\n%s\n%s\n", p.warnText("A change was applied and is waiting for confirmation."), describeSpec(s.Spec))
		fmt.Fprintf(&b, "\nRolls back by itself in %s unless it is confirmed.\n%s\n", p.warnText(clock(remaining)), confirmAdvice)
	case "rolled-back":
		fmt.Fprintf(&b, "\n%s\n", p.badText("The last change was not confirmed and was rolled back."))
		if s.LastError != "" {
			fmt.Fprintf(&b, "%s\n", tview.Escape(s.LastError))
		}
	}
	return b.String()
}

const confirmAdvice = "Confirm it from another machine: log in over SSH to the new address from that machine, then choose Confirm the change here. A session from this host itself does not count."

func appliedText(remaining int) string {
	return fmt.Sprintf("The change is applied. It rolls back by itself in %s unless it is confirmed.\n\n%s", clock(remaining), confirmAdvice)
}

func describeSpec(s *NetSpec) string {
	nic := managementNIC(s)
	if nic == nil {
		return ""
	}
	text := "  DHCP"
	if nic.Mode != "dhcp" {
		text = fmt.Sprintf("  Static %s  gateway %s", tview.Escape(nic.Address), tview.Escape(nic.Gateway))
	}
	text += " on " + tview.Escape(nic.Name)
	if nic.IPv6Address != "" {
		text += "  IPv6 " + tview.Escape(nic.IPv6Address)
	}
	return text
}

func managementNIC(s *NetSpec) *NICSpec {
	if s == nil {
		return nil
	}
	for i := range s.Interfaces {
		if s.Interfaces[i].Management {
			return &s.Interfaces[i]
		}
	}
	return nil
}

func (a *App) networkActions(s NetStatus) []action {
	acts := []action{{"Change hostname", a.changeHostname}, {"Change management address", a.changeAddress}}
	switch s.Stage {
	case "staged":
		acts = append(acts, action{"Apply the staged change", func() { a.applyStaged(s) }},
			action{"Cancel the staged change", func() { a.cancelNetwork(s.OperationID) }})
	case "applied":
		acts = append(acts, action{"Confirm the change", func() { a.confirmNetwork(s.OperationID) }},
			action{"Cancel and roll back", func() { a.cancelNetwork(s.OperationID) }})
	}
	return acts
}

func (a *App) changeHostname() {
	a.open(dialogSpec{
		title:  "Change hostname",
		text:   "Lower-case letters, digits and hyphens. A host that shares a cluster with other hosts cannot be renamed; eject it first.",
		fields: []fieldSpec{{label: "Hostname", value: a.host.Hostname}},
		buttons: []buttonSpec{{label: "Change", run: func(v values) {
			name := strings.TrimSpace(v["Hostname"])
			work(a, "Change hostname", func(ctx context.Context) (struct{}, error) {
				return struct{}{}, a.api.SetHostname(ctx, name)
			}, func(struct{}) {
				a.message("Change hostname", "The hostname is now "+name+".")
				a.refresh()
			})
		}}, cancelButton("Cancel")},
	})
}

func (a *App) changeAddress() {
	mode, address, gateway := a.host.Management.Mode, a.host.Management.Address, a.host.Management.Gateway
	dns := a.host.Management.DNS
	card := ""
	if nic := managementNIC(a.network.status.Current); nic != nil {
		mode, address, gateway, card = nic.Mode, nic.Address, nic.Gateway, nic.Name
		dns = a.network.status.Current.DNS
	}
	// Each card is offered by name, hardware address and link state, so a renamed card can be told
	// apart. When the configured card is not among them (a bond, or a card that is gone), the first
	// choice keeps it, so management never moves unless the operator picks a card.
	cards := map[string]string{}
	var options []string
	initial := ""
	for _, nic := range a.network.status.NICs {
		label := fmt.Sprintf("%s  %s  %s", nic.Name, nic.MAC, firstOf(nic.State, "unknown"))
		cards[label] = nic.Name
		options = append(options, label)
		if nic.Name == card {
			initial = label
		}
	}
	var fields []fieldSpec
	if len(options) > 0 {
		if initial == "" {
			initial = "Keep " + firstOf(card, "the current interface")
			options = append([]string{initial}, options...)
		}
		fields = append(fields, fieldSpec{label: "Interface", options: options, value: initial})
	}
	modes := []string{"DHCP", "Static"}
	a.open(dialogSpec{
		title:  "Change management address",
		text:   "Core keeps the old address until the new one is confirmed, and goes back to it by itself if it is not. Static needs the address as 192.0.2.10/24. Choosing another interface moves management to that card.",
		danger: true,
		fields: append(fields,
			fieldSpec{label: "Mode", options: modes, value: map[string]string{"static": "Static"}[mode]},
			fieldSpec{label: "Address", value: address},
			fieldSpec{label: "Gateway", value: gateway},
			fieldSpec{label: "DNS servers", value: strings.Join(dns, ", ")},
		),
		check: func(v values) string {
			if v["Mode"] == "Static" && (!strings.Contains(v["Address"], "/") || strings.TrimSpace(v["Gateway"]) == "") {
				return "A static address needs the address with its prefix length (192.0.2.10/24) and a gateway."
			}
			return ""
		},
		buttons: []buttonSpec{{label: "Review", run: func(v values) { a.stageNetwork(v, cards[v["Interface"]]) }}, cancelButton("Cancel")},
	})
}

func (a *App) stageNetwork(v values, card string) {
	change := &NetChange{Interface: card, Mode: "dhcp", DNS: splitList(v["DNS servers"])}
	if v["Mode"] == "Static" {
		change.Mode, change.Address, change.Gateway = "static", strings.TrimSpace(v["Address"]), strings.TrimSpace(v["Gateway"])
	}
	id := newRequestID()
	work(a, "Change management address", func(ctx context.Context) (NetStatus, error) {
		return a.api.NetworkStep(ctx, NetRequest{RequestID: id, Action: "stage", Spec: change})
	}, func(s NetStatus) {
		a.setNetwork(s)
		what := "DHCP"
		if change.Mode == "static" {
			what = "static address " + change.Address + " with gateway " + change.Gateway
		}
		if card != "" {
			what += " on " + card
		}
		a.confirmApply(id, what, s)
	})
}

// confirmApply asks for the go-ahead to apply a staged change, which can cut this console off.
func (a *App) confirmApply(id, what string, s NetStatus) {
	window := firstOf(clockIf(s.WindowSeconds), "10:00")
	a.open(dialogSpec{
		title:  "Apply the change?",
		text:   fmt.Sprintf("This host will use %s.\n\nYou have %s after applying to confirm it. If you do not, the host goes back to its old address by itself. This console may lose its connection when the address changes.", what, window),
		danger: true,
		buttons: []buttonSpec{
			{label: "Apply now", run: func(values) { a.applyNetwork(id) }},
			{label: "Keep it staged", cancel: true},
			{label: "Cancel the change", run: func(values) { a.cancelNetwork(id) }},
		},
	})
}

func (a *App) applyStaged(s NetStatus) {
	what := "its staged settings"
	if d := strings.TrimSpace(describeSpec(s.Spec)); d != "" {
		what = d
	}
	a.confirmApply(s.OperationID, what, s)
}

func clockIf(seconds int) string {
	if seconds <= 0 {
		return ""
	}
	return clock(seconds)
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		out = append(out, f)
	}
	return out
}

func (a *App) applyNetwork(id string) {
	work(a, "Apply the change", func(ctx context.Context) (NetStatus, error) {
		return a.api.NetworkStep(ctx, NetRequest{RequestID: id, Action: "apply", ChangeID: id, Confirmation: a.host.Hostname})
	}, func(s NetStatus) {
		a.setNetwork(s)
		a.network.notice = a.message("Confirm within the time limit", appliedText(secondsLeft(s, a.network.at, a.now())))
	})
}

func (a *App) confirmNetwork(id string) {
	a.confirm("Confirm the change", "Confirm only if the new address works from another machine.\n\n"+confirmAdvice, "Confirm", false, func() {
		work(a, "Confirm the change", func(ctx context.Context) (NetStatus, error) {
			return a.api.NetworkStep(ctx, NetRequest{RequestID: id, Action: "confirm", ChangeID: id})
		}, func(s NetStatus) {
			a.setNetwork(s)
			a.message("Confirm the change", "The change is confirmed.")
		})
	})
}

func (a *App) cancelNetwork(id string) {
	work(a, "Cancel the change", func(ctx context.Context) (NetStatus, error) {
		return a.api.NetworkStep(ctx, NetRequest{RequestID: id, Action: "cancel", ChangeID: id})
	}, func(s NetStatus) { a.setNetwork(s) })
}
