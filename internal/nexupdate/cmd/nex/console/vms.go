// SPDX-License-Identifier: AGPL-3.0-only
package console

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

type vmsView struct {
	table  *tview.Table
	vms    []VM
	loaded bool
}

func (a *App) vmsScreen() *screenDef {
	t := tview.NewTable().SetSelectable(true, false).SetFixed(1, 0)
	t.SetBorder(true).SetTitle(" Virtual machines ")
	t.SetSelectedStyle(a.pal.selected())
	t.SetSelectedFunc(func(row, _ int) {
		if row > 0 && row <= len(a.vms.vms) {
			vm := a.vms.vms[row-1]
			a.vmDialog(vm)
		}
		if row == len(a.vms.vms)+1 {
			a.bulkVMDialog("start")
		} else if row == len(a.vms.vms)+2 {
			a.bulkVMDialog("shutdown")
		} else if row == len(a.vms.vms)+3 {
			a.bulkPowerHistory()
		}
	})
	a.vms.table = t
	a.renderVMs()
	return &screenDef{title: "Virtual machines", view: t, focus: t, refresh: a.refreshVMs}
}

func (a *App) refreshVMs() {
	fetch(a, a.api.VMs, func(vms []VM, err error) {
		if a.readFailed(err) {
			a.vms.loaded = false
			a.vms.table.Clear()
			a.vms.table.SetCell(0, 0, tview.NewTableCell("Could not read the virtual machines: "+err.Error()))
			a.renderStatus()
			return
		}
		a.vms.vms, a.vms.loaded = vms, true
		a.renderVMs()
		a.renderStatus()
	})
}

func vmType(v VM) string {
	switch {
	case v.Managed:
		return "Controller appliance"
	case v.ClusterManaged:
		return "Cluster"
	}
	return "Other"
}

func (a *App) renderVMs() {
	t := a.vms.table
	row, _ := t.GetSelection()
	t.Clear()
	for i, h := range []string{"Name", "State", "Type"} {
		t.SetCell(0, i, tview.NewTableCell(h).SetSelectable(false).SetAttributes(tcell.AttrBold).SetTextColor(a.pal.color(a.pal.accent)).SetExpansion(1))
	}
	if len(a.vms.vms) == 0 {
		t.SetCell(4, 0, tview.NewTableCell("No virtual machines.").SetSelectable(false))
	}
	for i, vm := range a.vms.vms {
		state := tview.NewTableCell(vm.State)
		switch vm.State {
		case "running":
			state.SetTextColor(a.pal.color(a.pal.ok))
		case "shut off":
			state.SetTextColor(a.pal.color(a.pal.muted))
		default:
			state.SetTextColor(a.pal.color(a.pal.warn))
		}
		t.SetCell(i+1, 0, tview.NewTableCell(vm.Name).SetExpansion(1))
		t.SetCell(i+1, 1, state.SetExpansion(1))
		t.SetCell(i+1, 2, tview.NewTableCell(vmType(vm)).SetExpansion(1))
	}
	for i, label := range []string{"Start all", "Shut down all", "Latest bulk activity"} {
		t.SetCell(len(a.vms.vms)+1+i, 0, tview.NewTableCell(label).SetExpansion(1))
	}
	if row < 1 || row > len(a.vms.vms)+3 {
		row = 1
	}
	t.Select(row, 0)
}

// vmDialog offers the power actions that fit the VM's state, or says why there are none.
func (a *App) vmDialog(vm VM) {
	switch {
	case vm.Managed && !vm.PowerAllowed, !vm.Managed && !vm.ClusterManaged:
		reason := firstOf(vm.BlockedReason, "Nex Core does not control the power of this virtual machine.")
		a.message(vm.Name, reason)
		return
	}
	var buttons []buttonSpec
	if vm.State != "running" {
		buttons = append(buttons, buttonSpec{label: "Start", run: func(values) { a.powerVM(vm, "start") }})
	}
	if vm.State == "running" {
		buttons = append(buttons, buttonSpec{label: "Shut down", run: func(values) {
			a.confirm("Shut down "+vm.Name, a.stopWarning(vm, "Ask the guest to shut down."), "Shut down", false, func() { a.powerVM(vm, "shutdown") })
		}})
	}
	if vm.State != "shut off" {
		buttons = append(buttons, buttonSpec{label: "Force stop", run: func(values) {
			a.confirm("Force stop "+vm.Name, a.stopWarning(vm, "Force stop cuts the power to the guest, like pulling the plug. It can lose unsaved data."), "Force stop", true, func() { a.powerVM(vm, "force-stop") })
		}})
	}
	a.open(dialogSpec{
		title:   vm.Name,
		text:    fmt.Sprintf("%s is %s.", vm.Name, vm.State),
		buttons: append(buttons, cancelButton("Cancel")),
	})
}

func (a *App) stopWarning(vm VM, text string) string {
	if vm.Managed {
		text += "\n\nThis is the Nex Controller appliance. While it is stopped, central management stops; running virtual machines are not affected."
	}
	return text
}

// powerVM sends the action by the route that owns the VM: the Controller appliance's own, or
// Core's cluster command for a cluster VM.
func (a *App) powerVM(vm VM, action string) {
	id := newRequestID()
	title := vm.Name
	work(a, title, func(ctx context.Context) (Operation, error) {
		if vm.Managed {
			return a.api.ApplianceAction(ctx, vm.ID, id, action)
		}
		return a.api.ClusterVMPower(ctx, vm.ID, id, action)
	}, func(op Operation) {
		poll, state := a.api.ClusterOperation, clusterOp
		if vm.Managed {
			poll, state = a.api.Deployment, vmOp
		}
		a.follow(title, op, poll, state, a.refreshVMs)
	})
}

func bulkVMReason(vm VM, action string) string {
	if vm.Managed && !vm.PowerAllowed {
		return firstOf(vm.BlockedReason, "Controller appliance power is blocked")
	}
	if !vm.Managed && !vm.ClusterManaged {
		return firstOf(vm.BlockedReason, "not controlled by Nex Core")
	}
	if action == "start" && vm.State != "shut off" || action == "shutdown" && vm.State != "running" {
		return "state " + firstOf(vm.State, "unknown") + " is not eligible"
	}
	return ""
}

func (a *App) bulkVMDialog(action string) {
	if !a.vms.loaded {
		a.message("Virtual machines", "The VM inventory is unavailable. Refresh and try again.")
		return
	}
	title := "Start all"
	if action == "shutdown" {
		title = "Shut down all"
	}
	var ids []string
	appliance, skipped := false, 0
	for _, vm := range a.vms.vms {
		if bulkVMReason(vm, action) != "" {
			skipped++
			continue
		}
		ids = append(ids, vm.ID)
		appliance = appliance || vm.Managed
	}
	vms := append([]VM(nil), a.vms.vms...)
	a.bulkVMReview(title, action, vms, ids, appliance, skipped, 0)
}

func (a *App) bulkVMReview(title, action string, vms []VM, ids []string, appliance bool, skipped, page int) {
	const perPage = 3
	start := page * perPage
	end := min(start+perPage, len(vms))
	lines := []string{fmt.Sprintf("Only this host: %d eligible virtual machines; %d skipped.", len(ids), skipped)}
	if action == "shutdown" {
		lines = append(lines, "Graceful shutdown is requested; guests may remain running.")
	}
	if appliance {
		warning := "The Nex Controller appliance is included."
		if action == "shutdown" {
			warning += " Central management stops while it is shut down."
		}
		lines = append(lines, warning)
	}
	for _, vm := range vms[start:end] {
		reason := bulkVMReason(vm, action)
		if reason == "" {
			reason = "included"
		} else {
			reason = "skipped: " + reason
		}
		lines = append(lines, vm.Name+": "+reason)
	}
	buttons := []buttonSpec{}
	if end < len(vms) {
		buttons = append(buttons, buttonSpec{label: "Next", run: func(values) { a.bulkVMReview(title, action, vms, ids, appliance, skipped, page+1) }})
	} else if len(ids) > 0 {
		buttons = append(buttons, buttonSpec{label: title, run: func(values) {
			a.submitBulkPower(title, BulkPowerRequest{RequestID: newRequestID(), Action: action, VMIDs: ids})
		}})
	}
	if page > 0 {
		buttons = append(buttons, buttonSpec{label: "Previous", run: func(values) { a.bulkVMReview(title, action, vms, ids, appliance, skipped, page-1) }})
	}
	buttons = append(buttons, cancelButton("Cancel"))
	a.open(dialogSpec{title: title, text: strings.Join(lines, "\n"), buttons: buttons})
}

func (a *App) bulkPowerHistory() {
	work(a, "Latest bulk activity", a.api.BulkPowerHistory, func(ops []BulkPower) {
		if len(ops) == 0 {
			a.message("Latest bulk activity", "No bulk VM power requests on this host.")
			return
		}
		a.followBulkPower("Latest bulk activity", ops[0])
	})
}

func (a *App) submitBulkPower(title string, req BulkPowerRequest) {
	wasLocked := a.locked
	d := a.open(dialogSpec{title: title, text: "Request ID: " + req.RequestID + "\nWaiting for Nex Core...", buttons: []buttonSpec{cancelButton("Hide")}})
	fetchWithin(a, actionTimeout, func(ctx context.Context) (BulkPower, error) {
		return a.api.BulkPower(ctx, req)
	}, func(op BulkPower, err error) {
		if d.closed {
			return
		}
		a.closeDialog(d)
		if a.locked && !wasLocked {
			return
		}
		if err == nil {
			a.followBulkPower(title, op)
			return
		}
		if apiErr, ok := err.(*APIError); ok && apiErr.Status == 409 {
			a.refreshVMs()
			a.message(title, err.Error()+"\nRefresh and review the targets before trying again.")
			return
		}
		a.open(dialogSpec{title: title, text: "Request ID: " + req.RequestID + "\n" + err.Error() + "\nThe outcome may be unknown. Retry uses the same request ID.", buttons: []buttonSpec{
			{label: "Retry", run: func(values) { a.submitBulkPower(title, req) }},
			cancelButton("Close"),
		}})
	})
}

func (a *App) followBulkPower(title string, op BulkPower) {
	d := a.open(dialogSpec{title: title, text: "Request ID: " + op.RequestID + "\nWaiting for Nex Core...", textRows: 5, buttons: []buttonSpec{cancelButton("Hide")}})
	var step func(BulkPower)
	lastError := ""
	step = func(current BulkPower) {
		if d.closed {
			return
		}
		if current.Status == "needs_attention" {
			a.closeDialog(d)
			ids := make([]string, len(current.Items))
			for i, item := range current.Items {
				ids[i] = item.ID
			}
			req := BulkPowerRequest{RequestID: current.RequestID, Action: current.Action, VMIDs: ids}
			a.open(dialogSpec{title: title, text: current.Error + "\nRequest ID: " + current.RequestID, buttons: []buttonSpec{
				{label: "Retry", run: func(values) { a.submitBulkPower(title, req) }},
				cancelButton("Close"),
			}})
			return
		}
		if current.Status == "completed" {
			a.closeDialog(d)
			a.refreshVMs()
			a.bulkPowerResults(title, current, 0)
			return
		}
		done := 0
		for _, item := range current.Items {
			if item.Status != "pending" && item.Status != "issuing" && item.Status != "submitted" {
				done++
			}
		}
		d.text.SetText(fmt.Sprintf("Request ID: %s\n%d of %d reported; Core continues if this dialog closes.%s", current.RequestID, done, len(current.Items), lastError))
		go func() {
			select {
			case <-a.ctx.Done():
				return
			case <-time.After(a.opt.OpPoll):
			}
			next, err := a.api.BulkPowerStatus(a.ctx, current.RequestID)
			a.ui(func() {
				if d.closed {
					return
				}
				if err != nil {
					lastError = "\nCould not read progress: " + err.Error() + "\nRetrying; Core may still be working."
					step(current)
					return
				}
				lastError = ""
				step(next)
			})
		}()
	}
	step(op)
}

func (a *App) bulkPowerResults(title string, op BulkPower, page int) {
	const perPage = 3
	start := page * perPage
	end := min(start+perPage, len(op.Items))
	lines := []string{fmt.Sprintf("Request %s; results %d-%d of %d:", op.RequestID, start+1, end, len(op.Items))}
	for _, item := range op.Items[start:end] {
		line := item.Name + ": " + item.Status
		if item.Error != "" {
			line += " — " + item.Error
		}
		if item.Status == "failed" || item.Status == "needs_attention" {
			line += "\nOperation ID: " + item.OperationID
		}
		lines = append(lines, line)
	}
	if op.Action == "shutdown" {
		lines = append(lines, "Succeeded means shutdown was requested, not that the guest stopped.")
	}
	buttons := []buttonSpec{}
	if start > 0 {
		buttons = append(buttons, buttonSpec{label: "Previous", run: func(values) { a.bulkPowerResults(title, op, page-1) }})
	}
	if end < len(op.Items) {
		buttons = append(buttons, buttonSpec{label: "Next", run: func(values) { a.bulkPowerResults(title, op, page+1) }})
	}
	buttons = append(buttons, cancelButton("Close"))
	a.open(dialogSpec{title: title, text: strings.Join(lines, "\n"), buttons: buttons})
}
