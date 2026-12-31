// SPDX-License-Identifier: AGPL-3.0-only
package console

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/rivo/tview"
)

const offerPrefix = "nex-offer:"

type clusterView struct {
	*panel
	status ClusterStatus
	loaded bool
}

func (a *App) clusterScreen() *screenDef {
	a.cluster.panel = a.newPanel("Cluster")
	a.cluster.setActions(a.clusterActions(true))
	return &screenDef{title: "Cluster", view: a.cluster.flex, focus: a.cluster.flex, refresh: a.refreshCluster}
}

// clusterActions are the cluster actions; those that act on the cluster's members need it to have been read.
func (a *App) clusterActions(haveMembers bool) []action {
	acts := []action{{"Add a host to this cluster", a.addHost}, {"Join a cluster", a.joinCluster}}
	if join := a.cluster.status.Join; join != nil && a.cluster.status.JoinRetainedBonds && join.OperationID != "" && join.Stage == "joined" && (join.Status == "pending" || join.Status == "needs_attention") {
		acts = append(acts, action{"Refresh pending join invitation", a.refreshJoinInvitation})
	}
	if haveMembers {
		acts = append(acts, action{"Eject a host", a.ejectHost}, action{"Change the cluster master", a.changeMaster},
			action{"Promote this host (the master is lost)", a.promote})
	}
	return acts
}

// notEnrolled is Core's refusal to answer for a cluster before the host is enrolled.
func notEnrolled(err error) bool { return strings.Contains(err.Error(), "enroll this Core") }

func (a *App) refreshCluster() {
	fetch(a, a.api.Cluster, func(s ClusterStatus, err error) {
		if !a.readFailed(err) {
			a.cluster.status, a.cluster.loaded = s, true
			a.cluster.setInfo(renderCluster(a.pal, s))
			a.cluster.setActions(a.clusterActions(true))
			return
		}
		if notEnrolled(err) {
			a.cluster.setInfo("This host is not part of a cluster yet. Clusters need the host to be enrolled once; until then it runs on its own.")
			a.cluster.setActions(nil)
			return
		}
		a.cluster.failed(err)
		a.cluster.setActions(a.clusterActions(false))
	})
}

func clusterName(s ClusterStatus, id string) string {
	for _, m := range s.Members {
		if m.HostID == id && m.Hostname != "" {
			return m.Hostname
		}
	}
	return id
}

// renderCluster is the cluster screen as a function of what Core reported.
func renderCluster(p palette, s ClusterStatus) string {
	if s.ClusterID == "" {
		return fmt.Sprintf("This host is not in a cluster.\n\nHost ID: %s\n\nTo add it, choose \"Add a host to this cluster\" on the cluster master and enter this host ID there.",
			p.accentText(s.HostID))
	}
	var b strings.Builder
	b.WriteString(p.row("Host", tview.Escape(clusterName(s, s.HostID))+"  (host ID "+tview.Escape(s.HostID)+")"))
	b.WriteString(p.row("Cluster", p.accentText(s.ClusterName)))
	b.WriteString(p.row("Master", tview.Escape(clusterName(s, s.MasterHostID))))
	b.WriteString("\nMembers\n")
	for _, m := range s.Members {
		var marks []string
		if m.HostID == s.HostID {
			marks = append(marks, "this host")
		}
		if m.HostID == s.MasterHostID {
			marks = append(marks, "master")
		}
		line := "  " + tview.Escape(clusterName(s, m.HostID)) + "  " + p.status(m.Status)
		if len(marks) > 0 {
			line += "  (" + strings.Join(marks, ", ") + ")"
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	if join := s.Join; join != nil && join.Status != "" && join.Status != "succeeded" {
		fmt.Fprintf(&b, "\nJoin: %s (%s)\n", tview.Escape(join.Status), tview.Escape(join.Stage))
		if join.Error != "" {
			fmt.Fprintf(&b, "%s\n", tview.Escape(join.Error))
		}
	}
	if pr := s.Promotion; pr != nil && pr.Status != "" && pr.Status != "succeeded" {
		b.WriteString(fmt.Sprintf("\nPromotion: %s (%s)\n", tview.Escape(pr.Status), tview.Escape(pr.Stage)))
	}
	if pr := s.Transfer; pr != nil && pr.Status != "" && pr.Status != "succeeded" {
		b.WriteString(fmt.Sprintf("\nTransfer (%s): %s (%s)\n", tview.Escape(pr.Action), tview.Escape(pr.Status), tview.Escape(pr.Stage)))
	}
	return b.String()
}

func clusterOp(o Operation) (bool, string) {
	switch o.Status {
	case "succeeded":
		return true, ""
	case "pending", "queued", "running", "needs_attention", "":
		return false, ""
	}
	return true, firstOf(o.Failure(), "The operation "+o.Status)
}

// offerToken is the offer in the encoding `nex cluster add` prints.
func offerToken(o ClusterOffer) string {
	b, _ := json.Marshal(o)
	return offerPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// decodeOffer reads an offer from a `nex-offer:` token or the whole line `nex cluster add` printed.
func decodeOffer(text string) (ClusterOffer, error) {
	var offer ClusterOffer
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return offer, errors.New("Paste the line printed by Add a host on the cluster master.")
	}
	token := strings.TrimSuffix(strings.TrimPrefix(fields[len(fields)-1], offerPrefix), "=")
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err == nil {
		err = json.Unmarshal(b, &offer)
	}
	if err != nil || offer.Invitation == "" {
		return ClusterOffer{}, errors.New("The offer is not valid. Copy the whole line printed by Add a host on the cluster master.")
	}
	return offer, nil
}

// clusterSubmit queues a cluster command and follows it until Core reports the outcome.
func (a *App) clusterSubmit(title, route string, body func(id string) any) {
	id := newRequestID()
	work(a, title, func(ctx context.Context) (Operation, error) {
		return a.api.ClusterSubmit(ctx, route, body(id))
	}, func(op Operation) {
		a.follow(title, op, a.api.ClusterOperation, clusterOp, func() {
			a.refreshCluster()
			a.refresh()
		})
	})
}

func (a *App) addHost() {
	a.open(dialogSpec{
		title:  "Add a host to this cluster",
		text:   "Run this on the cluster master. Enter the host ID shown on the Cluster screen of the host that will join.",
		fields: []fieldSpec{{label: "Host ID"}},
		check: func(v values) string {
			if strings.TrimSpace(v["Host ID"]) == "" {
				return "Enter the host ID of the joining host."
			}
			return ""
		},
		buttons: []buttonSpec{{label: "Create offer", run: func(v values) {
			work(a, "Add a host", func(ctx context.Context) (ClusterOffer, error) {
				return a.api.ClusterInvite(ctx, strings.TrimSpace(v["Host ID"]))
			}, a.showOffer)
		}}, cancelButton("Cancel")},
	})
}

func (a *App) showOffer(o ClusterOffer) {
	minutes := max(int(time.Until(o.ExpiresAt).Minutes())+1, 1)
	a.open(dialogSpec{
		title: "Offer ready",
		text:  fmt.Sprintf("The offer works for %d minutes and only once. Choose Show the line to print it on screen, copy it, then run nex cluster join on the joining host and paste it.", minutes),
		buttons: []buttonSpec{
			{label: "Show the line", run: func(values) {
				a.printToCopy(offerToken(o) + "\n\nOn the joining host run: nex cluster join\nand paste the line above.")
			}},
			cancelButton("Close"),
		},
	})
}

// printToCopy leaves the full-screen display and prints text plainly, so the terminal can copy
// it whole, then returns when the operator presses Enter.
func (a *App) printToCopy(text string) {
	a.tv.Suspend(func() {
		fmt.Fprintf(a.opt.Stdout, "\n%s\n\nPress Enter to return to the console.", text)
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	})
}

func (a *App) joinCluster() {
	a.open(dialogSpec{
		title:  "Join a cluster",
		text:   "Paste the line that Add a host printed on the cluster master.",
		fields: []fieldSpec{{label: "Offer"}},
		check: func(v values) string {
			_, err := decodeOffer(v["Offer"])
			if err != nil {
				return err.Error()
			}
			return ""
		},
		buttons: []buttonSpec{{label: "Join", run: func(v values) {
			offer, _ := decodeOffer(v["Offer"])
			a.clusterSubmit("Join a cluster", "/cluster/join-invitation", func(id string) any {
				return map[string]string{"request_id": id, "master_url": offer.MasterURL, "cluster_ca_pem": offer.ClusterCAPEM, "invitation": offer.Invitation}
			})
		}}, cancelButton("Cancel")},
	})
}

func (a *App) refreshJoinInvitation() {
	join := a.cluster.status.Join
	if join == nil || join.OperationID == "" || join.Stage != "joined" || (join.Status != "pending" && join.Status != "needs_attention") {
		return
	}
	operationID := join.OperationID
	a.open(dialogSpec{title: "Refresh pending join invitation", text: "Paste a fresh offer from the current cluster master.", fields: []fieldSpec{{label: "Offer"}}, check: func(v values) string {
		_, err := decodeOffer(v["Offer"])
		if err != nil {
			return err.Error()
		}
		return ""
	}, buttons: []buttonSpec{{label: "Resume", run: func(v values) {
		offer, _ := decodeOffer(v["Offer"])
		work(a, "Resume cluster join", func(ctx context.Context) (Operation, error) {
			return a.api.ClusterSubmit(ctx, "/cluster/join-recovery", map[string]string{"operation_id": operationID, "master_url": offer.MasterURL, "cluster_ca_pem": offer.ClusterCAPEM, "invitation": offer.Invitation})
		}, func(Operation) { a.refreshCluster(); a.refresh() })
	}}, cancelButton("Cancel")}})
}

// members lists the cluster's members other than skip as drop-down labels: the host name, or the
// host ID where names are not unique.
func members(s ClusterStatus, skip string) (labels []string, byLabel map[string]ClusterMember) {
	byLabel = map[string]ClusterMember{}
	count := map[string]int{}
	for _, m := range s.Members {
		count[clusterName(s, m.HostID)]++
	}
	for _, m := range s.Members {
		if m.HostID == skip {
			continue
		}
		label := clusterName(s, m.HostID)
		if count[label] > 1 {
			label = m.HostID
		}
		labels = append(labels, label)
		byLabel[label] = m
	}
	sort.Strings(labels)
	return labels, byLabel
}

func mismatch(typed, want string) string {
	if strings.TrimSpace(typed) != want {
		return "What you typed did not match. Nothing was changed."
	}
	return ""
}

func (a *App) ejectHost() {
	s := a.cluster.status
	labels, byLabel := members(s, s.HostID)
	if s.ClusterID == "" || len(labels) == 0 {
		a.message("Eject a host", "There is no other host in this cluster to eject.")
		return
	}
	a.open(dialogSpec{
		title:  "Eject a host",
		text:   fmt.Sprintf("Remove a host from cluster %s. Type its name to confirm.", s.ClusterName),
		danger: true,
		fields: []fieldSpec{{label: "Host", options: labels}, {label: "Type its name"}},
		check:  func(v values) string { return mismatch(v["Type its name"], v["Host"]) },
		buttons: []buttonSpec{{label: "Eject", run: func(v values) {
			m := byLabel[v["Host"]]
			a.clusterSubmit("Eject "+v["Host"], "/cluster/members/"+url.PathEscape(m.HostID)+"/eject", func(id string) any {
				return map[string]string{"request_id": id, "confirmation": firstOf(m.Hostname, m.HostID)}
			})
		}}, cancelButton("Cancel")},
	})
}

func (a *App) changeMaster() {
	s := a.cluster.status
	labels, byLabel := members(s, s.MasterHostID)
	if s.ClusterID == "" || len(labels) == 0 {
		a.message("Change the cluster master", "There is no other host in this cluster to make master.")
		return
	}
	a.open(dialogSpec{
		title:  "Change the cluster master",
		text:   fmt.Sprintf("Make another member the master of cluster %s. Type the cluster name to confirm.", s.ClusterName),
		danger: true,
		fields: []fieldSpec{{label: "New master", options: labels}, {label: "Type the cluster name"}},
		check:  func(v values) string { return mismatch(v["Type the cluster name"], s.ClusterName) },
		buttons: []buttonSpec{{label: "Change master", run: func(v values) {
			m := byLabel[v["New master"]]
			a.clusterSubmit("Change the cluster master", "/cluster/master", func(id string) any {
				return map[string]string{"request_id": id, "host_id": m.HostID, "confirmation": strings.TrimSpace(v["Type the cluster name"])}
			})
		}}, cancelButton("Cancel")},
	})
}

func (a *App) promote() {
	s := a.cluster.status
	if s.ClusterID == "" {
		a.message("Promote this host", "This host is not in a cluster.")
		return
	}
	work(a, "Promote this host", a.api.ClusterPreflight, func(v ClusterVerdict) {
		if !v.ReadyToFence || len(v.FenceHostIDs) == 0 {
			a.fail("Promote this host", fmt.Errorf("This host cannot be promoted yet: %s", strings.Join(v.Blocking, "; ")))
			return
		}
		fence := append([]string(nil), v.FenceHostIDs...)
		sort.Strings(fence)
		var names []string
		for _, id := range fence {
			names = append(names, "  "+clusterName(s, id))
		}
		a.open(dialogSpec{
			title:  "Promote this host",
			text:   fmt.Sprintf("Make sure these hosts are powered off and stay off:\n%s\n\nType the cluster name (%s) to make %s the cluster master.", strings.Join(names, "\n"), s.ClusterName, clusterName(s, s.HostID)),
			danger: true,
			fields: []fieldSpec{{label: "Type the cluster name"}},
			check:  func(v values) string { return mismatch(v["Type the cluster name"], s.ClusterName) },
			buttons: []buttonSpec{{label: "Promote", run: func(in values) {
				a.clusterSubmit("Promote this host", "/cluster/promote", func(id string) any {
					return map[string]any{"request_id": id, "confirmation": strings.TrimSpace(in["Type the cluster name"]), "fence_host_ids": fence}
				})
			}}, cancelButton("Cancel")},
		})
	})
}
