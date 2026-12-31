// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func (c *Controller) clusterApplicationUsage(w http.ResponseWriter, r *http.Request, user, csrf string) {
	if r.URL.RawQuery != "" {
		fail(w, 400, "usage does not accept query parameters")
		return
	}
	id := r.PathValue("id")
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	master, status, err := c.freshClusterMaster(tx, id, "read application usage")
	tx.Rollback()
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	if !c.hostFresh(master, false) {
		fail(w, 409, "cluster usage unavailable")
		return
	}
	status, b, _, ok := c.askAgent(w, r, master, "/cluster-app-usage", url.Values{"cluster": {id}}, "cluster application usage")
	if !ok {
		return
	}
	var out protocol.ApplicationUsageSummary
	if status == 409 {
		fail(w, 409, "cluster master unavailable")
		return
	}
	if status != 200 || json.Unmarshal(b, &out) != nil || out.ClusterID != id || out.Applications == nil || len(out.Applications) > protocol.AppMaxApplications {
		fail(w, 502, "invalid cluster usage reply")
		return
	}
	now := time.Now()
	for appID, u := range out.Applications {
		if !protocol.ValidAppID(appID) || !validUsageSample(u, now) {
			fail(w, 502, "invalid usage sample")
			return
		}
	}
	write(w, 200, out)
}

func validUsageSample(u protocol.CurrentUsage, now time.Time) bool {
	if u.ObservedAt.IsZero() {
		return u.ValidUntil.IsZero() && u.CPUPercent == nil && u.MemoryUsedBytes == nil
	}
	lifetime := u.ValidUntil.Sub(u.ObservedAt)
	return !u.ObservedAt.After(now) && lifetime > 0 && lifetime <= time.Minute &&
		(u.CPUPercent == nil || *u.CPUPercent >= 0)
}
