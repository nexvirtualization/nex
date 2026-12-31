// SPDX-License-Identifier: AGPL-3.0-only
package agent

// The processes of one application copy (protocol.AppProcesses), for the Monitor tab. Docker's API
// is only on this host's own socket, so each host answers for its own copies, and only for a
// running container Docker labels as that task of a Nex application. Docker runs the host's ps
// (procps, in the base image) over the container's processes. Command lines can carry secrets: the
// Controller relays this to administrators only, and nothing keeps it.

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// The ps columns asked for, and the titles ps gives them. User IDs stay numbers: the host's
// account names are not the copy's.
const appsProcessColumns = "-o pid,uid,pcpu,rss,etimes,args"

var appsProcessTitles = []string{"PID", "UID", "%CPU", "RSS", "ELAPSED", "COMMAND"}

// serveProcesses answers GET /app-processes?task=<task ID>.
func (a *appsUsage) serveProcesses(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, message string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
	}
	task := r.URL.Query().Get("task")
	if !protocol.ValidAppTask(task) {
		fail(http.StatusBadRequest, "task must be the task ID of an application copy")
		return
	}
	if !a.enabled() {
		fail(http.StatusNotFound, "this host runs no applications")
		return
	}
	var list []dockerContainer
	filter, _ := json.Marshal(map[string][]string{"label": {"com.docker.swarm.task.id=" + task}})
	if err := a.get(r.Context(), "/containers/json?filters="+url.QueryEscape(string(filter)), &list); err != nil {
		fail(http.StatusBadGateway, "this host's applications are not answering")
		return
	}
	i := slices.IndexFunc(list, func(c dockerContainer) bool {
		_, ok := appsContainerOf(c)
		return ok && c.Labels["com.docker.swarm.task.id"] == task
	})
	if i < 0 {
		fail(http.StatusNotFound, "that copy is not running on this host now")
		return
	}
	var top struct {
		Titles    []string
		Processes [][]string
	}
	if err := a.get(r.Context(), "/containers/"+list[i].ID+"/top?ps_args="+url.QueryEscape(appsProcessColumns), &top); err != nil || !slices.Equal(top.Titles, appsProcessTitles) {
		fail(http.StatusBadGateway, "this host could not list the copy's processes")
		return
	}
	out := protocol.AppProcesses{Task: task, ObservedAt: time.Now().UTC(), Processes: []protocol.AppProcess{}}
	for _, row := range top.Processes {
		if len(row) != len(appsProcessTitles) {
			fail(http.StatusBadGateway, "this host could not list the copy's processes")
			return
		}
		pid, err := strconv.Atoi(row[0])
		uid, uidErr := strconv.ParseUint(row[1], 10, 32)
		if err != nil || uidErr != nil {
			fail(http.StatusBadGateway, "this host could not list the copy's processes")
			return
		}
		if len(out.Processes) == protocol.AppProcessesMax {
			out.Omitted++
			continue
		}
		p := protocol.AppProcess{PID: pid, UID: uint32(uid), Command: protocol.AppPlainText(row[5], protocol.AppProcessCommandMax)}
		// A value ps could not give is unknown, not zero.
		if v, err := strconv.ParseFloat(row[2], 64); err == nil {
			p.CPUPercent = &v
		}
		if v, err := strconv.ParseUint(row[3], 10, 64); err == nil {
			v *= 1024 // ps counts KiB
			p.MemoryBytes = &v
		}
		if v, err := strconv.ParseInt(row[4], 10, 64); err == nil {
			p.ElapsedSeconds = &v
		}
		out.Processes = append(out.Processes, p)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
