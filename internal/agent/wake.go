// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// agentWakeTimeout outlasts the Controller's 25-second wait, so the Controller's answer ends an
// idle request rather than this client.
const agentWakeTimeout = 40 * time.Second

// requestReport asks Run for another loop turn, and so another report, without waiting for the
// heartbeat. Requests made before Run takes the first coalesce into one.
func requestReport(reportSoon chan<- struct{}) {
	if reportSoon == nil {
		return
	}
	select {
	case reportSoon <- struct{}{}:
	default:
	}
}

// awaitControllerWork keeps one wake request open to the Controller that answered the latest
// report, and asks Run to report as soon as that Controller says work is
// waiting here. It is only a hint: the heartbeat keeps reporting and the report carries the work.
// target holds the identity of that Controller connection, or nil while there is none.
func awaitControllerWork(ctx context.Context, target *atomic.Pointer[State], retry time.Duration, reportSoon chan<- struct{}) {
	for ctx.Err() == nil {
		// At most one request a second, so a Controller that answers at once every time (or work
		// queued faster than that) costs one report a second, not a loop. Until a report is
		// answered there is nothing to ask.
		next := time.Now().Add(time.Second)
		if s := target.Load(); s != nil {
			woke, err := waitForControllerWork(ctx, *s)
			if woke {
				requestReport(reportSoon)
			}
			if err != nil {
				// A failed request waits like a heartbeat so an unreachable Controller is not hammered.
				next = time.Now().Add(retry)
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Until(next)):
		}
	}
}

func waitForControllerWork(ctx context.Context, s State) (bool, error) {
	c, err := client(s, true)
	if err != nil {
		return false, err
	}
	defer c.CloseIdleConnections()
	c.Timeout = agentWakeTimeout
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(s.Controller, "/")+"/api/v1/agent/wake", nil)
	if err != nil {
		return false, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return false, err
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNoContent:
		return false, nil
	}
	return false, httpStatusError{Status: resp.StatusCode}
}
