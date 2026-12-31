// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/nexupdate"
)

type commandEngine struct {
	status      nexupdate.ImageStatus
	operation   nexupdate.Operation
	applyErr    error
	activateErr error
	vms         bool
	applies     []nexupdate.ApplyRequest
	activations []nexupdate.ActionRequest
}

func (e *commandEngine) Status(context.Context) (nexupdate.ImageStatus, error) {
	return e.status, nil
}

func (e *commandEngine) Operation(string) (nexupdate.Operation, bool, error) {
	return e.operation, true, nil
}

func (e *commandEngine) Apply(_ context.Context, req nexupdate.ApplyRequest) (nexupdate.Operation, bool, error) {
	e.applies = append(e.applies, req)
	if e.applyErr != nil {
		return nexupdate.Operation{}, false, e.applyErr
	}
	e.operation.ID = req.RequestID
	if e.operation.FinishedAt != nil && e.operation.Error == nil && e.operation.Phase == nexupdate.PhaseStaged {
		e.status = stagedStatus()
	}
	return e.operation, false, nil
}

func (e *commandEngine) Activate(_ context.Context, req nexupdate.ActionRequest) (nexupdate.Operation, bool, error) {
	e.activations = append(e.activations, req)
	if e.vms && req.RunningVMs != "shutdown" {
		return nexupdate.Operation{}, false, &nexupdate.Error{Code: "running_vms", Message: "VMs are running"}
	}
	return nexupdate.Operation{ID: req.RequestID}, false, e.activateErr
}

func stagedStatus() nexupdate.ImageStatus {
	return nexupdate.ImageStatus{Phase: nexupdate.PhaseStaged, Slots: []nexupdate.SlotStatus{{Role: "staged", Sequence: 42}}}
}

func successfulEngine() *commandEngine {
	now := time.Now()
	return &commandEngine{operation: nexupdate.Operation{Phase: nexupdate.PhaseStaged, FinishedAt: &now}}
}

func TestUpdateRequiresExplicitRebootConsent(t *testing.T) {
	for _, tc := range []struct {
		name        string
		answer      string
		interactive bool
		wantReboot  bool
	}{
		{"yes", "yes\n", true, true},
		{"short yes", "Y\n", true, true},
		{"decline", "no\n", true, false},
		{"default no", "\n", true, false},
		{"unrecognized answer", "maybe\n", true, false},
		{"EOF", "", true, false},
		{"incomplete yes", "yes", true, false},
		{"noninteractive yes", "yes\n", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := successfulEngine()
			var out bytes.Buffer
			reboot, err := interactiveUpdate(context.Background(), e, nexupdate.ApplyRequest{RunningVMs: "refuse"}, 0, strings.NewReader(tc.answer), &out, tc.interactive)
			if err != nil || reboot != tc.wantReboot {
				t.Fatalf("reboot=%v, error=%v, output=%s", reboot, err, out.String())
			}
			if len(e.applies) != 1 || e.applies[0].Activate != "stage_only" || !nexupdate.ValidRequestID(e.applies[0].RequestID) {
				t.Fatalf("unsafe staging request: %+v", e.applies)
			}
			if (len(e.activations) > 0) != tc.wantReboot {
				t.Fatalf("unexpected activations: %+v", e.activations)
			}
			if tc.wantReboot && (e.activations[0].RunningVMs != "refuse" || e.activations[0].RequestID == e.applies[0].RequestID || e.activations[0].ExpectedSequence != 42) {
				t.Fatalf("activation must bind the confirmed stage, use its own ID and refuse VMs: %+v", e.activations)
			}
		})
	}
}

func TestRunningVMDowntimeNeedsSeparateConsent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer string
		want   bool
	}{
		{"consent", "yes\nyes\n", true},
		{"decline", "yes\nno\n", false},
		{"default no", "yes\n\n", false},
		{"EOF", "yes\n", false},
		{"incomplete consent", "yes\nyes", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := successfulEngine()
			e.vms = true
			var out bytes.Buffer
			reboot, err := interactiveUpdate(context.Background(), e, nexupdate.ApplyRequest{RunningVMs: "refuse"}, 0, strings.NewReader(tc.answer), &out, true)
			if err != nil || reboot != tc.want {
				t.Fatalf("reboot=%v error=%v output=%s", reboot, err, out.String())
			}
			wantCalls := 1
			if tc.want {
				wantCalls = 2
			}
			if len(e.activations) != wantCalls || e.activations[0].RunningVMs != "refuse" {
				t.Fatalf("activation requests=%+v", e.activations)
			}
			for _, action := range e.activations {
				if action.ExpectedSequence != 42 {
					t.Fatalf("VM consent lost the confirmed release: %+v", action)
				}
			}
			if tc.want && (e.activations[1].RunningVMs != "shutdown" || e.activations[0].RequestID == e.activations[1].RequestID) {
				t.Fatalf("changed VM consent must use a new request ID: %+v", e.activations)
			}
		})
	}
}

func TestFailedStagingCannotActivate(t *testing.T) {
	now := time.Now()
	for name, e := range map[string]*commandEngine{
		"refused":                             {applyErr: &nexupdate.Error{Code: "bad_signature", Message: "refused"}},
		"failed":                              {operation: nexupdate.Operation{Phase: "failed", FinishedAt: &now, Error: &nexupdate.Error{Code: "blob_mismatch", Message: "failed"}}},
		"failed with an older staged release": {status: stagedStatus(), operation: nexupdate.Operation{Phase: "failed", FinishedAt: &now, Error: &nexupdate.Error{Code: "blob_mismatch", Message: "failed"}}},
		"cancelled":                           {operation: nexupdate.Operation{Phase: "cancelled", FinishedAt: &now}},
		"interrupted":                         {operation: nexupdate.Operation{Phase: "downloading"}},
		"wait expired":                        {status: nexupdate.ImageStatus{Running: true}, operation: nexupdate.Operation{Phase: "downloading"}},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			reboot, err := interactiveUpdate(context.Background(), e, nexupdate.ApplyRequest{RequestID: "staging-retry-id", RunningVMs: "refuse"}, 0, strings.NewReader("yes\nyes\n"), &out, true)
			if err == nil || reboot || len(e.activations) != 0 || strings.Contains(out.String(), "Reboot into it now?") {
				t.Fatalf("failed staging reached activation: reboot=%v err=%v output=%s", reboot, err, out.String())
			}
		})
	}
}

func TestAlreadyStagedUpdateOffersRebootWithoutDownloading(t *testing.T) {
	e := &commandEngine{status: stagedStatus()}
	var out bytes.Buffer
	reboot, err := interactiveUpdate(context.Background(), e, nexupdate.ApplyRequest{RunningVMs: "refuse"}, 0, strings.NewReader("yes\n"), &out, true)
	if err != nil || !reboot || len(e.applies) != 0 || len(e.activations) != 1 {
		t.Fatalf("reboot=%v error=%v apply=%+v activation=%+v", reboot, err, e.applies, e.activations)
	}
}

func TestExplicitRequestIDStillReplaysThroughEngine(t *testing.T) {
	e := successfulEngine()
	e.status = stagedStatus()
	var out bytes.Buffer
	_, err := interactiveUpdate(context.Background(), e, nexupdate.ApplyRequest{RequestID: "exact-retry-id", RunningVMs: "refuse"}, 0, strings.NewReader("no\n"), &out, true)
	if err != nil || len(e.applies) != 1 || e.applies[0].RequestID != "exact-retry-id" {
		t.Fatalf("explicit retry lost: error=%v requests=%+v", err, e.applies)
	}
}

func TestActivationFailureIsReturned(t *testing.T) {
	e := &commandEngine{status: stagedStatus(), activateErr: &nexupdate.Error{Code: "vm_inventory_unavailable", Message: "unavailable"}}
	var out bytes.Buffer
	reboot, err := interactiveUpdate(context.Background(), e, nexupdate.ApplyRequest{RunningVMs: "refuse"}, 0, strings.NewReader("yes\nyes\n"), &out, true)
	if reboot || err != e.activateErr || len(e.activations) != 1 {
		t.Fatalf("activation failure hidden or bypassed: reboot=%v error=%v requests=%+v", reboot, err, e.activations)
	}
}

func TestRequestIDGenerationAndExactRetry(t *testing.T) {
	for _, extra := range [][]string{nil, {"--"}, {"-request-id", ""}, {"--request-id="}, {"-request-id=original-request-id", "--"}} {
		t.Run(strings.Join(extra, " "), func(t *testing.T) {
			fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
			id := fs.String("request-id", "", "")
			component := fs.String("component", "", "")
			media := fs.String("media", "", "")
			input := append([]string{"-component", "controller", "-media", "inbox/offline bundle"}, extra...)
			if err := fs.Parse(input); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err := prepareRequestID(id, &out, "fetch", retryArgs(fs)); err != nil || !nexupdate.ValidRequestID(*id) {
				t.Fatalf("generated ID=%q error=%v", *id, err)
			}
			original := *id
			retry := strings.TrimSpace(strings.SplitN(out.String(), "Retry: nex fetch ", 2)[1])
			parsed, err := exec.Command("sh", "-c", "set -- "+retry+"; printf '%s\\000' \"$@\"").Output()
			if err != nil {
				t.Fatal(err)
			}
			*id, *component, *media = "", "", ""
			if err := fs.Parse(strings.Split(strings.TrimSuffix(string(parsed), "\x00"), "\x00")); err != nil {
				t.Fatal(err)
			}
			if *id != original || *component != "controller" || *media != "inbox/offline bundle" || fs.NArg() != 0 {
				t.Fatalf("retry changed the request: ID=%q component=%q media=%q extra=%v", *id, *component, *media, fs.Args())
			}
			out.Reset()
			if err := prepareRequestID(id, &out, "fetch", retryArgs(fs)); err != nil || *id != original {
				t.Fatalf("explicit retry ID changed: %q error=%v", *id, err)
			}
			*id = "bad"
			if err := prepareRequestID(id, &out, "fetch", retryArgs(fs)); err == nil {
				t.Fatal("invalid request ID accepted")
			}
		})
	}
}

type failedReader struct{}

func (failedReader) Read([]byte) (int, error) { return 0, errors.New("input failed") }

func TestConfirmationReadFailureCannotActivate(t *testing.T) {
	e := &commandEngine{status: stagedStatus()}
	var out bytes.Buffer
	reboot, err := interactiveUpdate(context.Background(), e, nexupdate.ApplyRequest{RunningVMs: "refuse"}, 0, failedReader{}, &out, true)
	if reboot || err == nil || len(e.activations) != 0 {
		t.Fatalf("reboot=%v error=%v activations=%+v", reboot, err, e.activations)
	}
}

// A script that runs `nex update` must be able to trust the exit status: only an operation that
// finished without an error is a success.
func TestOutcomeOnlyCallsAFinishedOperationASuccess(t *testing.T) {
	now := time.Now()
	for name, tc := range map[string]struct {
		op      nexupdate.Operation
		running bool
		ok      bool
	}{
		"finished":                 {nexupdate.Operation{Phase: "staged", FinishedAt: &now}, false, true},
		"failed with a code":       {nexupdate.Operation{Phase: "failed", FinishedAt: &now, Error: &nexupdate.Error{Code: "bad_signature", Message: "x"}}, false, false},
		"cancelled":                {nexupdate.Operation{Phase: "cancelled", FinishedAt: &now}, false, false},
		"interrupted":              {nexupdate.Operation{Phase: "downloading"}, false, false},
		"still running after wait": {nexupdate.Operation{Phase: "downloading"}, true, false},
	} {
		if got := outcome(tc.op, tc.running); (got == "") != tc.ok {
			t.Errorf("%s: outcome = %q", name, got)
		}
	}
	if got := outcome(nexupdate.Operation{FinishedAt: &now, Error: &nexupdate.Error{Code: "blob_mismatch", Message: "m"}}, false); got != "blob_mismatch: m" {
		t.Errorf("the refusal code must lead the message: %q", got)
	}
}
